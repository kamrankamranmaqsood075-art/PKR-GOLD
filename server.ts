import { ZipArchive } from 'archiver';
import crypto from 'node:crypto';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { broadcastToAdmins, broadcastToUser, registerSseClient } from './server/realtime.ts';
import {
  FREE_WITHDRAWALS_BEFORE_REFERRAL_GATE,
  ROLLING_AD_CYCLE_MS,
  WITHDRAWAL_COOLDOWN_MS,
  WITHDRAWAL_GATE_PRICES,
  buildAdminDashboardPayload,
  buildUserDashboardPayload,
  computeAdCycleState,
  computeSalaryInfo,
  computeWithdrawalCooldown,
  findMultiAccountCollisions,
  findQualifyingUnusedReferralForTier,
  generateRecoveryKey,
  generateSecurePin,
  getPlanSalaryAmount,
  getReferredMemberApprovedDepositTotal,
  getUserLanguage,
  hashSecret,
  isAdminPinConfigured,
  isEnvPinActive,
  isPlanCurrentlyActive,
  isValidEmail,
  isValidPhone,
  issueSessionToken,
  loadDb,
  makeId,
  makeReadableId,
  makeReferralCode,
  mutateDb,
  normalizePhone,
  nowIso,
  pushAdminLog,
  pushNotification,
  pushTransaction,
  resolveSafeUploadPath,
  revokeSessionToken,
  roundMoney,
  safeTextCompare,
  saveDb,
  sanitizeNonNegativeNumber,
  sanitizePositiveNumber,
  sanitizeString,
  sanitizeUrl,
  saveUploadedImage,
  todayKey,
  toPublicUser,
  verifySecret,
  verifySessionToken,
  type StoredUser,
} from './server/store.ts';
import type {
  AdminReferralLookupResponse,
  AdminSalaryReferralCheckItem,
  AdminSalaryVerificationReport,
  DepositStatus,
  PaymentMethod,
  PlanAccent,
  SupportCategory,
  SupportStatus,
  WithdrawalStatus,
} from './src/types.ts';

dotenv.config();

interface AuthRequest extends Request {
  authRole?: 'user' | 'admin';
  authUserId?: string;
  authEmail?: string;
  authUser?: StoredUser;
  authToken?: string;
}

const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';

// Simple in-memory rate limiters (auth / PIN brute-force defense)
const pinAttempts = new Map<string, { count: number; lockUntil: number }>();
const authAttempts = new Map<string, { count: number; windowStart: number }>();

function getClientIp(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  const raw = Array.isArray(fwd)
    ? fwd[0] || ''
    : typeof fwd === 'string' && fwd.length > 0
      ? fwd.split(',')[0].trim()
      : req.socket.remoteAddress || '';
  const cleaned = raw.replace(/^::ffff:/i, '').trim();
  if (!cleaned) return 'unknown';
  return cleaned === '::1' ? '127.0.0.1' : cleaned;
}

function getClientDeviceId(req: Request): string {
  const bodyDev = typeof req.body?.deviceId === 'string' ? req.body.deviceId.trim() : '';
  const hdrDev = typeof req.headers['x-device-id'] === 'string' ? req.headers['x-device-id'].trim() : '';
  const candidate = bodyDev || hdrDev;
  return /^[a-zA-Z0-9_-]{8,120}$/.test(candidate) ? candidate : '';
}

function checkRateLimit(map: Map<string, { count: number; windowStart: number }>, key: string, max: number, windowMs: number): boolean {
  const now = Date.now();
  const entry = map.get(key);
  if (!entry || now - entry.windowStart > windowMs) {
    map.set(key, { count: 1, windowStart: now });
    return true;
  }
  entry.count += 1;
  return entry.count <= max;
}

function extractBearer(req: Request): string {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return '';
  return header.slice(7).trim();
}

function requireAuth(req: AuthRequest, res: Response, next: NextFunction): void {
  const token = extractBearer(req);
  const payload = verifySessionToken(token);
  if (!payload) {
    res.status(401).json({ error: 'Authentication required. Please sign in.' });
    return;
  }
  req.authToken = token;
  req.authRole = payload.role;
  req.authUserId = payload.userId;
  req.authEmail = payload.email;

  if (payload.role === 'admin') {
    next();
    return;
  }

  const db = loadDb();
  const user = db.users.find((u) => u.id === payload.userId);
  if (!user) {
    res.status(401).json({ error: 'Account not found.' });
    return;
  }
  if (user.status !== 'active') {
    res.status(403).json({ error: 'Your account is suspended. Please contact Customer Support.' });
    return;
  }
  req.authUser = user;
  next();
}

function requireAdmin(req: AuthRequest, res: Response, next: NextFunction): void {
  requireAuth(req, res, () => {
    if (req.authRole !== 'admin') {
      res.status(403).json({ error: 'Owner Admin authorization required.' });
      return;
    }
    next();
  });
}

function requireMember(req: AuthRequest, res: Response, next: NextFunction): void {
  requireAuth(req, res, () => {
    if (req.authRole !== 'user' || !req.authUser) {
      res.status(403).json({ error: 'Member session required.' });
      return;
    }
    next();
  });
}

const VALID_ACCENTS: PlanAccent[] = ['slate', 'gold', 'emerald', 'sapphire', 'amethyst', 'ruby', 'obsidian'];
const VALID_SUPPORT_CATEGORIES: SupportCategory[] = ['Deposit', 'Withdrawal', 'Plan', 'Advertisement', 'Account', 'Other'];

async function startServer(): Promise<void> {
  loadDb();

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '4mb' }));

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  // =========================================================================
  // PUBLIC STATUS (Does NOT leak admin PIN or private settings)
  // =========================================================================
  app.get('/api/status', (_req, res) => {
    const db = loadDb();
    res.json({
      adminPinConfigured: isAdminPinConfigured(db),
      envPinActive: isEnvPinActive(),
      recoveryKeyConfigured: Boolean(db.ownerRecoveryKeyHash && db.ownerRecoveryKeySalt),
      siteNameEn: db.settings.siteNameEn,
      siteNameUr: db.settings.siteNameUr,
      taglineEn: db.settings.taglineEn,
      taglineUr: db.settings.taglineUr,
      announcementEn: db.settings.announcementEn,
      announcementUr: db.settings.announcementUr,
      processingNoticeEn: db.settings.processingNoticeEn,
      processingNoticeUr: db.settings.processingNoticeUr,
      supportNoticeEn: db.settings.supportNoticeEn,
      supportNoticeUr: db.settings.supportNoticeUr,
      supportEmail: db.settings.supportEmail,
      supportWhatsApp: db.settings.supportWhatsApp,
      testingModeBanner: db.settings.testingModeBanner,
      defaultLanguage: db.settings.defaultLanguage,
      activePlansPreview: db.plans.filter((p) => p.active && p.price <= 10000),
    });
  });

  // Authenticated Server-Sent Events (SSE) real-time stream (Authorization header only, zero token in URL)
  app.get('/api/events/stream', requireAuth, (req: AuthRequest, res) => {
    const role = req.authRole === 'admin' ? 'admin' : 'user';
    const userId = req.authUserId || '';
    const clientId = makeId('sse');
    const cleanup = registerSseClient(clientId, role, userId, res);
    req.on('close', cleanup);
    req.on('error', cleanup);
  });

  // Public QR code serving ONLY for registered payment method QR images
  app.get('/api/qr/:filename', (req, res) => {
    const filename = sanitizeString(req.params.filename, 100);
    const db = loadDb();
    const isRegisteredQr = db.paymentMethods.some((pm) => pm.qrImageFile === filename);
    if (!isRegisteredQr) {
      res.status(404).end();
      return;
    }
    const filePath = resolveSafeUploadPath(filename);
    if (!filePath) {
      res.status(404).end();
      return;
    }
    res.sendFile(filePath);
  });

  // Authenticated private file serving for deposit receipts & support screenshots
  app.get('/api/files/:filename', requireAuth, (req: AuthRequest, res) => {
    const filename = sanitizeString(req.params.filename, 100);
    const db = loadDb();

    if (req.authRole !== 'admin') {
      const ownsDeposit = db.deposits.some((d) => d.userId === req.authUserId && d.screenshotFile === filename);
      const ownsTicket = db.supportTickets.some(
        (t) =>
          t.userId === req.authUserId &&
          (t.attachmentFile === filename || t.messages?.some((m) => m.attachmentFile === filename)),
      );
      if (!ownsDeposit && !ownsTicket) {
        res.status(403).json({ error: 'Access denied.' });
        return;
      }
    }

    const filePath = resolveSafeUploadPath(filename);
    if (!filePath) {
      res.status(404).json({ error: 'File not found.' });
      return;
    }
    res.sendFile(filePath);
  });

  // =========================================================================
  // PRIVATE OWNER ADMIN PIN AUTH (Completely separate from Member Auth)
  // =========================================================================
  // Generate a cryptographically secure initial Admin PIN + one-time Recovery Key (shown once only)
  app.post('/api/owner/generate-initial-pin', (req, res) => {
    if (isEnvPinActive()) {
      res.status(409).json({ error: 'Owner Admin PIN is already set via server environment secret.' });
      return;
    }
    const email = sanitizeString(req.body?.email, 160).toLowerCase() || 'owner@pkrrgold.local';
    if (!isValidEmail(email)) {
      res.status(400).json({ error: 'Please enter a valid owner email address.' });
      return;
    }
    try {
      const result = mutateDb((db) => {
        if (db.ownerPinHash && db.ownerPinSalt) {
          throw Object.assign(new Error('Owner Admin PIN has already been configured.'), { status: 409 });
        }
        const initialPin = generateSecurePin(8);
        const recoveryKey = generateRecoveryKey();
        const pinHashed = hashSecret(initialPin);
        const recHashed = hashSecret(recoveryKey);
        db.ownerPinHash = pinHashed.hash;
        db.ownerPinSalt = pinHashed.salt;
        db.ownerMustChangePin = true;
        db.ownerRecoveryKeyHash = recHashed.hash;
        db.ownerRecoveryKeySalt = recHashed.salt;
        db.ownerEmail = email;
        pushAdminLog(db, email, 'OWNER_INITIAL_PIN_GENERATED', 'security', null, 'Secure initial Owner PIN and recovery key generated (shown once).');
        const token = issueSessionToken({ id: 'owner_admin', role: 'admin', email });
        return { token, email, initialPin, recoveryKey, mustChangePin: true };
      });
      res.status(201).json(result);
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Initial PIN generation failed.' });
    }
  });

  app.post('/api/owner/setup-pin', (req, res) => {
    if (isEnvPinActive()) {
      res.status(409).json({ error: 'Owner Admin PIN is already set via server environment secret.' });
      return;
    }
    const pin = typeof req.body?.pin === 'string' ? req.body.pin.trim() : '';
    const confirmPin = typeof req.body?.confirmPin === 'string' ? req.body.confirmPin.trim() : '';
    const email = sanitizeString(req.body?.email, 160).toLowerCase() || 'owner@pkrrgold.local';

    if (pin.length < 4 || pin.length > 32) {
      res.status(400).json({ error: 'Admin PIN must be between 4 and 32 characters.' });
      return;
    }
    if (confirmPin && pin !== confirmPin) {
      res.status(400).json({ error: 'Admin PIN confirmation does not match.' });
      return;
    }

    try {
      const result = mutateDb((db) => {
        if (db.ownerPinHash && db.ownerPinSalt) {
          throw Object.assign(new Error('Owner Admin PIN has already been configured.'), { status: 409 });
        }
        const { hash, salt } = hashSecret(pin);
        const recoveryKey = generateRecoveryKey();
        const recHashed = hashSecret(recoveryKey);
        db.ownerPinHash = hash;
        db.ownerPinSalt = salt;
        db.ownerMustChangePin = false;
        db.ownerRecoveryKeyHash = recHashed.hash;
        db.ownerRecoveryKeySalt = recHashed.salt;
        db.ownerEmail = isValidEmail(email) ? email : 'owner@pkrrgold.local';
        pushAdminLog(db, db.ownerEmail, 'OWNER_PIN_SETUP', 'security', null, 'Initial private Owner Admin PIN configured.');
        const token = issueSessionToken({ id: 'owner_admin', role: 'admin', email: db.ownerEmail });
        return { token, email: db.ownerEmail, recoveryKey, mustChangePin: false };
      });
      res.status(201).json(result);
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'PIN setup failed.' });
    }
  });

  app.post('/api/owner/login', (req, res) => {
    const ip = getClientIp(req);
    const attempt = pinAttempts.get(ip);
    if (attempt && attempt.lockUntil > Date.now()) {
      const mins = Math.ceil((attempt.lockUntil - Date.now()) / 60000);
      res.status(429).json({ error: `Too many invalid PIN attempts. Try again in ${mins} minute(s).` });
      return;
    }

    const emailInput = sanitizeString(req.body?.email, 160).toLowerCase();
    const pin = typeof req.body?.pin === 'string' ? req.body.pin.trim() : '';
    if (!emailInput || !isValidEmail(emailInput) || !pin) {
      res.status(400).json({ error: 'Enter your Owner Admin email and PIN.' });
      return;
    }

    const db = loadDb();
    let pinValid = false;
    const envPin = process.env.ADMIN_PIN?.trim();
    const adminEmail = (process.env.ADMIN_EMAIL?.trim() || db.ownerEmail || 'owner@pkrrgold.local').toLowerCase();
    const emailValid = safeTextCompare(emailInput, adminEmail);

    if (envPin) {
      pinValid = safeTextCompare(pin, envPin);
    } else if (db.ownerPinHash && db.ownerPinSalt) {
      pinValid = verifySecret(pin, db.ownerPinHash, db.ownerPinSalt);
    } else {
      res.status(400).json({ error: 'Owner Admin PIN is not configured yet.' });
      return;
    }

    if (!emailValid || !pinValid) {
      const cur = pinAttempts.get(ip) || { count: 0, lockUntil: 0 };
      cur.count += 1;
      if (cur.count >= 5) {
        cur.lockUntil = Date.now() + 10 * 60 * 1000;
        cur.count = 0;
      }
      pinAttempts.set(ip, cur);
      res.status(401).json({ error: 'Invalid Owner Admin email or PIN.' });
      return;
    }

    pinAttempts.delete(ip);
    mutateDb((d) => {
      pushAdminLog(d, adminEmail, 'OWNER_LOGIN', 'session', null, 'Owner authenticated via private Admin email & PIN.');
    });
    const token = issueSessionToken({ id: 'owner_admin', role: 'admin', email: adminEmail });
    res.json({
      token,
      email: adminEmail,
      mustChangePin: Boolean(db.ownerMustChangePin && !isEnvPinActive()),
      recoveryKeyConfigured: Boolean(db.ownerRecoveryKeyHash && db.ownerRecoveryKeySalt),
    });
  });

  // Change Owner PIN (requires authentication & current PIN verification)
  app.post('/api/owner/change-pin', requireAdmin, (req: AuthRequest, res) => {
    if (isEnvPinActive()) {
      res.status(400).json({ error: 'Owner Admin PIN is managed by server environment secret (ADMIN_PIN). Update it in Secrets.' });
      return;
    }
    const currentPin = typeof req.body?.currentPin === 'string' ? req.body.currentPin.trim() : '';
    const newPin = typeof req.body?.newPin === 'string' ? req.body.newPin.trim() : '';
    const confirmNewPin = typeof req.body?.confirmNewPin === 'string' ? req.body.confirmNewPin.trim() : newPin;

    if (newPin.length < 6 || newPin.length > 32) {
      res.status(400).json({ error: 'New Owner PIN must be between 6 and 32 characters.' });
      return;
    }
    if (newPin !== confirmNewPin) {
      res.status(400).json({ error: 'New PIN and confirmation do not match.' });
      return;
    }

    try {
      const result = mutateDb((db) => {
        if (!verifySecret(currentPin, db.ownerPinHash, db.ownerPinSalt)) {
          throw Object.assign(new Error('Current Owner PIN is incorrect.'), { status: 401 });
        }
        const hashed = hashSecret(newPin);
        db.ownerPinHash = hashed.hash;
        db.ownerPinSalt = hashed.salt;
        db.ownerMustChangePin = false;
        let freshRecoveryKey: string | null = null;
        if (!db.ownerRecoveryKeyHash || !db.ownerRecoveryKeySalt) {
          freshRecoveryKey = generateRecoveryKey();
          const recHashed = hashSecret(freshRecoveryKey);
          db.ownerRecoveryKeyHash = recHashed.hash;
          db.ownerRecoveryKeySalt = recHashed.salt;
        }
        pushAdminLog(db, req.authEmail || db.ownerEmail, 'OWNER_PIN_CHANGED', 'security', null, 'Owner updated private Admin PIN.');
        return { ok: true, mustChangePin: false, recoveryKey: freshRecoveryKey };
      });
      res.json(result);
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'PIN update failed.' });
    }
  });

  // Rotate one-time Owner Recovery Key
  app.post('/api/owner/rotate-recovery-key', requireAdmin, (req: AuthRequest, res) => {
    if (isEnvPinActive()) {
      res.status(400).json({ error: 'PIN is managed via ADMIN_PIN server secret.' });
      return;
    }
    const currentPin = typeof req.body?.currentPin === 'string' ? req.body.currentPin.trim() : '';
    try {
      const result = mutateDb((db) => {
        if (!verifySecret(currentPin, db.ownerPinHash, db.ownerPinSalt)) {
          throw Object.assign(new Error('Current Owner PIN is incorrect.'), { status: 401 });
        }
        const recoveryKey = generateRecoveryKey();
        const recHashed = hashSecret(recoveryKey);
        db.ownerRecoveryKeyHash = recHashed.hash;
        db.ownerRecoveryKeySalt = recHashed.salt;
        pushAdminLog(db, req.authEmail || db.ownerEmail, 'OWNER_RECOVERY_KEY_ROTATED', 'security', null, 'Owner generated a new one-time recovery key.');
        return { ok: true, recoveryKey };
      });
      res.json(result);
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Could not rotate recovery key.' });
    }
  });

  // Recover Owner PIN using Owner Email + one-time Recovery Key (strict rate limit)
  app.post('/api/owner/recover-pin', (req, res) => {
    const ip = getClientIp(req);
    if (!checkRateLimit(authAttempts, `recover:${ip}`, 5, 15 * 60 * 1000)) {
      res.status(429).json({ error: 'Too many recovery attempts. Please wait 15 minutes.' });
      return;
    }
    if (isEnvPinActive()) {
      res.status(400).json({ error: 'Owner Admin PIN is set via ADMIN_PIN server secret. Update it in Secrets panel.' });
      return;
    }
    const email = sanitizeString(req.body?.email, 160).toLowerCase();
    const recoveryKey = sanitizeString(req.body?.recoveryKey, 120).toUpperCase();
    const newPin = typeof req.body?.newPin === 'string' ? req.body.newPin.trim() : '';
    const confirmNewPin = typeof req.body?.confirmNewPin === 'string' ? req.body.confirmNewPin.trim() : newPin;

    if (!isValidEmail(email) || !recoveryKey || newPin.length < 6 || newPin.length > 32) {
      res.status(400).json({ error: 'Valid Owner email, recovery key, and new PIN (6+ chars) are required.' });
      return;
    }
    if (newPin !== confirmNewPin) {
      res.status(400).json({ error: 'New PIN confirmation does not match.' });
      return;
    }

    try {
      const result = mutateDb((db) => {
        if (!db.ownerRecoveryKeyHash || !db.ownerRecoveryKeySalt) {
          throw Object.assign(new Error('Recovery key is not configured for this workspace.'), { status: 400 });
        }
        const emailMatch = safeTextCompare(email, (db.ownerEmail || '').toLowerCase());
        const keyMatch = verifySecret(recoveryKey, db.ownerRecoveryKeyHash, db.ownerRecoveryKeySalt);
        if (!emailMatch || !keyMatch) {
          throw Object.assign(new Error('Owner email or recovery key is invalid.'), { status: 401 });
        }
        const newPinHashed = hashSecret(newPin);
        const nextRecoveryKey = generateRecoveryKey();
        const nextRecHashed = hashSecret(nextRecoveryKey);
        db.ownerPinHash = newPinHashed.hash;
        db.ownerPinSalt = newPinHashed.salt;
        db.ownerMustChangePin = false;
        db.ownerRecoveryKeyHash = nextRecHashed.hash;
        db.ownerRecoveryKeySalt = nextRecHashed.salt;
        pushAdminLog(db, db.ownerEmail, 'OWNER_PIN_RECOVERED', 'security', null, 'Owner recovered and reset Admin PIN using recovery key (key rotated).');
        const token = issueSessionToken({ id: 'owner_admin', role: 'admin', email: db.ownerEmail });
        return { token, email: db.ownerEmail, recoveryKey: nextRecoveryKey, mustChangePin: false };
      });
      res.json(result);
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Recovery failed.' });
    }
  });

  // =========================================================================
  // MEMBER REGISTRATION, LOGIN, FORGOT & RESET PASSWORD
  // =========================================================================
  app.post('/api/auth/register', (req, res) => {
    if (!checkRateLimit(authAttempts, `reg:${getClientIp(req)}`, 15, 10 * 60 * 1000)) {
      res.status(429).json({ error: 'Too many registration attempts. Please try again later.' });
      return;
    }

    const name = sanitizeString(req.body?.name, 80);
    const email = sanitizeString(req.body?.email, 160).toLowerCase();
    const phone = normalizePhone(req.body?.phone);
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const confirmPassword = typeof req.body?.confirmPassword === 'string' ? req.body.confirmPassword : password;
    const refInput = sanitizeString(req.body?.referralCode, 24).toUpperCase();
    const lang = req.body?.language;

    if (name.length < 2) {
      res.status(400).json({ error: 'Please enter your full name.' });
      return;
    }
    if (!isValidEmail(email)) {
      res.status(400).json({ error: 'Please enter a valid Gmail / email address.' });
      return;
    }
    if (!isValidPhone(phone)) {
      res.status(400).json({ error: 'Please enter a valid Pakistan mobile number (e.g. 03001234567).' });
      return;
    }
    if (password.length < 6 || password.length > 128) {
      res.status(400).json({ error: 'Password must be between 6 and 128 characters.' });
      return;
    }
    if (password !== confirmPassword) {
      res.status(400).json({ error: 'Password and Confirm Password do not match.' });
      return;
    }

    const clientIp = getClientIp(req);
    const clientDeviceId = getClientDeviceId(req);

    const db = loadDb();
    if (db.settings.maintenanceMode) {
      res.status(503).json({ error: 'New registrations are temporarily paused during maintenance.' });
      return;
    }
    // Strict unique Email & Mobile Number enforcement
    if (db.users.some((u) => u.email.toLowerCase() === email)) {
      res.status(409).json({ error: 'This email address is already registered with another account.' });
      return;
    }
    if (db.users.some((u) => normalizePhone(u.phone) === phone)) {
      res.status(409).json({ error: 'This mobile number is already registered with another account.' });
      return;
    }

    // IP Tracking & Device Multi-Account Fraud Prevention
    const collisions = findMultiAccountCollisions(db, { ip: clientIp, deviceId: clientDeviceId });
    if (collisions.length > 0) {
      const reason = 'Multi-account / self-referral attempt detected (shared IP or device)';
      for (const existing of collisions) {
        existing.suspicious = true;
        existing.status = 'suspended';
        existing.suspiciousReason = existing.suspiciousReason || reason;
        if (clientIp !== 'unknown' && (!existing.ipHistory || !existing.ipHistory.includes(clientIp))) {
          existing.ipHistory = [...(existing.ipHistory || []), clientIp].slice(-30);
        }
        if (clientDeviceId && (!existing.deviceHistory || !existing.deviceHistory.includes(clientDeviceId))) {
          existing.deviceHistory = [...(existing.deviceHistory || []), clientDeviceId].slice(-20);
        }
      }
      pushAdminLog(
        db,
        'security',
        'MULTI_ACCOUNT_BLOCKED',
        'user',
        collisions[0].id,
        `Blocked registration (${email}) and suspended ${collisions.length} existing account(s) sharing IP ${clientIp}${clientDeviceId ? ` / Device ${clientDeviceId.slice(0, 12)}` : ''}.`,
      );
      saveDb(db);
      broadcastToAdmins({
        type: 'data:sync',
        message: `Security Alert: Multi-account registration blocked (IP: ${clientIp}). ${collisions.length} linked account(s) suspended.`,
      });
      res.status(403).json({
        error:
          'Registration blocked: Multiple accounts detected from the same IP address or device. Self-referrals and multi-accounting are prohibited.',
        code: 'MULTI_ACCOUNT_BLOCKED',
      });
      return;
    }

    const referrer = refInput
      ? db.users.find((u) => u.referralCode.toUpperCase() === refInput) || null
      : null;

    const { hash, salt } = hashSecret(password);
    let code = makeReferralCode();
    while (db.users.some((u) => u.referralCode === code)) code = makeReferralCode();

    const now = nowIso();
    const newUser: StoredUser = {
      id: makeId('usr'),
      name,
      email,
      phone,
      role: 'user',
      status: 'active',
      suspicious: false,
      suspiciousReason: '',
      emailVerified: false,
      phoneVerified: false,
      language: getUserLanguage(lang, db.settings.defaultLanguage),
      referralCode: code,
      referredBy: referrer ? referrer.id : null,
      depositBalance: 0,
      rewardWallet: 0,
      pendingWithdrawalAmount: 0,
      totalDeposited: 0,
      totalRewardsEarned: 0,
      totalReferralCommission: 0,
      totalWithdrawn: 0,
      activePlanId: null,
      activePlanNameEn: null,
      activePlanNameUr: null,
      planPurchasedAt: null,
      planExpiresAt: null,
      payoutMethodId: null,
      payoutBankName: '',
      payoutAccountTitle: name,
      payoutAccountNumber: phone,
      registrationIp: clientIp,
      lastLoginIp: clientIp,
      ipHistory: clientIp !== 'unknown' ? [clientIp] : [],
      deviceId: clientDeviceId,
      deviceHistory: clientDeviceId ? [clientDeviceId] : [],
      lastLoginAt: now,
      adCycleStartedAt: null,
      lastAdsCompletedAt: null,
      nextAdsAvailableAt: null,
      adLockedAfterWithdrawalAt: null,
      createdAt: now,
      passwordHash: hash,
      passwordSalt: salt,
    };

    db.users.unshift(newUser);

    pushNotification(
      db,
      newUser.id,
      'Welcome to PKRR GOLD',
      'پی کے آر آر گولڈ میں خوش آمدید',
      'Verify your email and mobile number in Profile settings. Submit a deposit request to activate a VIP plan.',
      'پروفائل سیٹنگز میں اپنا ای میل اور موبائل نمبر تصدیق کریں۔ وی آئی پی پلان فعال کرنے کے لیے ڈپازٹ درخواست جمع کروائیں۔',
    );

    if (referrer) {
      db.referrals.unshift({
        id: makeId('ref'),
        referrerId: referrer.id,
        referrerName: referrer.name,
        referrerEmail: referrer.email,
        referredId: newUser.id,
        referredName: newUser.name,
        referredEmail: newUser.email,
        referredPhone: newUser.phone,
        registrationMethod: req.body?.registrationMethod === 'referral_link' ? 'referral_link' : 'referral_code',
        createdAt: now,
      });
      pushNotification(
        db,
        referrer.id,
        'New Referral Joined',
        'نیا ریفرل شامل ہوا',
        'A new member registered using your PKRR GOLD referral link.',
        'ایک نیا ممبر آپ کے پی کے آر آر گولڈ ریفرل لنک کے ذریعے رجسٹر ہوا ہے۔',
      );
      broadcastToUser(referrer.id, {
        type: 'data:sync',
        message: 'A new member joined via your referral link.',
      });
    }

    saveDb(db);

    const pub = toPublicUser(newUser);
    const result = { user: pub, token: issueSessionToken(pub) };
    broadcastToAdmins({
      type: 'member:registered',
      id: result.user.id,
      message: `New member registered: ${result.user.name}`,
    });
    res.status(201).json(result);
  });

  app.post('/api/auth/login', (req, res) => {
    const clientIp = getClientIp(req);
    const clientDeviceId = getClientDeviceId(req);

    if (!checkRateLimit(authAttempts, `login:${clientIp}`, 25, 10 * 60 * 1000)) {
      res.status(429).json({ error: 'Too many login attempts. Please wait a few minutes.' });
      return;
    }

    const email = sanitizeString(req.body?.email, 160).toLowerCase();
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (!isValidEmail(email) || !password) {
      res.status(400).json({ error: 'Enter both email address and password.' });
      return;
    }

    const db = loadDb();
    const user = db.users.find((u) => u.email.toLowerCase() === email);
    if (!user || !verifySecret(password, user.passwordHash, user.passwordSalt)) {
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    // Track IP & device on login
    if (clientIp !== 'unknown') {
      if (!user.registrationIp || user.registrationIp === 'unknown') {
        user.registrationIp = clientIp;
      }
      user.lastLoginIp = clientIp;
      const ips = Array.isArray(user.ipHistory) ? user.ipHistory : [];
      if (!ips.includes(clientIp)) {
        user.ipHistory = [...ips, clientIp].slice(-30);
      }
    }
    if (clientDeviceId) {
      user.deviceId = clientDeviceId;
      const devs = Array.isArray(user.deviceHistory) ? user.deviceHistory : [];
      if (!devs.includes(clientDeviceId)) {
        user.deviceHistory = [...devs, clientDeviceId].slice(-20);
      }
    }
    user.lastLoginAt = nowIso();

    // Multi-account & self-referral fraud check across all other accounts
    const collisions = findMultiAccountCollisions(db, {
      ip: clientIp,
      deviceId: clientDeviceId,
      excludeUserId: user.id,
    });
    if (collisions.length > 0) {
      const reason = 'Multi-account activity detected (shared IP address or device)';
      for (const acc of [user, ...collisions]) {
        acc.suspicious = true;
        acc.status = 'suspended';
        acc.suspiciousReason = acc.suspiciousReason || reason;
      }
      pushAdminLog(
        db,
        'security',
        'MULTI_ACCOUNT_LOGIN_BLOCKED',
        'user',
        user.id,
        `Flagged & suspended ${user.email} and ${collisions.length} linked account(s) on login (IP: ${clientIp}${clientDeviceId ? `, Device: ${clientDeviceId.slice(0, 12)}` : ''}).`,
      );
      saveDb(db);
      broadcastToAdmins({
        type: 'data:sync',
        message: `Security Alert: Multi-account login blocked for ${user.name} (${collisions.length + 1} accounts suspended).`,
      });
      res.status(403).json({
        error:
          'Account blocked: Multiple accounts detected from the same IP address or device. Self-referrals and multi-accounting are prohibited.',
        code: 'MULTI_ACCOUNT_BLOCKED',
      });
      return;
    }

    if (user.status !== 'active') {
      saveDb(db);
      res.status(403).json({
        error: user.suspiciousReason
          ? `Account blocked: ${user.suspiciousReason}. Please contact Customer Support.`
          : 'Your account is suspended. Please contact Customer Support.',
        code: 'ACCOUNT_SUSPENDED',
      });
      return;
    }

    saveDb(db);
    const pub = toPublicUser(user);
    res.json({ user: pub, token: issueSessionToken(pub) });
  });

  app.post('/api/auth/forgot-password', (req, res) => {
    const email = sanitizeString(req.body?.email, 160).toLowerCase();
    if (!isValidEmail(email)) {
      res.status(400).json({ error: 'Enter a valid email address.' });
      return;
    }
    let testResetToken: string | null = null;
    mutateDb((db) => {
      const user = db.users.find((u) => u.email.toLowerCase() === email);
      if (!user) return;
      db.resetTokens = db.resetTokens.filter((t) => t.email !== email && t.expiresAt > Date.now());
      const token = crypto.randomBytes(4).toString('hex').toUpperCase();
      db.resetTokens.push({ email, token, expiresAt: Date.now() + 15 * 60 * 1000 });
      if (db.settings.testingModeBanner) {
        testResetToken = token;
      }
    });
    res.json({
      ok: true,
      message: 'If this email is registered, a password reset code has been generated.',
      ...(testResetToken ? { testResetCode: testResetToken } : {}),
    });
  });

  app.post('/api/auth/reset-password', (req, res) => {
    const email = sanitizeString(req.body?.email, 160).toLowerCase();
    const code = sanitizeString(req.body?.code, 32).toUpperCase();
    const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';
    const confirmPassword = typeof req.body?.confirmPassword === 'string' ? req.body.confirmPassword : newPassword;

    if (!isValidEmail(email) || !code || newPassword.length < 6) {
      res.status(400).json({ error: 'Provide email, reset code, and new password (minimum 6 characters).' });
      return;
    }
    if (newPassword !== confirmPassword) {
      res.status(400).json({ error: 'Passwords do not match.' });
      return;
    }

    try {
      mutateDb((db) => {
        const idx = db.resetTokens.findIndex(
          (t) => t.email === email && t.token === code && t.expiresAt > Date.now(),
        );
        if (idx === -1) {
          throw Object.assign(new Error('Invalid or expired password reset code.'), { status: 400 });
        }
        const user = db.users.find((u) => u.email.toLowerCase() === email);
        if (!user) throw Object.assign(new Error('Account not found.'), { status: 404 });

        const { hash, salt } = hashSecret(newPassword);
        user.passwordHash = hash;
        user.passwordSalt = salt;
        db.resetTokens.splice(idx, 1);
      });
      res.json({ ok: true, message: 'Password reset successful. You can now sign in.' });
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Could not reset password.' });
    }
  });

  app.post('/api/auth/logout', requireAuth, (req: AuthRequest, res) => {
    if (req.authToken) revokeSessionToken(req.authToken);
    res.json({ ok: true });
  });

  // =========================================================================
  // MEMBER DASHBOARD & WORKFLOWS
  // =========================================================================
  app.get('/api/user/dashboard', requireMember, (req: AuthRequest, res) => {
    const db = loadDb();
    res.json(buildUserDashboardPayload(db, req.authUser!.id));
  });

  app.post('/api/user/verify/request', requireMember, (req: AuthRequest, res) => {
    const channel = req.body?.channel === 'phone' ? 'phone' : 'email';
    const code = String(crypto.randomInt(100000, 999999));
    let testMode = false;
    mutateDb((db) => {
      testMode = db.settings.testingModeBanner;
      db.verifications = db.verifications.filter(
        (v) => !(v.userId === req.authUser!.id && v.channel === channel) && v.expiresAt > Date.now(),
      );
      db.verifications.push({
        userId: req.authUser!.id,
        channel,
        code,
        expiresAt: Date.now() + 10 * 60 * 1000,
      });
    });
    res.json({
      ok: true,
      channel,
      ...(testMode ? { testVerificationCode: code } : {}),
    });
  });

  app.post('/api/user/verify/confirm', requireMember, (req: AuthRequest, res) => {
    const channel = req.body?.channel === 'phone' ? 'phone' : 'email';
    const code = sanitizeString(req.body?.code, 10);
    try {
      const payload = mutateDb((db) => {
        const idx = db.verifications.findIndex(
          (v) => v.userId === req.authUser!.id && v.channel === channel && v.code === code && v.expiresAt > Date.now(),
        );
        if (idx === -1) {
          throw Object.assign(new Error('Invalid or expired verification code.'), { status: 400 });
        }
        const user = db.users.find((u) => u.id === req.authUser!.id);
        if (!user) throw Object.assign(new Error('Account not found.'), { status: 404 });
        if (channel === 'email') user.emailVerified = true;
        else user.phoneVerified = true;
        db.verifications.splice(idx, 1);
        return buildUserDashboardPayload(db, user.id);
      });
      res.json(payload);
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Verification failed.' });
    }
  });

  app.post('/api/user/deposits', requireMember, (req: AuthRequest, res) => {
    const methodId = sanitizeString(req.body?.methodId, 80);
    const amount = sanitizePositiveNumber(req.body?.amount, 1_000_000);
    const trxId = sanitizeString(req.body?.trxId, 100).toUpperCase();
    const userNote = sanitizeString(req.body?.userNote, 300);
    const screenshotDataUrl = req.body?.screenshotDataUrl;

    if (!methodId || !amount || !trxId) {
      res.status(400).json({ error: 'Payment method, fixed amount, and TRX ID are required.' });
      return;
    }

    try {
      const screenshotFile = screenshotDataUrl ? saveUploadedImage(screenshotDataUrl, 'dep') : '';
      if (!screenshotFile) {
        res.status(400).json({ error: 'Please upload your payment receipt screenshot (PNG, JPG, or WebP).' });
        return;
      }

      const payload = mutateDb((db) => {
        const user = db.users.find((u) => u.id === req.authUser!.id);
        if (!user) throw Object.assign(new Error('Account not found.'), { status: 404 });
        const method = db.paymentMethods.find((m) => m.id === methodId && m.active);
        if (!method) throw Object.assign(new Error('Selected payment method is currently disabled.'), { status: 400 });

        if (!db.settings.fixedDepositAmounts.includes(amount)) {
          throw Object.assign(
            new Error(`Please choose one of the supported deposit amounts: ${db.settings.fixedDepositAmounts.map((a) => `Rs ${a}`).join(', ')}.`),
            { status: 400 },
          );
        }

        // Prevent duplicate TRX IDs across the entire database
        if (db.deposits.some((d) => d.trxId.toUpperCase() === trxId)) {
          throw Object.assign(new Error('This Transaction ID (TRX ID) has already been submitted.'), { status: 409 });
        }

        const now = nowIso();
        const requestId = makeReadableId('DEP');
        const dep = {
          id: makeId('dep'),
          requestId,
          userId: user.id,
          userName: user.name,
          userEmail: user.email,
          userPhone: user.phone,
          methodId: method.id,
          methodNameEn: method.nameEn,
          methodNameUr: method.nameUr,
          amount,
          trxId,
          screenshotFile,
          userNote,
          status: 'pending' as DepositStatus,
          adminNote: '',
          createdAt: now,
          updatedAt: now,
          processedAt: null,
          processedBy: null,
        };
        db.deposits.unshift(dep);

        pushTransaction(db, {
          userId: user.id,
          userName: user.name,
          userEmail: user.email,
          userPhone: user.phone,
          type: 'deposit',
          amount,
          direction: 'credit',
          wallet: 'deposit',
          status: 'pending',
          descriptionEn: `Deposit ${requestId} via ${method.nameEn} (TRX: ${trxId})`,
          descriptionUr: `${method.nameUr} ڈپازٹ ${requestId} (TRX: ${trxId})`,
          referenceId: requestId,
        });

        pushNotification(
          db,
          user.id,
          'Deposit Pending Review',
          'ڈپازٹ زیر التواء',
          `Request ${requestId} for Rs ${amount.toLocaleString()} is pending review (normally within 24 hours).`,
          `درخواست ${requestId} (Rs ${amount.toLocaleString()}) 24 گھنٹوں کے اندر جائزے کے لیے زیر التواء ہے۔`,
        );

        return buildUserDashboardPayload(db, user.id);
      });
      const latestDep = payload.deposits[0];
      broadcastToAdmins({
        type: 'deposit:created',
        id: latestDep?.requestId,
        amount: latestDep?.amount,
        message: latestDep
          ? `New Pending Deposit ${latestDep.requestId} — Rs ${latestDep.amount.toLocaleString()} from ${latestDep.userName}`
          : 'New Pending Deposit Request received.',
      });
      res.status(201).json(payload);
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Deposit submission failed.' });
    }
  });

  app.post('/api/user/plans/purchase', requireMember, (req: AuthRequest, res) => {
    const planId = sanitizeString(req.body?.planId, 80);
    const idempotencyKey = sanitizeString(req.body?.idempotencyKey, 120);
    if (!planId) {
      res.status(400).json({ error: 'Please select a VIP plan.' });
      return;
    }

    try {
      const result = mutateDb((db) => {
        const user = db.users.find((u) => u.id === req.authUser!.id);
        if (!user) throw Object.assign(new Error('Account not found.'), { status: 404 });
        const plan = db.plans.find((p) => p.id === planId && p.active);
        if (!plan) throw Object.assign(new Error('This VIP plan is currently inactive.'), { status: 404 });

        // 1. Idempotency key deduplication (blocks network retries & duplicate requests)
        if (idempotencyKey) {
          const existingByKey = db.purchases.find(
            (p) => p.userId === user.id && p.idempotencyKey === idempotencyKey,
          );
          if (existingByKey) {
            return {
              payload: buildUserDashboardPayload(db, user.id),
              purchase: existingByKey,
              deduplicated: true,
            };
          }
        }

        // 2. Rapid duplicate-click guard (same user + same plan within 5 seconds)
        const fiveSecondsAgo = Date.now() - 5000;
        const recentSamePlan = db.purchases.find(
          (p) =>
            p.userId === user.id &&
            p.planId === plan.id &&
            new Date(p.purchasedAt).getTime() >= fiveSecondsAgo,
        );
        if (recentSamePlan) {
          throw Object.assign(
            new Error('Duplicate purchase blocked: this plan was just activated. Please refresh.'),
            { status: 409 },
          );
        }

        if (user.depositBalance < plan.price) {
          throw Object.assign(
            new Error(`Insufficient Deposit Balance. Rs ${plan.price.toLocaleString()} required for ${plan.nameEn}.`),
            { status: 400 },
          );
        }

        const now = new Date();
        const purchasedAt = now.toISOString();
        const expiresAt = new Date(now.getTime() + plan.durationDays * 86400000).toISOString();

        user.depositBalance = roundMoney(user.depositBalance - plan.price);
        user.activePlanId = plan.id;
        user.activePlanNameEn = plan.nameEn;
        user.activePlanNameUr = plan.nameUr;
        user.planPurchasedAt = purchasedAt;
        user.planExpiresAt = expiresAt;

        const pur = {
          id: makeReadableId('PLN'),
          userId: user.id,
          userName: user.name,
          userEmail: user.email,
          planId: plan.id,
          planNameEn: plan.nameEn,
          planNameUr: plan.nameUr,
          price: plan.price,
          durationDays: plan.durationDays,
          dailyAdLimit: plan.dailyAdLimit,
          purchasedAt,
          expiresAt,
          ...(idempotencyKey ? { idempotencyKey } : {}),
        };
        db.purchases.unshift(pur);

        pushTransaction(db, {
          userId: user.id,
          userName: user.name,
          userEmail: user.email,
          userPhone: user.phone,
          type: 'plan_purchase',
          amount: plan.price,
          direction: 'debit',
          wallet: 'deposit',
          status: 'completed',
          descriptionEn: `Purchased ${plan.nameEn} (${plan.durationDays} days)`,
          descriptionUr: `${plan.nameUr} خریدا گیا (${plan.durationDays} دن)`,
          referenceId: pur.id,
        });

        pushNotification(
          db,
          user.id,
          'VIP Plan Activated',
          'وی آئی پی پلان فعال ہو گیا',
          `${plan.nameEn} is active until ${expiresAt.slice(0, 10)}.`,
          `${plan.nameUr} مورخہ ${expiresAt.slice(0, 10)} تک فعال ہے۔`,
        );

        return {
          payload: buildUserDashboardPayload(db, user.id),
          purchase: pur,
          deduplicated: false,
        };
      });

      if (!result.deduplicated) {
        broadcastToAdmins({
          type: 'plan:purchased',
          id: result.purchase.id,
          amount: result.purchase.price,
          message: `Plan Purchased: ${result.purchase.userName} activated ${result.purchase.planNameEn} (${result.purchase.id})`,
        });
      }

      res.status(result.deduplicated ? 200 : 201).json({
        ...result.payload,
        latestPurchase: result.purchase,
        deduplicated: result.deduplicated,
      });
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Could not purchase plan.' });
    }
  });

  // Automated Plan-Matched 10-Second Advertisement Session Start
  app.post('/api/user/ads/start', requireMember, (req: AuthRequest, res) => {
    const adId = sanitizeString(req.body?.adId, 80);
    if (!adId) {
      res.status(400).json({ error: 'Advertisement ID is required.' });
      return;
    }
    try {
      const session = mutateDb((db) => {
        const user = db.users.find((u) => u.id === req.authUser!.id);
        if (!user) throw Object.assign(new Error('Account not found.'), { status: 404 });
        const ad = db.ads.find((a) => a.id === adId && a.active && !a.isSample);
        if (!ad) throw Object.assign(new Error('Advertisement not found or inactive.'), { status: 404 });

        if (!isPlanCurrentlyActive(toPublicUser(user))) {
          throw Object.assign(new Error('Please activate a VIP plan to receive automated 10-second ads.'), { status: 400 });
        }
        const activePlan = db.plans.find((p) => p.id === user.activePlanId) || null;
        if (!activePlan) {
          throw Object.assign(new Error('Active VIP plan not found.'), { status: 400 });
        }
        if (ad.eligiblePlanIds.length > 0 && !ad.eligiblePlanIds.includes(activePlan.id)) {
          throw Object.assign(new Error('Your current plan is not eligible for this advertisement.'), { status: 403 });
        }

        const nowMs = Date.now();
        const cycleState = computeAdCycleState(db, toPublicUser(user), activePlan, nowMs);
        if (cycleState.locked || cycleState.adsClaimedInCycle >= activePlan.dailyAdLimit) {
          const hrs = Math.floor(cycleState.nextAdCountdownSeconds / 3600);
          const mins = Math.ceil((cycleState.nextAdCountdownSeconds % 3600) / 60);
          const waitText = hrs > 0 ? `${hrs}h ${mins}m` : `${mins}m`;
          throw Object.assign(
            new Error(
              `Ad viewing is locked for your current 24-hour cycle. Next daily ads unlock in ${waitText}.`,
            ),
            {
              status: 403,
              code: 'AD_CYCLE_LOCKED',
              nextAdCountdownSeconds: cycleState.nextAdCountdownSeconds,
              nextAdsAvailableAt: cycleState.nextAdsAvailableAt,
            },
          );
        }

        const requiredSeconds = 10;
        db.adSessions = db.adSessions.filter((s) => Date.now() - s.startedAt < 60 * 60 * 1000 && !s.used);
        const sess = {
          id: makeId('adsess'),
          userId: user.id,
          adId: ad.id,
          startedAt: Date.now(),
          requiredSeconds,
          used: false,
        };
        db.adSessions.push(sess);
        return { sessionId: sess.id, durationSeconds: requiredSeconds };
      });
      res.status(201).json(session);
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Could not start advertisement.' });
    }
  });

  app.post('/api/user/ads/claim', requireMember, (req: AuthRequest, res) => {
    const adId = sanitizeString(req.body?.adId, 80);
    const sessionId = sanitizeString(req.body?.sessionId, 80);
    if (!adId || !sessionId) {
      res.status(400).json({ error: 'Advertisement view verification session is required.' });
      return;
    }

    try {
      const payload = mutateDb((db) => {
        const user = db.users.find((u) => u.id === req.authUser!.id);
        if (!user) throw Object.assign(new Error('Account not found.'), { status: 404 });
        const ad = db.ads.find((a) => a.id === adId && a.active && !a.isSample);
        if (!ad) throw Object.assign(new Error('Advertisement not found or inactive.'), { status: 404 });

        const sess = db.adSessions.find(
          (s) => s.id === sessionId && s.userId === user.id && s.adId === ad.id && !s.used,
        );
        if (!sess) {
          throw Object.assign(new Error('Invalid or already claimed advertisement session.'), { status: 400 });
        }
        const elapsedSeconds = (Date.now() - sess.startedAt) / 1000;
        if (elapsedSeconds < sess.requiredSeconds - 0.5) {
          throw Object.assign(
            new Error(`Please view the advertisement for the full ${sess.requiredSeconds} seconds before claiming.`),
            { status: 400 },
          );
        }

        if (!isPlanCurrentlyActive(toPublicUser(user))) {
          throw Object.assign(new Error('Your VIP plan has expired. Purchase a new plan to continue.'), { status: 400 });
        }
        const activePlan = db.plans.find((p) => p.id === user.activePlanId);
        if (!activePlan) throw Object.assign(new Error('Active plan not found.'), { status: 400 });
        if (ad.eligiblePlanIds.length > 0 && !ad.eligiblePlanIds.includes(activePlan.id)) {
          throw Object.assign(new Error('Your current plan is not eligible for this advertisement.'), { status: 403 });
        }

        const claimMs = Date.now();
        const claimIso = new Date(claimMs).toISOString();
        const day = todayKey();
        const cycleState = computeAdCycleState(db, toPublicUser(user), activePlan, claimMs);
        if (cycleState.locked || cycleState.adsClaimedInCycle >= activePlan.dailyAdLimit) {
          throw Object.assign(
            new Error(`Daily advertisement limit reached (${activePlan.dailyAdLimit}/${activePlan.dailyAdLimit}). Next ads unlock in 24 hours.`),
            { status: 403, code: 'AD_CYCLE_LOCKED' },
          );
        }

        const baseAdsCount = Math.max(1, db.ads.filter((a) => a.active && !a.isSample).length);
        const effectiveCap = Math.max(
          activePlan.dailyAdLimit > baseAdsCount ? Math.ceil(activePlan.dailyAdLimit / baseAdsCount) : 1,
          ad.dailyCapPerUser || 1,
        );
        const adClaimsInCycle = cycleState.claimsInCycle.filter((r) => r.adId === ad.id).length;
        if (adClaimsInCycle >= effectiveCap) {
          throw Object.assign(new Error('You have already claimed this advertisement in the current 24-hour cycle.'), { status: 400 });
        }

        const rewardAmount = activePlan.rewardPerAd > 0 ? activePlan.rewardPerAd : ad.rewardAmount;
        if (rewardAmount <= 0) {
          throw Object.assign(new Error('This plan currently has no reward rate configured.'), { status: 400 });
        }

        sess.used = true;
        user.rewardWallet = roundMoney(user.rewardWallet + rewardAmount);
        user.totalRewardsEarned = roundMoney(user.totalRewardsEarned + rewardAmount);
        ad.totalClaims += 1;

        const txId = makeReadableId('RW');
        db.rewards.unshift({
          id: makeId('rew'),
          transactionId: txId,
          userId: user.id,
          userName: user.name,
          userEmail: user.email,
          adId: ad.id,
          adTitleEn: ad.titleEn,
          adTitleUr: ad.titleUr,
          amount: rewardAmount,
          isSample: false,
          verificationStatus: 'verified',
          claimedAt: claimIso,
          dayKey: day,
        });

        // Update rolling 24-hour cycle timestamps
        const claimsBefore = cycleState.adsClaimedInCycle;
        if (claimsBefore === 0) {
          user.adCycleStartedAt = claimIso;
          user.nextAdsAvailableAt = null;
          user.adLockedAfterWithdrawalAt = null;
        }
        const newTotalInCycle = claimsBefore + 1;
        if (newTotalInCycle >= activePlan.dailyAdLimit) {
          // Exact completion timestamp anchors the 24-hour rolling unlock for the next day
          user.lastAdsCompletedAt = claimIso;
          user.nextAdsAvailableAt = new Date(claimMs + ROLLING_AD_CYCLE_MS).toISOString();
          user.adCycleStartedAt = null;
          user.adLockedAfterWithdrawalAt = null;
        }

        pushTransaction(db, {
          userId: user.id,
          userName: user.name,
          userEmail: user.email,
          userPhone: user.phone,
          type: 'ad_reward',
          amount: rewardAmount,
          direction: 'credit',
          wallet: 'reward',
          status: 'completed',
          descriptionEn: `Automated plan ad earned for "${ad.titleEn}" (${txId})`,
          descriptionUr: `"${ad.titleUr}" خودکار اشتہار کی آمدنی (${txId})`,
          referenceId: txId,
        });

        pushNotification(
          db,
          user.id,
          'Ad Earning Credited',
          'اشتہار کی آمدنی شامل ہو گئی',
          `Rs ${rewardAmount.toLocaleString()} credited to your Reward Wallet (${txId}).`,
          `Rs ${rewardAmount.toLocaleString()} آپ کے ریوارڈ والٹ میں شامل کر دیے گئے۔`,
        );

        return {
          claimedAmount: rewardAmount,
          isSample: false,
          dashboard: buildUserDashboardPayload(db, user.id),
        };
      });
      res.status(201).json(payload);
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Could not verify reward claim.' });
    }
  });

  app.post('/api/user/withdrawals', requireMember, (req: AuthRequest, res) => {
    const bodyMethodId = sanitizeString(req.body?.methodId, 80);
    const amount = sanitizePositiveNumber(req.body?.amount, 1_000_000);
    const bodyHolder = sanitizeString(req.body?.accountHolderName, 100);
    const bodyAccount = sanitizeString(req.body?.accountNumber, 80);
    const bodyBankName = sanitizeString(req.body?.bankName, 100);

    if (!amount) {
      res.status(400).json({ error: 'Withdrawal amount is required.' });
      return;
    }

    try {
      const payload = mutateDb((db) => {
        const user = db.users.find((u) => u.id === req.authUser!.id);
        if (!user) throw Object.assign(new Error('Account not found.'), { status: 404 });

        const methodId = bodyMethodId || user.payoutMethodId || db.paymentMethods.find((m) => m.active)?.id || '';
        const method = db.paymentMethods.find((m) => m.id === methodId && m.active);
        if (!method) throw Object.assign(new Error('Selected payout method is unavailable.'), { status: 400 });

        const accountHolderName = bodyHolder || user.payoutAccountTitle || user.name;
        const accountNumber = bodyAccount || user.payoutAccountNumber || user.phone;
        const bankName = bodyBankName || user.payoutBankName || method.nameEn;

        if (!accountHolderName || !accountNumber) {
          throw Object.assign(new Error('Please configure your permanent withdrawal account details in Profile settings first.'), { status: 400 });
        }

        const minW = db.settings.minWithdrawal || 20;
        const maxW = db.settings.maxWithdrawal || 10000;
        if (amount < minW || amount > maxW) {
          throw Object.assign(
            new Error(`Withdrawal amount must be between Rs ${minW.toLocaleString()} and Rs ${maxW.toLocaleString()}.`),
            { status: 400 },
          );
        }

        // Single pending withdrawal restriction (cannot stack multiple open requests)
        const hasPendingWithdrawal = db.withdrawals.some(
          (w) => w.userId === user.id && (w.status === 'pending' || w.status === 'approved'),
        );
        if (hasPendingWithdrawal) {
          throw Object.assign(
            new Error('You already have a pending withdrawal request. Wait for approval before submitting another.'),
            { status: 409, code: 'PENDING_WITHDRAWAL_EXISTS' },
          );
        }

        // Strict 12-hour withdrawal cooldown: max 1 withdrawal every 12 hours per user
        const cooldown = computeWithdrawalCooldown(db, user.id);
        if (cooldown.blocked) {
          const hrs = Math.floor(cooldown.remainingSeconds / 3600);
          const mins = Math.ceil((cooldown.remainingSeconds % 3600) / 60);
          const waitLabel = hrs > 0 ? `${hrs}h ${mins}m` : `${mins}m`;
          throw Object.assign(
            new Error(
              `Withdrawal limit reached: You can only request 1 withdrawal every ${Math.round(WITHDRAWAL_COOLDOWN_MS / 3600000)} hours. Please wait ${waitLabel} before trying again.`,
            ),
            {
              status: 429,
              code: 'WITHDRAWAL_COOLDOWN_ACTIVE',
              remainingSeconds: cooldown.remainingSeconds,
              nextEligibleAt: cooldown.nextEligibleAt,
            },
          );
        }

        // Automated withdrawal validation for VIP 1,000 / 3,000 / 5,000 / 8,000 / 10,000 (excluding VIP 200 & VIP 500):
        // 1. First 5 withdrawals are permitted with zero referral restrictions.
        // 2. Starting on the 6th withdrawal (and every subsequent withdrawal), require 1 new unused referred member
        //    whose approved deposits meet or exceed the user's current plan tier (>= 1,000 PKR).
        // 3. Submitting that unlocked withdrawal consumes that referral, resetting the counter for the next withdrawal.
        const currentPlan = db.plans.find((p) => p.id === user.activePlanId) || null;
        let matchedUnlockReferral = null;
        let requiredTier = 0;
        if (currentPlan && WITHDRAWAL_GATE_PRICES.has(Number(currentPlan.price))) {
          const nonRejectedCount = db.withdrawals.filter(
            (w) => w.userId === user.id && w.status !== 'rejected',
          ).length;
          if (nonRejectedCount >= FREE_WITHDRAWALS_BEFORE_REFERRAL_GATE) {
            requiredTier = Math.max(1000, Number(currentPlan.price));
            matchedUnlockReferral = findQualifyingUnusedReferralForTier(db, user.id, requiredTier);
            if (!matchedUnlockReferral) {
              throw Object.assign(new Error('Add 1 member to unlock withdrawal'), {
                status: 403,
                code: 'REFERRAL_UNLOCK_REQUIRED',
                requiredTier,
                requiredPlanNameEn: currentPlan.nameEn,
                requiredPlanNameUr: currentPlan.nameUr,
              });
            }
          }
        }

        if (user.rewardWallet < amount) {
          throw Object.assign(new Error('Insufficient available Reward Wallet balance.'), { status: 400 });
        }

        // Atomic hold
        user.rewardWallet = roundMoney(user.rewardWallet - amount);
        user.pendingWithdrawalAmount = roundMoney((user.pendingWithdrawalAmount || 0) + amount);

        const now = nowIso();
        const wdId = makeId('wd');
        const requestId = makeReadableId('WD');
        db.withdrawals.unshift({
          id: wdId,
          requestId,
          userId: user.id,
          userName: user.name,
          userEmail: user.email,
          userPhone: user.phone,
          methodId: method.id,
          methodNameEn: method.nameEn,
          methodNameUr: method.nameUr,
          bankName,
          accountHolderName,
          accountNumber,
          amount,
          status: 'pending' as WithdrawalStatus,
          payoutRef: '',
          adminNote: '',
          createdAt: now,
          updatedAt: now,
          processedAt: null,
          processedBy: null,
        });

        // Consume this qualifying referral so the counter resets and the next withdrawal requires another new member
        if (matchedUnlockReferral) {
          matchedUnlockReferral.consumedByWithdrawalId = wdId;
          matchedUnlockReferral.consumedAt = now;
          matchedUnlockReferral.consumedTierPrice = requiredTier;
        }

        // Immediately lock the ad viewing section upon withdrawal after daily ad completion
        const adCycleState = computeAdCycleState(db, toPublicUser(user), currentPlan);
        if (adCycleState.locked || (currentPlan && adCycleState.adsClaimedInCycle >= currentPlan.dailyAdLimit)) {
          user.lastAdsCompletedAt = user.lastAdsCompletedAt || now;
          user.nextAdsAvailableAt =
            user.nextAdsAvailableAt || new Date(Date.now() + ROLLING_AD_CYCLE_MS).toISOString();
          user.adLockedAfterWithdrawalAt = now;
        }

        pushTransaction(db, {
          userId: user.id,
          userName: user.name,
          userEmail: user.email,
          userPhone: user.phone,
          type: 'withdrawal_request',
          amount,
          direction: 'debit',
          wallet: 'reward',
          status: 'pending',
          descriptionEn: `Withdrawal hold ${requestId} via ${method.nameEn}`,
          descriptionUr: `${method.nameUr} ودڈرا درخواست ${requestId}`,
          referenceId: requestId,
        });

        pushNotification(
          db,
          user.id,
          'Withdrawal Request Submitted',
          'ودڈرا درخواست جمع ہو گئی',
          `Request ${requestId} for Rs ${amount.toLocaleString()} is pending review (normally processed within 24 hours).`,
          `درخواست ${requestId} (Rs ${amount.toLocaleString()}) 24 گھنٹوں کے اندر جائزے کے لیے زیر التواء ہے۔`,
        );

        return buildUserDashboardPayload(db, user.id);
      });
      const latestWd = payload.withdrawals[0];
      broadcastToAdmins({
        type: 'withdrawal:created',
        id: latestWd?.requestId,
        amount: latestWd?.amount,
        message: latestWd
          ? `New Withdrawal Request ${latestWd.requestId} — Rs ${latestWd.amount.toLocaleString()}`
          : 'New withdrawal request submitted.',
      });
      res.status(201).json(payload);
    } catch (err: unknown) {
      const e = err as {
        status?: number;
        message?: string;
        code?: string;
        requiredTier?: number;
        requiredPlanNameEn?: string;
        requiredPlanNameUr?: string;
        remainingSeconds?: number;
        nextEligibleAt?: string | null;
      };
      res.status(e.status || 400).json({
        error: e.message || 'Withdrawal request failed.',
        ...(e.code ? { code: e.code } : {}),
        ...(typeof e.requiredTier === 'number' ? { requiredTier: e.requiredTier } : {}),
        ...(e.requiredPlanNameEn ? { requiredPlanNameEn: e.requiredPlanNameEn } : {}),
        ...(e.requiredPlanNameUr ? { requiredPlanNameUr: e.requiredPlanNameUr } : {}),
        ...(typeof e.remainingSeconds === 'number' ? { remainingSeconds: e.remainingSeconds } : {}),
        ...(e.nextEligibleAt ? { nextEligibleAt: e.nextEligibleAt } : {}),
      });
    }
  });

  // 15-Day Salary Program Claim (VIP 3,000 / 5,000 / 8,000 / 10,000 with 10 referrals after 15 days)
  app.post('/api/user/salary/claim', requireMember, (req: AuthRequest, res) => {
    try {
      const result = mutateDb((db) => {
        const user = db.users.find((u) => u.id === req.authUser!.id);
        if (!user) throw Object.assign(new Error('Account not found.'), { status: 404 });
        const pub = toPublicUser(user);
        const activePlan = isPlanCurrentlyActive(pub)
          ? db.plans.find((p) => p.id === user.activePlanId) || null
          : null;
        const info = computeSalaryInfo(db, pub, activePlan);
        if (!info.eligible || !activePlan || !info.cycleKey) {
          throw Object.assign(
            new Error('15-day salary is available on active VIP 3,000, 5,000, 8,000, and 10,000 plans.'),
            { status: 400 },
          );
        }
        if (info.alreadyClaimed) {
          throw Object.assign(new Error('You have already claimed the salary for this plan cycle.'), { status: 409 });
        }
        if (info.referralCount < info.referralsRequired) {
          throw Object.assign(
            new Error(`Add ${info.referralsNeeded} more member${info.referralsNeeded === 1 ? '' : 's'} to unlock your 15-day salary.`),
            { status: 400 },
          );
        }
        if (info.daysElapsed < info.daysRequired) {
          throw Object.assign(
            new Error(`Salary unlocks in ${info.daysRemaining} day${info.daysRemaining === 1 ? '' : 's'}.`),
            { status: 400 },
          );
        }

        const amount = info.salaryAmount || getPlanSalaryAmount(activePlan);
        if (amount <= 0) {
          throw Object.assign(new Error('No salary configured for this plan tier.'), { status: 400 });
        }

        if (!Array.isArray(db.salaryClaims)) db.salaryClaims = [];
        const claimId = makeReadableId('SAL');
        const now = nowIso();
        db.salaryClaims.unshift({
          id: claimId,
          userId: user.id,
          userName: user.name,
          userEmail: user.email,
          planId: activePlan.id,
          planNameEn: activePlan.nameEn,
          planNameUr: activePlan.nameUr,
          cycleKey: info.cycleKey,
          amount,
          referralCountAtClaim: info.referralCount,
          claimedAt: now,
        });

        user.rewardWallet = roundMoney(user.rewardWallet + amount);
        user.totalRewardsEarned = roundMoney(user.totalRewardsEarned + amount);

        pushTransaction(db, {
          userId: user.id,
          userName: user.name,
          userEmail: user.email,
          userPhone: user.phone,
          type: 'salary_payout',
          amount,
          direction: 'credit',
          wallet: 'reward',
          status: 'completed',
          descriptionEn: `15-day salary credited for ${activePlan.nameEn} (${claimId})`,
          descriptionUr: `${activePlan.nameUr} کے لیے 15 دن کی سیلری جمع ہو گئی (${claimId})`,
          referenceId: claimId,
        });

        pushNotification(
          db,
          user.id,
          '15-Day Salary Credited!',
          '15 دن کی سیلری جمع ہو گئی!',
          `Rs ${amount.toLocaleString()} salary for ${activePlan.nameEn} added to your Reward Wallet (${claimId}).`,
          `${activePlan.nameUr} کی سیلری Rs ${amount.toLocaleString()} آپ کے ریوارڈ والٹ میں شامل کر دی گئی۔`,
        );

        return {
          claimedAmount: amount,
          dashboard: buildUserDashboardPayload(db, user.id),
        };
      });
      res.status(201).json(result);
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Could not claim salary.' });
    }
  });

  app.post('/api/user/support', requireMember, (req: AuthRequest, res) => {
    const categoryRaw = sanitizeString(req.body?.category, 40) as SupportCategory;
    const category = VALID_SUPPORT_CATEGORIES.includes(categoryRaw) ? categoryRaw : 'Other';
    const subject = sanitizeString(req.body?.subject, 120);
    const message = sanitizeString(req.body?.message, 1000);
    const attachmentDataUrl = req.body?.attachmentDataUrl;

    if (subject.length < 3 || message.length < 5) {
      res.status(400).json({ error: 'Please enter a subject and message for Customer Support.' });
      return;
    }

    try {
      const attachmentFile = attachmentDataUrl ? saveUploadedImage(attachmentDataUrl, 'sup') : '';
      const payload = mutateDb((db) => {
        const user = db.users.find((u) => u.id === req.authUser!.id);
        if (!user) throw Object.assign(new Error('Account not found.'), { status: 404 });
        const now = nowIso();
        const ticketNumber = makeReadableId('SUP');
        db.supportTickets.unshift({
          id: makeId('sup'),
          ticketNumber,
          userId: user.id,
          userName: user.name,
          userEmail: user.email,
          userPhone: user.phone,
          category,
          subject,
          message,
          attachmentFile,
          status: 'pending' as SupportStatus,
          adminReply: '',
          messages: [
            {
              id: makeId('smsg'),
              senderRole: 'user',
              senderName: user.name,
              body: message,
              ...(attachmentFile ? { attachmentFile } : {}),
              createdAt: now,
            },
          ],
          repliedAt: null,
          repliedBy: null,
          createdAt: now,
          updatedAt: now,
        });
        pushNotification(
          db,
          user.id,
          'Support Ticket Received',
          'سپورٹ ٹکٹ موصول ہو گیا',
          `Ticket ${ticketNumber} has been logged. Our support team will respond shortly.`,
          `ٹکٹ ${ticketNumber} درج کر لیا گیا ہے۔ ہماری ٹیم جلد جواب دے گی۔`,
        );
        return buildUserDashboardPayload(db, user.id);
      });
      const latestTicket = payload.supportTickets[0];
      broadcastToAdmins({
        type: 'support:created',
        id: latestTicket?.ticketNumber,
        message: latestTicket
          ? `New Support Ticket ${latestTicket.ticketNumber}: ${latestTicket.subject}`
          : 'New customer support ticket received.',
      });
      res.status(201).json(payload);
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Could not submit support request.' });
    }
  });

  app.post('/api/user/support/:id/reply', requireMember, (req: AuthRequest, res) => {
    const message = sanitizeString(req.body?.message, 1000);
    const attachmentDataUrl = req.body?.attachmentDataUrl;

    if (message.length < 2) {
      res.status(400).json({ error: 'Please enter a follow-up message.' });
      return;
    }

    try {
      const attachmentFile = attachmentDataUrl ? saveUploadedImage(attachmentDataUrl, 'sup') : '';
      let ticketNumber = '';
      let senderName = '';
      const payload = mutateDb((db) => {
        const user = db.users.find((u) => u.id === req.authUser!.id);
        if (!user) throw Object.assign(new Error('Account not found.'), { status: 404 });
        const ticket = db.supportTickets.find((t) => t.id === req.params.id && t.userId === user.id);
        if (!ticket) throw Object.assign(new Error('Support ticket not found.'), { status: 404 });
        const now = nowIso();
        if (!Array.isArray(ticket.messages) || ticket.messages.length === 0) {
          ticket.messages = [
            {
              id: `smsg_init_${ticket.id}`,
              senderRole: 'user',
              senderName: ticket.userName,
              body: ticket.message,
              ...(ticket.attachmentFile ? { attachmentFile: ticket.attachmentFile } : {}),
              createdAt: ticket.createdAt,
            },
          ];
          if (ticket.adminReply) {
            ticket.messages.push({
              id: `smsg_rep_${ticket.id}`,
              senderRole: 'admin',
              senderName: ticket.repliedBy || 'Owner Admin',
              body: ticket.adminReply,
              createdAt: ticket.repliedAt || ticket.updatedAt || ticket.createdAt,
            });
          }
        }
        ticket.messages.push({
          id: makeId('smsg'),
          senderRole: 'user',
          senderName: user.name,
          body: message,
          ...(attachmentFile ? { attachmentFile } : {}),
          createdAt: now,
        });
        if (ticket.status === 'resolved') {
          ticket.status = 'pending';
        }
        ticket.updatedAt = now;
        ticketNumber = ticket.ticketNumber;
        senderName = user.name;
        return buildUserDashboardPayload(db, user.id);
      });
      broadcastToAdmins({
        type: 'support:updated',
        id: ticketNumber,
        message: `New reply from ${senderName} on ticket ${ticketNumber}.`,
      });
      res.json(payload);
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Could not send follow-up reply.' });
    }
  });

  app.post('/api/user/notifications/read-all', requireMember, (req: AuthRequest, res) => {
    const payload = mutateDb((db) => {
      for (const n of db.notifications) {
        if (n.userId === req.authUser!.id) n.read = true;
      }
      return buildUserDashboardPayload(db, req.authUser!.id);
    });
    res.json(payload);
  });

  app.patch('/api/user/profile', requireMember, (req: AuthRequest, res) => {
    const name = sanitizeString(req.body?.name, 80);
    const payoutMethodId = sanitizeString(req.body?.payoutMethodId, 80) || null;
    const payoutBankName = sanitizeString(req.body?.payoutBankName, 100);
    const payoutAccountTitle = sanitizeString(req.body?.payoutAccountTitle, 100);
    const payoutAccountNumber = sanitizeString(req.body?.payoutAccountNumber, 80);
    const language = req.body?.language;

    const payload = mutateDb((db) => {
      const user = db.users.find((u) => u.id === req.authUser!.id);
      if (!user) throw new Error('Account not found.');
      if (name && name.length >= 2) user.name = name;
      user.payoutMethodId = payoutMethodId;
      user.payoutBankName = payoutBankName;
      user.payoutAccountTitle = payoutAccountTitle;
      user.payoutAccountNumber = payoutAccountNumber;
      if (language === 'en' || language === 'ur') user.language = language;
      return buildUserDashboardPayload(db, user.id);
    });
    res.json(payload);
  });

  app.post('/api/user/change-password', requireMember, (req: AuthRequest, res) => {
    const currentPassword = typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : '';
    const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';
    if (newPassword.length < 6 || newPassword.length > 128) {
      res.status(400).json({ error: 'New password must be between 6 and 128 characters.' });
      return;
    }
    try {
      mutateDb((db) => {
        const user = db.users.find((u) => u.id === req.authUser!.id);
        if (!user) throw Object.assign(new Error('Account not found.'), { status: 404 });
        if (!verifySecret(currentPassword, user.passwordHash, user.passwordSalt)) {
          throw Object.assign(new Error('Current password is incorrect.'), { status: 401 });
        }
        const { hash, salt } = hashSecret(newPassword);
        user.passwordHash = hash;
        user.passwordSalt = salt;
      });
      res.json({ ok: true });
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Could not update password.' });
    }
  });

  // =========================================================================
  // PRIVATE OWNER ADMIN PANEL API (Strictly Protected by requireAdmin)
  // =========================================================================
  app.get('/api/admin/dashboard', requireAdmin, (_req, res) => {
    res.json(buildAdminDashboardPayload(loadDb()));
  });

  app.patch('/api/admin/users/:id/status', requireAdmin, (req: AuthRequest, res) => {
    const status = req.body?.status === 'suspended' ? 'suspended' : 'active';
    const suspicious = typeof req.body?.suspicious === 'boolean' ? req.body.suspicious : undefined;
    const suspiciousReason = sanitizeString(req.body?.suspiciousReason, 200);
    try {
      const payload = mutateDb((db) => {
        const target = db.users.find((u) => u.id === req.params.id);
        if (!target) throw Object.assign(new Error('Member not found.'), { status: 404 });
        if (typeof req.body?.status === 'string') target.status = status;
        if (suspicious !== undefined) {
          target.suspicious = suspicious;
          target.suspiciousReason = suspicious ? suspiciousReason || 'Flagged by Owner Admin' : '';
        }
        pushAdminLog(
          db,
          req.authEmail || 'owner_admin',
          'MEMBER_UPDATE',
          'user',
          target.id,
          `${target.email} status=${target.status} suspicious=${target.suspicious}.`,
        );
        return buildAdminDashboardPayload(db);
      });
      res.json(payload);
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Update failed.' });
    }
  });

  // Dedicated Admin Referral Tracking, Verification & 15-Day Salary Endpoints
  function findMatchingUsersByQuery(db: ReturnType<typeof loadDb>, rawQuery: string): StoredUser[] {
    const clean = sanitizeString(rawQuery, 160);
    if (!clean) return [];
    const qLower = clean.toLowerCase();
    const qPhone = normalizePhone(clean);

    const exactMatches: StoredUser[] = [];
    const partialMatches: StoredUser[] = [];
    const seen = new Set<string>();

    for (const u of db.users) {
      const idLower = u.id.toLowerCase();
      const emailLower = u.email.toLowerCase();
      const phoneNorm = normalizePhone(u.phone);
      const codeLower = u.referralCode.toLowerCase();
      const nameLower = u.name.toLowerCase();

      const isExact =
        idLower === qLower ||
        emailLower === qLower ||
        codeLower === qLower ||
        nameLower === qLower ||
        (qPhone.length >= 4 && phoneNorm === qPhone);

      if (isExact) {
        exactMatches.push(u);
        seen.add(u.id);
      }
    }

    for (const u of db.users) {
      if (seen.has(u.id)) continue;
      const idLower = u.id.toLowerCase();
      const emailLower = u.email.toLowerCase();
      const phoneNorm = normalizePhone(u.phone);
      const codeLower = u.referralCode.toLowerCase();
      const nameLower = u.name.toLowerCase();

      const isPartial =
        idLower.includes(qLower) ||
        emailLower.includes(qLower) ||
        codeLower.includes(qLower) ||
        nameLower.includes(qLower) ||
        u.phone.toLowerCase().includes(qLower) ||
        (qPhone.length >= 3 && phoneNorm.includes(qPhone));

      if (isPartial) {
        partialMatches.push(u);
        seen.add(u.id);
      }
    }

    return [...exactMatches, ...partialMatches];
  }

  function evaluateMemberSalaryReferrals(
    db: ReturnType<typeof loadDb>,
    userNameInput: string,
    userIdInput: string,
    queryInput = '',
  ): AdminSalaryVerificationReport {
    const cleanUid = sanitizeString(userIdInput, 80);
    const cleanName = sanitizeString(userNameInput, 80);
    const cleanQuery = sanitizeString(queryInput, 160);

    let target: StoredUser | undefined;
    if (cleanUid) {
      target = db.users.find((u) => u.id.toLowerCase() === cleanUid.toLowerCase());
      if (!target) {
        throw Object.assign(new Error(`No member found with UID "${cleanUid}".`), { status: 404 });
      }
      if (cleanName && !target.name.toLowerCase().includes(cleanName.toLowerCase())) {
        throw Object.assign(
          new Error(`UID "${target.id}" belongs to "${target.name}", which does not match entered name "${cleanName}".`),
          { status: 400 },
        );
      }
    } else if (cleanQuery || cleanName) {
      const matches = findMatchingUsersByQuery(db, cleanQuery || cleanName);
      target = matches[0];
      if (!target) {
        throw Object.assign(new Error(`No member found matching "${cleanQuery || cleanName}".`), { status: 404 });
      }
    } else {
      throw Object.assign(new Error('Enter a Name, Phone Number, Email, or UID to search.'), { status: 400 });
    }

    const pub = toPublicUser(target);
    const activePlan = isPlanCurrentlyActive(pub)
      ? db.plans.find((p) => p.id === target.activePlanId) || null
      : null;
    const activePlanPrice = activePlan ? Number(activePlan.price) : 0;
    const hasEligiblePlan = Boolean(activePlan && activePlanPrice >= 3000 && activePlanPrice <= 10000);
    const salaryAmount = getPlanSalaryAmount(activePlan);
    const purchasedMs = target.planPurchasedAt ? new Date(target.planPurchasedAt).getTime() : Date.now();
    const daysElapsed = activePlan ? Math.max(0, Math.floor((Date.now() - purchasedMs) / 86400000)) : 0;
    const daysRequired = 15;
    const cycleKey = activePlan ? `${activePlan.id}:${(target.planPurchasedAt || '').slice(0, 10)}` : '';

    // Map duplicate emails/phones across all users to detect genuine unique accounts
    const emailCounts = new Map<string, number>();
    const phoneCounts = new Map<string, number>();
    for (const u of db.users) {
      const em = u.email.toLowerCase();
      const ph = normalizePhone(u.phone);
      emailCounts.set(em, (emailCounts.get(em) || 0) + 1);
      phoneCounts.set(ph, (phoneCounts.get(ph) || 0) + 1);
    }

    const refRecords = db.referrals.filter((r) => r.referrerId === target.id);
    const referrals: AdminSalaryReferralCheckItem[] = refRecords.map((r) => {
      const refUser = db.users.find((u) => u.id === r.referredId) || null;
      const registeredUnderUserLink = Boolean(
        refUser && refUser.referredBy === target.id && (r.registrationMethod || 'referral_link') === 'referral_link',
      );
      const uniqueEmail = refUser ? (emailCounts.get(refUser.email.toLowerCase()) || 0) === 1 : false;
      const uniquePhone = refUser ? (phoneCounts.get(normalizePhone(refUser.phone)) || 0) === 1 : false;

      let genuineReason = 'Genuine Active Account';
      let isGenuine = true;
      if (!refUser) {
        isGenuine = false;
        genuineReason = 'Account Missing';
      } else if (refUser.status !== 'active') {
        isGenuine = false;
        genuineReason = 'Suspended Account';
      } else if (refUser.suspicious) {
        isGenuine = false;
        genuineReason = refUser.suspiciousReason || 'Flagged Suspicious';
      } else if (!uniqueEmail || !uniquePhone) {
        isGenuine = false;
        genuineReason = 'Duplicate Contact Detected';
      }

      const refDeps = db.deposits.filter((d) => d.userId === r.referredId);
      const approvedDepositTotal = roundMoney(
        refDeps.filter((d) => d.status === 'approved').reduce((acc, d) => acc + d.amount, 0),
      );
      const pendingDepositTotal = roundMoney(
        refDeps.filter((d) => d.status === 'pending').reduce((acc, d) => acc + d.amount, 0),
      );
      const depositInSalaryRange = approvedDepositTotal >= 3000 && approvedDepositTotal <= 10000;
      const meetsUserTierRequirement = Boolean(
        activePlanPrice >= 1000 ? approvedDepositTotal >= activePlanPrice : approvedDepositTotal > 0,
      );
      const refPlan = refUser?.activePlanId ? db.plans.find((p) => p.id === refUser.activePlanId) || null : null;

      return {
        referralRecordId: r.id,
        referredId: r.referredId,
        referredName: refUser?.name || r.referredName,
        referredEmail: refUser?.email || r.referredEmail,
        referredPhone: refUser?.phone || r.referredPhone,
        joinedAt: r.createdAt,
        registrationMethod: r.registrationMethod || 'referral_link',
        registeredUnderUserLink,
        isGenuine,
        genuineReason,
        approvedDepositTotal,
        pendingDepositTotal,
        depositInSalaryRange,
        meetsUserTierRequirement,
        consumedByWithdrawalId: r.consumedByWithdrawalId || null,
        deposits: refDeps.map((d) => ({
          id: d.id,
          requestId: d.requestId,
          amount: d.amount,
          status: d.status,
          methodNameEn: d.methodNameEn,
          trxId: d.trxId,
          createdAt: d.createdAt,
        })),
        activePlanNameEn: refPlan?.nameEn || refUser?.activePlanNameEn || 'None',
        activePlanPrice: refPlan ? Number(refPlan.price) : 0,
      };
    });

    const linkRegisteredCount = referrals.filter((x) => x.registeredUnderUserLink).length;
    const genuineCount = referrals.filter((x) => x.isGenuine).length;
    const qualifyingDepositCount = referrals.filter(
      (x) => x.isGenuine && x.registeredUnderUserLink && x.depositInSalaryRange,
    ).length;
    const totalTeamApprovedDeposits = roundMoney(
      referrals.reduce((acc, x) => acc + x.approvedDepositTotal, 0),
    );
    const meets10MembersRequirement =
      linkRegisteredCount >= 10 && genuineCount >= 10 && qualifyingDepositCount >= 10;

    const approvals = Array.isArray(db.salaryApprovals) ? db.salaryApprovals : [];
    const approvalRecord = cycleKey
      ? approvals.find((a) => a.userId === target.id && a.cycleKey === cycleKey) || null
      : null;

    return {
      targetUser: pub,
      hasEligiblePlan,
      activePlanPrice,
      salaryAmount,
      daysElapsed,
      daysRequired,
      totalReferrals: referrals.length,
      linkRegisteredCount,
      genuineCount,
      qualifyingDepositCount,
      totalTeamApprovedDeposits,
      meets10MembersRequirement,
      alreadyApproved: Boolean(approvalRecord),
      approvalRecord,
      canApproveSalary: Boolean(hasEligiblePlan && meets10MembersRequirement && !approvalRecord),
      referrals,
    };
  }

  app.post('/api/admin/referrals/lookup', requireAdmin, (req: AuthRequest, res) => {
    const query = sanitizeString(req.body?.query, 160);
    const selectedUserId = sanitizeString(req.body?.selectedUserId, 80);
    if (!query && !selectedUserId) {
      res.status(400).json({ error: 'Enter a Name, Phone Number, Email, or UID to search.' });
      return;
    }

    try {
      const db = loadDb();
      let matches = query ? findMatchingUsersByQuery(db, query) : [];
      if (selectedUserId && !matches.some((u) => u.id === selectedUserId)) {
        const direct = db.users.find((u) => u.id.toLowerCase() === selectedUserId.toLowerCase());
        if (direct) matches = [direct, ...matches];
      }
      if (matches.length === 0) {
        res.status(404).json({ error: `No member found matching "${query || selectedUserId}".` });
        return;
      }

      const chosen =
        (selectedUserId ? matches.find((u) => u.id === selectedUserId) : null) || matches[0];
      const report = evaluateMemberSalaryReferrals(db, chosen.name, chosen.id);
      const responsePayload: AdminReferralLookupResponse = {
        matches: matches.slice(0, 20).map(toPublicUser),
        report,
      };
      res.json(responsePayload);
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Referral lookup failed.' });
    }
  });

  app.post('/api/admin/referrals/verify-salary', requireAdmin, (req: AuthRequest, res) => {
    try {
      const db = loadDb();
      const report = evaluateMemberSalaryReferrals(
        db,
        req.body?.userName,
        req.body?.userId,
        req.body?.query,
      );
      res.json(report);
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Verification failed.' });
    }
  });

  app.post('/api/admin/referrals/approve-salary', requireAdmin, (req: AuthRequest, res) => {
    const adminNote = sanitizeString(req.body?.adminNote, 240);
    try {
      const out = mutateDb((db) => {
        const report = evaluateMemberSalaryReferrals(db, req.body?.userName, req.body?.userId);
        if (!report.hasEligiblePlan || !report.targetUser.activePlanId) {
          throw Object.assign(
            new Error('Member must hold an active 3,000 PKR to 10,000 PKR plan to approve salary eligibility.'),
            { status: 400 },
          );
        }
        if (!report.meets10MembersRequirement) {
          throw Object.assign(
            new Error(
              `Verification failed: 10 genuine referrals under their referral link with 3,000–10,000 PKR deposits are required (currently ${report.qualifyingDepositCount}/10).`,
            ),
            { status: 400 },
          );
        }
        if (report.alreadyApproved) {
          throw Object.assign(new Error('Member is already approved for this 15-day salary cycle.'), { status: 409 });
        }

        const activePlan = db.plans.find((p) => p.id === report.targetUser.activePlanId)!;
        const cycleKey = `${activePlan.id}:${(report.targetUser.planPurchasedAt || '').slice(0, 10)}`;
        const now = nowIso();
        const approvalId = makeReadableId('SALV');
        if (!Array.isArray(db.salaryApprovals)) db.salaryApprovals = [];
        db.salaryApprovals.unshift({
          id: approvalId,
          userId: report.targetUser.id,
          userName: report.targetUser.name,
          userEmail: report.targetUser.email,
          planId: activePlan.id,
          planNameEn: activePlan.nameEn,
          planPrice: activePlan.price,
          salaryAmount: report.salaryAmount,
          cycleKey,
          genuineReferralsCount: report.genuineCount,
          qualifyingDepositCount: report.qualifyingDepositCount,
          totalTeamApprovedDeposits: report.totalTeamApprovedDeposits,
          approvedBy: req.authEmail || 'owner_admin',
          adminNote,
          approvedAt: now,
        });

        pushNotification(
          db,
          report.targetUser.id,
          '15-Day Salary Eligibility Approved',
          '15 دن کا تنخواہی نظام منظور ہو گیا',
          `Your 10 referrals (3,000–10,000 PKR) passed admin verification (${approvalId}). You are approved for the 15-day salary system.`,
          `آپ کے 10 ریفرلز کی تصدیق مکمل ہو گئی (${approvalId})۔ آپ کو 15 دن کے تنخواہی نظام کے لیے منظور کر لیا گیا ہے۔`,
        );

        pushAdminLog(
          db,
          req.authEmail || 'owner_admin',
          'SALARY_REFERRAL_APPROVED',
          'salary_verification',
          report.targetUser.id,
          `Approved ${report.targetUser.name} (${report.targetUser.id}) for 15-day salary (${activePlan.nameEn}, ${report.qualifyingDepositCount}/10 verified referrals, team deposits Rs ${report.totalTeamApprovedDeposits}).`,
        );

        const refreshedReport = evaluateMemberSalaryReferrals(db, req.body?.userName, req.body?.userId);
        return {
          report: refreshedReport,
          dashboard: buildAdminDashboardPayload(db),
          targetUserId: report.targetUser.id,
        };
      });

      broadcastToUser(out.targetUserId, {
        type: 'data:sync',
        message: 'Your 10 referrals were verified and approved for the 15-day salary system!',
      });
      res.status(201).json({ report: out.report, dashboard: out.dashboard });
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Could not approve salary verification.' });
    }
  });

  app.post('/api/admin/deposits/:id/decision', requireAdmin, (req: AuthRequest, res) => {
    const decision = req.body?.decision === 'approved' ? 'approved' : req.body?.decision === 'rejected' ? 'rejected' : null;
    const adminNote = sanitizeString(req.body?.adminNote, 240);
    if (!decision) {
      res.status(400).json({ error: 'Decision must be approved or rejected.' });
      return;
    }

    try {
      const payload = mutateDb((db) => {
        const dep = db.deposits.find((d) => d.id === req.params.id);
        if (!dep) throw Object.assign(new Error('Deposit request not found.'), { status: 404 });
        if (dep.status !== 'pending') {
          throw Object.assign(new Error('Duplicate action blocked: deposit already processed.'), { status: 409 });
        }
        const user = db.users.find((u) => u.id === dep.userId);
        if (!user) throw Object.assign(new Error('Member not found.'), { status: 404 });

        const now = nowIso();
        dep.status = decision;
        dep.adminNote = adminNote;
        dep.updatedAt = now;
        dep.processedAt = now;
        dep.processedBy = req.authEmail || 'owner_admin';

        const linkedTx = db.transactions.find((t) => t.referenceId === dep.requestId && t.type === 'deposit');
        if (linkedTx) linkedTx.status = decision === 'approved' ? 'completed' : 'rejected';

        if (decision === 'approved') {
          user.depositBalance = roundMoney(user.depositBalance + dep.amount);
          user.totalDeposited = roundMoney(user.totalDeposited + dep.amount);
          pushNotification(
            db,
            user.id,
            'Deposit Approved',
            'ڈپازٹ منظور ہو گیا',
            `Request ${dep.requestId} (Rs ${dep.amount.toLocaleString()}) credited to Deposit Balance.`,
            `درخواست ${dep.requestId} (Rs ${dep.amount.toLocaleString()}) آپ کے ڈپازٹ بیلنس میں شامل کر دی گئی۔`,
          );

          // Automatic idempotent referral commission (one approved deposit can NEVER pay twice!)
          if (user.referredBy && !db.referralCommissions.some((c) => c.depositId === dep.id)) {
            const referrer = db.users.find((u) => u.id === user.referredBy);
            const rate = Math.max(0, Math.min(50, Number(db.settings.referralCommissionPercent || 0)));
            const commissionAmount = roundMoney((dep.amount * rate) / 100);
            if (referrer && commissionAmount > 0) {
              referrer.rewardWallet = roundMoney(referrer.rewardWallet + commissionAmount);
              referrer.totalRewardsEarned = roundMoney(referrer.totalRewardsEarned + commissionAmount);
              referrer.totalReferralCommission = roundMoney((referrer.totalReferralCommission || 0) + commissionAmount);

              const commId = makeReadableId('RC');
              db.referralCommissions.unshift({
                id: commId,
                referrerId: referrer.id,
                referrerName: referrer.name,
                referrerEmail: referrer.email,
                referredId: user.id,
                referredName: user.name,
                depositId: dep.id,
                depositRequestId: dep.requestId,
                depositAmount: dep.amount,
                commissionRate: rate,
                commissionAmount,
                status: 'paid',
                paidAt: now,
                createdAt: now,
              });

              // Member-safe transaction description (NO referred member's deposit amount leaked!)
              pushTransaction(db, {
                userId: referrer.id,
                userName: referrer.name,
                userEmail: referrer.email,
                userPhone: referrer.phone,
                type: 'referral_commission',
                amount: commissionAmount,
                direction: 'credit',
                wallet: 'reward',
                status: 'completed',
                descriptionEn: `Referral commission credited (${commId})`,
                descriptionUr: `ریفرل کمیشن ریوارڈ والٹ میں جمع ہوا (${commId})`,
                referenceId: commId,
              });

              pushNotification(
                db,
                referrer.id,
                'Referral Commission Credited',
                'ریفرل کمیشن جمع ہو گیا',
                `A referral commission of Rs ${commissionAmount.toLocaleString()} has been added to your Reward Wallet.`,
                `آپ کے ریوارڈ والٹ میں Rs ${commissionAmount.toLocaleString()} ریفرل کمیشن جمع کر دیا گیا ہے۔`,
              );

              pushAdminLog(
                db,
                req.authEmail || 'owner_admin',
                'REFERRAL_COMMISSION_PAID',
                'referral_commission',
                commId,
                `Paid Rs ${commissionAmount} (${rate}%) to ${referrer.email} for approved deposit ${dep.requestId} (${user.email}).`,
              );

              broadcastToUser(referrer.id, {
                type: 'referral:commission',
                id: commId,
                amount: commissionAmount,
                message: `Referral commission of Rs ${commissionAmount.toLocaleString()} credited!`,
              });
            }
          }
          // Check if referrer on VIP 1,000-10,000 unlocked a gated withdrawal (>= 5 non-rejected withdrawals)
          let withdrawalUnlockEvent: { referrerId: string; requiredTier: number; message: string } | null = null;
          if (user.referredBy) {
            const referrer = db.users.find((u) => u.id === user.referredBy);
            const referrerPlan = referrer?.activePlanId
              ? db.plans.find((p) => p.id === referrer.activePlanId) || null
              : null;
            if (referrer && referrerPlan && WITHDRAWAL_GATE_PRICES.has(Number(referrerPlan.price))) {
              const requiredTier = Math.max(1000, Number(referrerPlan.price));
              const nonRejectedCount = db.withdrawals.filter(
                (w) => w.userId === referrer.id && w.status !== 'rejected',
              ).length;
              const approvedTotal = getReferredMemberApprovedDepositTotal(db, user.id);
              const refRec = db.referrals.find(
                (r) => r.referrerId === referrer.id && r.referredId === user.id && !r.consumedByWithdrawalId,
              );
              if (nonRejectedCount >= FREE_WITHDRAWALS_BEFORE_REFERRAL_GATE && refRec && approvedTotal >= requiredTier) {
                pushNotification(
                  db,
                  referrer.id,
                  'Next Withdrawal Unlocked',
                  'اگلا ودڈرا ان لاک ہو گیا',
                  `A referred member completed an approved deposit meeting your ${referrerPlan.nameEn} tier (Rs ${requiredTier.toLocaleString()}+). Your next withdrawal is now unlocked; submitting it will reset the counter for the following withdrawal.`,
                  `آپ کے ریفر کردہ ممبر نے ${referrerPlan.nameUr} کے مطابق کم از کم Rs ${requiredTier.toLocaleString()} کا منظور شدہ ڈپازٹ مکمل کر لیا ہے۔ آپ کا اگلا ودڈرا اب ان لاک ہو گیا ہے۔`,
                );
                pushAdminLog(
                  db,
                  req.authEmail || 'owner_admin',
                  'WITHDRAWAL_GATE_UNLOCKED',
                  'referral',
                  refRec.id,
                  `Deposit ${dep.requestId} (Rs ${dep.amount}) unlocked next withdrawal for ${referrer.email} (${referrerPlan.nameEn}).`,
                );
                withdrawalUnlockEvent = {
                  referrerId: referrer.id,
                  requiredTier,
                  message: `Your referred member's deposit was approved — your next withdrawal for ${referrerPlan.nameEn} is now unlocked!`,
                };
              }
            }
          }

          pushAdminLog(db, req.authEmail || 'owner_admin', `DEPOSIT_${decision.toUpperCase()}`, 'deposit', dep.requestId, `${dep.userEmail} Rs ${dep.amount} (TRX ${dep.trxId}) ${decision}. ${adminNote}`);
          return { payload: buildAdminDashboardPayload(db), targetUserId: user.id, reqId: dep.requestId, withdrawalUnlockEvent };
        } else {
          pushNotification(
            db,
            user.id,
            'Deposit Rejected',
            'ڈپازٹ مسترد کر دیا گیا',
            `Request ${dep.requestId} was rejected. No balance added. ${adminNote}`.trim(),
            `درخواست ${dep.requestId} مسترد کر دی گئی۔ کوئی بیلنس شامل نہیں ہوا۔ ${adminNote}`.trim(),
          );
        }

        pushAdminLog(db, req.authEmail || 'owner_admin', `DEPOSIT_${decision.toUpperCase()}`, 'deposit', dep.requestId, `${dep.userEmail} Rs ${dep.amount} (TRX ${dep.trxId}) ${decision}. ${adminNote}`);
        return { payload: buildAdminDashboardPayload(db), targetUserId: user.id, reqId: dep.requestId, withdrawalUnlockEvent: null };
      });
      broadcastToUser(payload.targetUserId, {
        type: 'deposit:updated',
        id: payload.reqId,
        message: `Deposit ${payload.reqId} ${decision}.`,
      });
      if (payload.withdrawalUnlockEvent) {
        broadcastToUser(payload.withdrawalUnlockEvent.referrerId, {
          type: 'withdrawal:unlocked',
          message: payload.withdrawalUnlockEvent.message,
        });
      }
      broadcastToAdmins({ type: 'deposit:updated', id: payload.reqId });
      res.json(payload.payload);
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Deposit processing failed.' });
    }
  });

  app.post('/api/admin/withdrawals/:id/decision', requireAdmin, (req: AuthRequest, res) => {
    const decision = req.body?.decision as WithdrawalStatus | undefined;
    const payoutRef = sanitizeString(req.body?.payoutRef, 100);
    const adminNote = sanitizeString(req.body?.adminNote, 240);

    if (!decision || !['approved', 'paid', 'rejected'].includes(decision)) {
      res.status(400).json({ error: 'Invalid withdrawal decision.' });
      return;
    }
    if (decision === 'paid' && !payoutRef) {
      res.status(400).json({ error: 'Enter the actual payment transaction reference before marking as Paid.' });
      return;
    }

    try {
      const payload = mutateDb((db) => {
        const wd = db.withdrawals.find((w) => w.id === req.params.id);
        if (!wd) throw Object.assign(new Error('Withdrawal request not found.'), { status: 404 });
        if (wd.status === 'paid' || wd.status === 'rejected') {
          throw Object.assign(new Error('Withdrawal request is already finalized.'), { status: 409 });
        }
        const user = db.users.find((u) => u.id === wd.userId);
        if (!user) throw Object.assign(new Error('Member not found.'), { status: 404 });

        const now = nowIso();
        wd.status = decision;
        wd.updatedAt = now;
        wd.processedAt = now;
        wd.processedBy = req.authEmail || 'owner_admin';
        if (payoutRef) wd.payoutRef = payoutRef;
        if (adminNote) wd.adminNote = adminNote;

        const linkedTx = db.transactions.find((t) => t.referenceId === wd.requestId && t.type === 'withdrawal_request');

        if (decision === 'approved') {
          pushNotification(
            db,
            user.id,
            'Withdrawal Approved',
            'ودڈرا منظور ہو گیا',
            `Request ${wd.requestId} (Rs ${wd.amount.toLocaleString()}) is approved and awaiting payment.`,
            `درخواست ${wd.requestId} (Rs ${wd.amount.toLocaleString()}) منظور ہو گئی اور ادائیگی کے عمل میں ہے۔`,
          );
        } else if (decision === 'paid') {
          user.pendingWithdrawalAmount = roundMoney(Math.max(0, (user.pendingWithdrawalAmount || 0) - wd.amount));
          user.totalWithdrawn = roundMoney(user.totalWithdrawn + wd.amount);
          if (linkedTx) linkedTx.status = 'completed';
          pushTransaction(db, {
            userId: user.id,
            userName: user.name,
            userEmail: user.email,
            userPhone: user.phone,
            type: 'withdrawal_paid',
            amount: wd.amount,
            direction: 'debit',
            wallet: 'reward',
            status: 'completed',
            descriptionEn: `Withdrawal ${wd.requestId} paid (Ref: ${payoutRef})`,
            descriptionUr: `ودڈرا ${wd.requestId} ادا کر دیا گیا (حوالہ: ${payoutRef})`,
            referenceId: wd.requestId,
          });
          pushNotification(
            db,
            user.id,
            'Withdrawal Paid',
            'ودڈرا کی ادائیگی مکمل',
            `Request ${wd.requestId} (Rs ${wd.amount.toLocaleString()}) has been paid. Ref: ${payoutRef}.`,
            `درخواست ${wd.requestId} (Rs ${wd.amount.toLocaleString()}) کی ادائیگی مکمل ہو چکی ہے۔`,
          );
        } else if (decision === 'rejected') {
          // Atomic refund of held amount and restore any referral slot consumed by this rejected withdrawal
          user.pendingWithdrawalAmount = roundMoney(Math.max(0, (user.pendingWithdrawalAmount || 0) - wd.amount));
          user.rewardWallet = roundMoney(user.rewardWallet + wd.amount);
          for (const ref of db.referrals) {
            if (ref.consumedByWithdrawalId === wd.id) {
              ref.consumedByWithdrawalId = null;
              ref.consumedAt = null;
              ref.consumedTierPrice = null;
            }
          }
          if (linkedTx) linkedTx.status = 'rejected';
          pushTransaction(db, {
            userId: user.id,
            userName: user.name,
            userEmail: user.email,
            userPhone: user.phone,
            type: 'withdrawal_refund',
            amount: wd.amount,
            direction: 'credit',
            wallet: 'reward',
            status: 'completed',
            descriptionEn: `Refund for rejected withdrawal ${wd.requestId}`,
            descriptionUr: `مسترد شدہ ودڈرا ${wd.requestId} کی رقم واپس کر دی گئی`,
            referenceId: wd.requestId,
          });
          pushNotification(
            db,
            user.id,
            'Withdrawal Rejected & Refunded',
            'ودڈرا مسترد، رقم واپس',
            `Request ${wd.requestId} was rejected and Rs ${wd.amount.toLocaleString()} returned to your Reward Wallet.`,
            `درخواست ${wd.requestId} مسترد ہونے پر Rs ${wd.amount.toLocaleString()} واپس ریوارڈ والٹ میں شامل کر دیے گئے۔`,
          );
        }

        pushAdminLog(db, req.authEmail || 'owner_admin', `WITHDRAWAL_${decision.toUpperCase()}`, 'withdrawal', wd.requestId, `${wd.userEmail} Rs ${wd.amount} marked ${decision}. ${payoutRef ? `Ref: ${payoutRef}` : ''} ${adminNote}`.trim());
        return { payload: buildAdminDashboardPayload(db), targetUserId: user.id, reqId: wd.requestId };
      });
      broadcastToUser(payload.targetUserId, {
        type: 'withdrawal:updated',
        id: payload.reqId,
        message: `Withdrawal ${payload.reqId} marked ${decision}.`,
      });
      broadcastToAdmins({ type: 'withdrawal:updated', id: payload.reqId });
      res.json(payload.payload);
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Withdrawal update failed.' });
    }
  });

  // Plans CRUD (capped at Rs 10,000 maximum plan tier)
  app.post('/api/admin/plans', requireAdmin, (req: AuthRequest, res) => {
    const nameEn = sanitizeString(req.body?.nameEn, 80);
    const nameUr = sanitizeString(req.body?.nameUr, 80) || nameEn;
    const price = sanitizePositiveNumber(req.body?.price, 10_000);
    const durationDays = Math.max(1, Math.floor(Number(req.body?.durationDays) || 20));
    const dailyAdLimit = Math.max(1, Math.floor(Number(req.body?.dailyAdLimit) || 1));
    const rewardPerAd = sanitizeNonNegativeNumber(req.body?.rewardPerAd, 1_000_000) ?? 0;
    const calculatedTotal = roundMoney(dailyAdLimit * rewardPerAd * durationDays);
    const descriptionEn =
      sanitizeString(req.body?.descriptionEn, 320) ||
      `${durationDays}-day verified ad plan · ${dailyAdLimit} ad${dailyAdLimit === 1 ? '' : 's'}/day at Rs ${rewardPerAd.toLocaleString('en-US')} per ad · Total calculated profit: Rs ${calculatedTotal.toLocaleString('en-US')}.`;
    const descriptionUr =
      sanitizeString(req.body?.descriptionUr, 320) ||
      `${durationDays} دن کا تصدیق شدہ اشتہاری پلان · روزانہ ${dailyAdLimit} اشتہار، فی اشتہار ${rewardPerAd.toLocaleString('en-US')} روپے · کل حساب شدہ منافع: ${calculatedTotal.toLocaleString('en-US')} روپے۔`;
    const accentRaw = req.body?.accent as PlanAccent;
    const accent = VALID_ACCENTS.includes(accentRaw) ? accentRaw : 'gold';

    if (!nameEn || !price) {
      res.status(400).json({ error: 'Plan name and valid price between Rs 1 and Rs 10,000 are required.' });
      return;
    }

    const payload = mutateDb((db) => {
      const now = nowIso();
      const plan = {
        id: makeId('plan'),
        nameEn,
        nameUr,
        descriptionEn,
        descriptionUr,
        price,
        durationDays,
        dailyAdLimit,
        rewardPerAd,
        maxRewardAllocation: calculatedTotal,
        accent,
        isIllustrativeExample: false,
        active: req.body?.active !== false,
        createdAt: now,
        updatedAt: now,
      };
      db.plans.push(plan);
      pushAdminLog(db, req.authEmail || 'owner_admin', 'PLAN_CREATE', 'plan', plan.id, `Created plan ${plan.nameEn} (Rs ${plan.price}).`);
      return buildAdminDashboardPayload(db);
    });
    res.status(201).json(payload);
  });

  app.put('/api/admin/plans/:id', requireAdmin, (req: AuthRequest, res) => {
    try {
      const payload = mutateDb((db) => {
        const plan = db.plans.find((p) => p.id === req.params.id);
        if (!plan) throw Object.assign(new Error('Plan not found.'), { status: 404 });
        if (typeof req.body?.nameEn === 'string' && sanitizeString(req.body.nameEn, 80)) plan.nameEn = sanitizeString(req.body.nameEn, 80);
        if (typeof req.body?.nameUr === 'string') plan.nameUr = sanitizeString(req.body.nameUr, 80) || plan.nameEn;
        if (typeof req.body?.descriptionEn === 'string') plan.descriptionEn = sanitizeString(req.body.descriptionEn, 320);
        if (typeof req.body?.descriptionUr === 'string') plan.descriptionUr = sanitizeString(req.body.descriptionUr, 320);
        if (req.body?.price !== undefined) {
          const price = sanitizePositiveNumber(req.body?.price, 10_000);
          if (price === null) {
            throw Object.assign(new Error('Plan price must be between Rs 1 and Rs 10,000.'), { status: 400 });
          }
          plan.price = price;
        }
        if (req.body?.durationDays !== undefined) plan.durationDays = Math.max(1, Math.floor(Number(req.body.durationDays) || 20));
        if (req.body?.dailyAdLimit !== undefined) plan.dailyAdLimit = Math.max(1, Math.floor(Number(req.body.dailyAdLimit) || 1));
        const rpa = sanitizeNonNegativeNumber(req.body?.rewardPerAd, 1_000_000);
        if (rpa !== null) plan.rewardPerAd = rpa;
        plan.maxRewardAllocation = roundMoney(plan.dailyAdLimit * plan.rewardPerAd * plan.durationDays);
        plan.isIllustrativeExample = false;
        if (VALID_ACCENTS.includes(req.body?.accent)) plan.accent = req.body.accent;
        if (typeof req.body?.active === 'boolean') plan.active = req.body.active;
        plan.updatedAt = nowIso();
        pushAdminLog(db, req.authEmail || 'owner_admin', 'PLAN_UPDATE', 'plan', plan.id, `Updated ${plan.nameEn} (active=${plan.active}).`);
        return buildAdminDashboardPayload(db);
      });
      res.json(payload);
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Could not update plan.' });
    }
  });

  app.delete('/api/admin/plans/:id', requireAdmin, (req: AuthRequest, res) => {
    const payload = mutateDb((db) => {
      const idx = db.plans.findIndex((p) => p.id === req.params.id);
      if (idx >= 0) {
        const [removed] = db.plans.splice(idx, 1);
        pushAdminLog(db, req.authEmail || 'owner_admin', 'PLAN_DELETE', 'plan', removed.id, `Deleted plan ${removed.nameEn}.`);
      }
      return buildAdminDashboardPayload(db);
    });
    res.json(payload);
  });

  // Plans CRUD completed above (manual ads & manual reward fund removed from Admin Panel)

  // Payment Settings CRUD (including QR Code Image upload!)
  app.post('/api/admin/payment-methods', requireAdmin, (req: AuthRequest, res) => {
    const nameEn = sanitizeString(req.body?.nameEn, 80);
    const nameUr = sanitizeString(req.body?.nameUr, 80) || nameEn;
    const typeRaw = req.body?.type;
    const type: PaymentMethod['type'] = typeRaw === 'easypaisa' || typeRaw === 'jazzcash' || typeRaw === 'bank' ? typeRaw : 'other';
    const accountHolderName = sanitizeString(req.body?.accountHolderName, 100);
    const iban = sanitizeString(req.body?.iban, 80);
    const instructionsEn = sanitizeString(req.body?.instructionsEn, 320);
    const instructionsUr = sanitizeString(req.body?.instructionsUr, 320) || instructionsEn;

    if (!nameEn || !accountHolderName) {
      res.status(400).json({ error: 'Method name and account holder name are required.' });
      return;
    }

    try {
      const qrImageFile = req.body?.qrDataUrl ? saveUploadedImage(req.body.qrDataUrl, 'qr') : '';
      const payload = mutateDb((db) => {
        const now = nowIso();
        const pm: PaymentMethod = {
          id: makeId('pm'),
          nameEn,
          nameUr,
          type,
          accountHolderName,
          iban,
          qrImageFile,
          instructionsEn,
          instructionsUr,
          minDeposit: 200,
          maxDeposit: 10000,
          minWithdrawal: 20,
          maxWithdrawal: 10000,
          active: req.body?.active !== false,
          createdAt: now,
          updatedAt: now,
        };
        db.paymentMethods.push(pm);
        pushAdminLog(db, req.authEmail || 'owner_admin', 'PAYMENT_CREATE', 'payment_method', pm.id, `Added ${pm.nameEn}.`);
        return buildAdminDashboardPayload(db);
      });
      res.status(201).json(payload);
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Could not create payment method.' });
    }
  });

  app.put('/api/admin/payment-methods/:id', requireAdmin, (req: AuthRequest, res) => {
    try {
      const uploadedQr = req.body?.qrDataUrl ? saveUploadedImage(req.body.qrDataUrl, 'qr') : null;
      const payload = mutateDb((db) => {
        const pm = db.paymentMethods.find((m) => m.id === req.params.id);
        if (!pm) throw Object.assign(new Error('Payment method not found.'), { status: 404 });
        if (typeof req.body?.nameEn === 'string' && sanitizeString(req.body.nameEn, 80)) pm.nameEn = sanitizeString(req.body.nameEn, 80);
        if (typeof req.body?.nameUr === 'string') pm.nameUr = sanitizeString(req.body.nameUr, 80) || pm.nameEn;
        if (['easypaisa', 'jazzcash', 'bank', 'other'].includes(req.body?.type)) pm.type = req.body.type;
        if (typeof req.body?.accountHolderName === 'string') pm.accountHolderName = sanitizeString(req.body.accountHolderName, 100);
        if (typeof req.body?.iban === 'string') pm.iban = sanitizeString(req.body.iban, 80);
        if (uploadedQr) pm.qrImageFile = uploadedQr;
        if (req.body?.clearQr === true) pm.qrImageFile = '';
        if (typeof req.body?.instructionsEn === 'string') pm.instructionsEn = sanitizeString(req.body.instructionsEn, 320);
        if (typeof req.body?.instructionsUr === 'string') pm.instructionsUr = sanitizeString(req.body.instructionsUr, 320);
        if (typeof req.body?.active === 'boolean') pm.active = req.body.active;
        pm.updatedAt = nowIso();
        pushAdminLog(db, req.authEmail || 'owner_admin', 'PAYMENT_UPDATE', 'payment_method', pm.id, `Updated ${pm.nameEn} (active=${pm.active}).`);
        return buildAdminDashboardPayload(db);
      });
      res.json(payload);
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Payment update failed.' });
    }
  });

  // Customer Support Tickets (Admin)
  app.post('/api/admin/support/:id/reply', requireAdmin, (req: AuthRequest, res) => {
    const adminReply = sanitizeString(req.body?.adminReply, 1000);
    const statusRaw = req.body?.status as SupportStatus;
    const status: SupportStatus = ['pending', 'in_progress', 'resolved'].includes(statusRaw) ? statusRaw : 'in_progress';
    try {
      let targetUserId = '';
      let ticketNumber = '';
      const payload = mutateDb((db) => {
        const ticket = db.supportTickets.find((t) => t.id === req.params.id);
        if (!ticket) throw Object.assign(new Error('Support ticket not found.'), { status: 404 });
        const now = nowIso();
        if (!Array.isArray(ticket.messages) || ticket.messages.length === 0) {
          ticket.messages = [
            {
              id: `smsg_init_${ticket.id}`,
              senderRole: 'user',
              senderName: ticket.userName,
              body: ticket.message,
              ...(ticket.attachmentFile ? { attachmentFile: ticket.attachmentFile } : {}),
              createdAt: ticket.createdAt,
            },
          ];
          if (ticket.adminReply) {
            ticket.messages.push({
              id: `smsg_rep_${ticket.id}`,
              senderRole: 'admin',
              senderName: ticket.repliedBy || 'Owner Admin',
              body: ticket.adminReply,
              createdAt: ticket.repliedAt || ticket.updatedAt || ticket.createdAt,
            });
          }
        }
        const adminActor = req.authEmail || 'Owner Admin';
        if (adminReply) {
          ticket.adminReply = adminReply;
          ticket.repliedAt = now;
          ticket.repliedBy = adminActor;
          ticket.messages.push({
            id: makeId('smsg'),
            senderRole: 'admin',
            senderName: adminActor,
            body: adminReply,
            createdAt: now,
          });
        }
        ticket.status = status;
        ticket.updatedAt = now;
        targetUserId = ticket.userId;
        ticketNumber = ticket.ticketNumber;
        pushNotification(
          db,
          ticket.userId,
          `Support Update: ${ticket.ticketNumber}`,
          `سپورٹ اپڈیٹ: ${ticket.ticketNumber}`,
          `Status: ${status.replace('_', ' ')}. ${adminReply}`.trim(),
          `اسٹیٹس: ${status}. ${adminReply}`.trim(),
        );
        pushAdminLog(
          db,
          adminActor,
          'SUPPORT_REPLY',
          'support',
          ticket.ticketNumber,
          `Updated ticket ${ticket.ticketNumber} to ${status}${adminReply ? ' with reply' : ''}.`,
        );
        return buildAdminDashboardPayload(db);
      });
      if (targetUserId) {
        broadcastToUser(targetUserId, {
          type: 'support:updated',
          id: ticketNumber,
          message: `Support reply on ${ticketNumber} (${status.replace('_', ' ')}).`,
        });
      }
      broadcastToAdmins({
        type: 'support:updated',
        id: ticketNumber,
      });
      res.json(payload);
    } catch (err: unknown) {
      const e = err as { status?: number; message?: string };
      res.status(e.status || 400).json({ error: e.message || 'Could not update ticket.' });
    }
  });

  // Website Settings
  app.put('/api/admin/settings', requireAdmin, (req: AuthRequest, res) => {
    const payload = mutateDb((db) => {
      const s = db.settings;
      if (typeof req.body?.siteNameEn === 'string' && sanitizeString(req.body.siteNameEn, 80)) s.siteNameEn = sanitizeString(req.body.siteNameEn, 80);
      if (typeof req.body?.siteNameUr === 'string') s.siteNameUr = sanitizeString(req.body.siteNameUr, 80) || s.siteNameEn;
      if (typeof req.body?.taglineEn === 'string') s.taglineEn = sanitizeString(req.body.taglineEn, 160);
      if (typeof req.body?.taglineUr === 'string') s.taglineUr = sanitizeString(req.body.taglineUr, 160);
      if (typeof req.body?.announcementEn === 'string') s.announcementEn = sanitizeString(req.body.announcementEn, 320);
      if (typeof req.body?.announcementUr === 'string') s.announcementUr = sanitizeString(req.body.announcementUr, 320);
      if (typeof req.body?.processingNoticeEn === 'string') s.processingNoticeEn = sanitizeString(req.body.processingNoticeEn, 320);
      if (typeof req.body?.processingNoticeUr === 'string') s.processingNoticeUr = sanitizeString(req.body.processingNoticeUr, 320);
      if (typeof req.body?.supportNoticeEn === 'string') s.supportNoticeEn = sanitizeString(req.body.supportNoticeEn, 320);
      if (typeof req.body?.supportNoticeUr === 'string') s.supportNoticeUr = sanitizeString(req.body.supportNoticeUr, 320);
      if (typeof req.body?.supportEmail === 'string') s.supportEmail = sanitizeString(req.body.supportEmail, 120);
      if (typeof req.body?.supportWhatsApp === 'string') s.supportWhatsApp = sanitizeString(req.body.supportWhatsApp, 40);
      if (req.body?.defaultLanguage === 'en' || req.body?.defaultLanguage === 'ur') s.defaultLanguage = req.body.defaultLanguage;
      const minW = sanitizeNonNegativeNumber(req.body?.minWithdrawal, 10000);
      const maxW = sanitizePositiveNumber(req.body?.maxWithdrawal, 100000);
      if (minW !== null) s.minWithdrawal = minW;
      if (maxW !== null) s.maxWithdrawal = maxW;
      const refPct = sanitizeNonNegativeNumber(req.body?.referralCommissionPercent, 50);
      if (refPct !== null) s.referralCommissionPercent = refPct;
      if (typeof req.body?.maintenanceMode === 'boolean') s.maintenanceMode = req.body.maintenanceMode;
      if (typeof req.body?.testingModeBanner === 'boolean') s.testingModeBanner = req.body.testingModeBanner;
      s.updatedAt = nowIso();
      pushAdminLog(db, req.authEmail || 'owner_admin', 'SETTINGS_UPDATE', 'settings', null, `Updated website settings (Referral rate: ${s.referralCommissionPercent}%).`);
      return buildAdminDashboardPayload(db);
    });
    res.json(payload);
  });

  // =========================================================================
  // DOWNLOADABLE COMPLETE ZIP (Includes Supabase SQL, Netlify, Urdu Guide!)
  // =========================================================================
  app.get('/api/download-zip', (_req, res) => {
    const rootDir = process.cwd();
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', 'attachment; filename="pkrr-gold-complete.zip"');

    const archive = new ZipArchive({ zlib: { level: 6 } });
    archive.on('error', (err: Error) => {
      console.error('ZIP error:', err);
      if (!res.headersSent) res.status(500).json({ error: 'Failed to build ZIP archive.' });
    });
    archive.pipe(res);

    const includeFiles = [
      'package.json',
      'tsconfig.json',
      'vite.config.ts',
      'index.html',
      '.env.example',
      'metadata.json',
      'server.ts',
      'netlify.toml',
      'URDU_SETUP_GUIDE.md',
      'TESTING_CHECKLIST.md',
    ];
    for (const file of includeFiles) {
      const fullPath = path.join(rootDir, file);
      if (fs.existsSync(fullPath)) archive.file(fullPath, { name: file });
    }

    const includeDirs = ['src', 'server', 'supabase'];
    for (const dir of includeDirs) {
      const fullDir = path.join(rootDir, dir);
      if (fs.existsSync(fullDir)) archive.directory(fullDir, dir);
    }

    void archive.finalize();
  });

  const httpServer = http.createServer(app);

  // =========================================================================
  // VITE MIDDLEWARE / PRODUCTION DIST
  // =========================================================================
  if (!isProduction) {
    app.get('/@vite/client', (_req, res) => {
      res.type('application/javascript; charset=utf-8');
      res.send(`import "/@vite/env";
const sheetsMap = new Map();
const linkSheetsMap = new Map();
if (typeof document !== "undefined") {
  document.querySelectorAll("style[data-vite-dev-id]").forEach((el) => {
    sheetsMap.set(el.getAttribute("data-vite-dev-id"), el);
  });
  document.querySelectorAll('link[rel="stylesheet"][data-vite-dev-id]').forEach((el) => {
    linkSheetsMap.set(el.getAttribute("data-vite-dev-id"), el);
  });
}
let lastInsertedStyle;
function updateStyle(id, content) {
  if (linkSheetsMap.has(id)) return;
  let style = sheetsMap.get(id);
  if (!style) {
    style = document.createElement("style");
    style.setAttribute("type", "text/css");
    style.setAttribute("data-vite-dev-id", id);
    style.textContent = content;
    if (!lastInsertedStyle) {
      document.head.appendChild(style);
      setTimeout(() => { lastInsertedStyle = undefined; }, 0);
    } else {
      lastInsertedStyle.insertAdjacentElement("afterend", style);
    }
    lastInsertedStyle = style;
  } else if (style.textContent !== content) {
    style.textContent = content;
  }
  sheetsMap.set(id, style);
}
function removeStyle(id) {
  if (linkSheetsMap.has(id)) {
    document.querySelectorAll(\`link[rel="stylesheet"][data-vite-dev-id="\${CSS.escape(id)}"]\`).forEach((el) => el.remove());
    linkSheetsMap.delete(id);
  }
  const style = sheetsMap.get(id);
  if (style) {
    style.remove();
    sheetsMap.delete(id);
  }
}
function createHotContext() {
  return {
    data: {},
    accept() {},
    acceptExports() {},
    dispose() {},
    prune() {},
    decline() {},
    invalidate() {},
    on() {},
    off() {},
    send() {},
  };
}
function injectQuery(url, queryToInject) {
  if (url[0] !== "." && url[0] !== "/") return url;
  const pathname = url.replace(/[?#].*$/, "");
  const { search, hash } = new URL(url, "http://vite.dev");
  return \`\${pathname}?\${queryToInject}\${search ? \`&\${search.slice(1)}\` : ""}\${hash || ""}\`;
}
const BaseEl = typeof HTMLElement !== "undefined" ? HTMLElement : class {};
class ErrorOverlay extends BaseEl {
  close() { this.parentNode?.removeChild(this); }
}
export { ErrorOverlay, createHotContext, injectQuery, removeStyle, updateStyle };
`);
    });

    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: false,
        ws: false,
        allowedHosts: true,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (req, res) => {
      if (req.path.startsWith('/api/')) {
        res.status(404).json({ error: 'API route not found.' });
        return;
      }
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`PKRR GOLD server running on http://localhost:${PORT}`);
  });
}

void startServer();
