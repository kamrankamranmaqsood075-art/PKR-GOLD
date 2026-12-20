# PKRR GOLD — 27-Point Testing Checklist

1. [ ] Member registration succeeds with Name, Email, Mobile, Password, Confirm Password, optional Referral Code.
2. [ ] Duplicate email registration is blocked (409).
3. [ ] Duplicate mobile number registration is blocked (409).
4. [ ] Email & Mobile verification codes work inside Profile settings.
5. [ ] Member login works with valid credentials.
6. [ ] Forgot Password and Reset Password flow works with expiring single-use code.
7. [ ] Private Owner Admin PIN login works exclusively at `/owner-admin`.
8. [ ] Normal members cannot see Admin Panel links and receive `403` on `/api/admin/*`.
9. [ ] Deposit request submits with fixed amount (`Rs 200`–`10,000`), TRX ID, and receipt screenshot.
10. [ ] Deposit request appears immediately in Admin Deposit Requests with screenshot viewer.
11. [ ] Admin Deposit Approve credits balance once; Reject adds zero balance; duplicate TRX IDs blocked.
12. [ ] Deposit balance updates accurately in Member Dashboard.
13. [ ] Admin can add, edit, activate, and deactivate VIP Plans.
14. [ ] Plan purchase deducts Deposit Balance atomically, activates 15-day expiry, and expires automatically.
15. [ ] Eligible advertisements appear according to active plan and category.
16. [ ] Advertisement claim requires server-issued view session meeting full viewing duration.
17. [ ] Reward Wallet updates immediately on verified funded claim; sample ads never pay real funds.
18. [ ] Reward claims stop automatically when Reward Fund balance is insufficient.
19. [ ] Withdrawal request enforces Rs 20 min / Rs 10,000 max and atomically holds reward balance.
20. [ ] Withdrawal request appears immediately in Admin Withdrawal Requests.
21. [ ] Mark Paid strictly requires an actual payment transaction reference.
22. [ ] Rejected withdrawal atomically refunds the held amount back to Reward Wallet.
23. [ ] Customer Support tickets and Admin replies stay synchronized (Pending / In Progress / Resolved).
24. [ ] English (LTR) and Urdu (RTL) layouts render cleanly across every view.
25. [ ] Full Android mobile responsiveness including bottom navigation (Home, Plans, Ads, Wallet, Profile).
26. [ ] Supabase SQL migrations, RLS policies, and atomic RPC functions reviewed before external launch.
27. [ ] Netlify deployment headers & SPA redirects verified (`netlify.toml`).
28. [ ] One-time initial Owner PIN generation, Recovery Key backup, Change PIN, and PIN Recovery flow work securely.
29. [ ] Submitting a deposit pushes an immediate live real-time alert & updates Pending Deposits without manual refresh.
30. [ ] Approving a referred member's deposit automatically credits the configured referral commission exactly once.
31. [ ] Referring member dashboard hides referred member's email, phone, deposit amount, withdrawal info, plan, and wallet balance.
32. [ ] Admin Referral Management displays full referral network, deposit status, plan, commission amount, status, and payout ledger.
