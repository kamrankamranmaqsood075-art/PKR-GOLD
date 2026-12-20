# PKRR GOLD — مکمل اردو سیٹ اپ گائیڈ

## 1. لوکل/سرور پر چلانے کا طریقہ
1. پروجیکٹ ZIP ایکسٹریکٹ کریں اور ٹرمینل میں چلائیں:
   ```bash
   npm install
   ```
2. `.env.example` کو `.env` کے نام سے کاپی کریں اور درج ذیل سیٹ کریں:
   - `ADMIN_PIN=` — اپنا خفیہ اونر ایڈمن PIN (کم از کم 4 سے 32 حروف)
   - `ADMIN_EMAIL=` — ایڈمن آڈٹ لاگز کے لیے ای میل
3. ڈیولپمنٹ میں چلائیں: `npm run dev`
4. پروڈکشن بلڈ: `npm run build` اور پھر `npm start`

## 2. پرائیویٹ اونر ایڈمن پینل اور ریکوری سیٹ اپ
- عام ممبرز کو کبھی بھی ایڈمن پینل کا بٹن یا رجسٹریشن نظر نہیں آتی۔
- ایڈمن لاگ ان صرف پرائیویٹ لنک `/owner-admin` پر دستیاب ہے۔
- پہلی بار `/owner-admin` کھول کر **Auto-Generate PIN** سے محفوظ ابتدائی PIN اور **Recovery Key** حاصل کریں (دونوں صرف ایک بار دکھائے جاتے ہیں — آف لائن محفوظ کریں)۔
- لاگ ان کے بعد **Website Settings → Owner PIN & Recovery** میں جا کر اپنا مستقل خفیہ PIN مقرر کریں اور ریفرل کمیشن کی شرح (%) ترتیب دیں۔
- PIN بھول جانے کی صورت میں `/owner-admin` پر **Forgot PIN? Recover with Recovery Key** استعمال کریں۔

## 3. Supabase ڈیٹا بیس سیٹ اپ (اختیاری بیرونی ڈیپلائمنٹ)
1. Supabase پر نیا پروجیکٹ بنائیں۔
2. SQL Editor میں ترتیب سے یہ تین فائلیں چلائیں:
   - `supabase/migrations/001_initial_schema.sql`
   - `supabase/migrations/002_rls_and_storage.sql`
   - `supabase/migrations/003_secure_functions.sql`
3. `.env` اور Netlify Environment Variables میں `VITE_SUPABASE_URL` اور `VITE_SUPABASE_ANON_KEY` شامل کریں۔
4. کبھی بھی `SUPABASE_SERVICE_ROLE_KEY` فرنٹ اینڈ میں شامل نہ کریں۔

## 4. Netlify پر ڈیپلائمنٹ
- Repository یا Build Folder کو Netlify سے منسلک کریں (`netlify.toml` پہلے سے شامل ہے)۔
- Build command: `npm run build`
- Publish directory: `dist`

## 5. اہم حفاظتی ہدایت
- اصل ادائیگیاں شروع کرنے سے پہلے `TESTING_CHECKLIST.md` کے تمام 27 ٹیسٹ نقلی (Simulated) رقم کے ساتھ مکمل کریں۔
- تمام ڈپازٹس اور ودڈرا 24 گھنٹوں کے اندر مینوئل تصدیق کے بعد ہی منظور یا ادا شدہ نشان زد کریں۔
