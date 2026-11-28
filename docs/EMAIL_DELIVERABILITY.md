# STEW Email Deliverability Guide

## 1. Why Free-Mail Senders (Gmail / Yahoo / Outlook) Are Unreliable
- Providers such as Gmail, Yahoo, and Outlook publish strict **DMARC** policies (`p=reject` or `p=quarantine`) that forbid third-party relays (like Brevo) from sending mail `From:` those domains without their private DKIM keys.
- When you use a free-mail sender in Brevo without an owned domain, Brevo cannot DKIM-sign it as your domain and substitutes/rewrites the envelope/sender domain with a Brevo-owned domain as a stopgap.
- Institutional mailboxes (such as `@st.knust.edu.gh` on Microsoft 365 / Google Workspace) and consumer webmail frequently **spam-folder, quarantine, or silently reject** rewritten/unauthenticated senders.
- **Important:** Student inbox delivery stays unreliable until you authenticate a domain you own.

---

## 2. How to Check Delivery
1. **Brevo Transactional → Logs:** Look for `Requested` → `Delivered` vs `Deferred`, `Soft Bounce`, `Hard Bounce`, or `Blocked`.
2. **Message Headers (`Authentication-Results`):** On any delivered test email, view original headers and check:
   - `spf=pass`, `dkim=pass`, `dmarc=pass`
   - The actual `From:` / `Return-Path` domain.

---

## 3. Production Fix: Authenticate a Domain You Own in Brevo
1. Register a domain you control (e.g. `stewcampus.com` or `yourdomain.gh`).
2. In **Brevo → Senders, Domains & Dedicated IPs → Domains → Add a domain**, enter your domain.
3. Add the exact **DKIM** (`TXT`) and **DMARC** (`TXT` at `_dmarc`) DNS records shown by Brevo at your domain registrar and wait for Brevo's **Authenticated** badge.
4. Add and verify a sender on that domain (e.g. `noreply@yourdomain.com`).
5. Update `DEFAULT_FROM_EMAIL=STEW <noreply@yourdomain.com>` (and optional `DEFAULT_REPLY_TO_EMAIL`) in your host's environment variables.
6. If `@st.knust.edu.gh` still quarantines mail after domain authentication, contact **KNUST UITS / IT Support** with your authenticated sending domain, Brevo SPF/DKIM alignment details, and sample message headers to request allowlisting.

---

## 4. Interim Staging Testing Options (Do Not Use in Production)
1. **`BETA_EMAIL_ALLOWLIST` (staging-only):** Temporarily allow exact lowercase personal Gmail/Outlook addresses of testers in Render's `BETA_EMAIL_ALLOWLIST` env var (automatically refused when `APP_ENV=production`).
2. **`verify_user --email` CLI fallback (staging/development only):** If a student mailbox blocks/quarantines the OTP email after signup, manually verify the existing account from your laptop against Render's external PostgreSQL connection:
   ```powershell
   $env:APP_ENV="staging"
   $env:DEBUG="False"
   $env:PAYSTACK_ALLOW_MOCK="False"
   $env:SECRET_KEY="<64-char-key>"
   $env:ALLOWED_HOSTS="stew-backend.onrender.com"
   $env:EMAIL_BACKEND="anymail.backends.brevo.EmailBackend"
   $env:BREVO_API_KEY="<skippable-only-if-using-smtp-in-shell-or-pass-dummy-for-cli>"
   $env:DB_ENGINE="postgresql"
   $env:DB_HOST="<render-external-host>"
   $env:DB_PORT="5432"
   $env:DB_NAME="<render-generated-db-name>"
   $env:DB_USER="<render-db-user>"
   $env:DB_PASSWORD="<from-render-dashboard>"
   $env:DB_SSLMODE="require"
   .\venv\Scripts\python.exe manage.py verify_user --email <student@st.knust.edu.gh>          # dry run
   .\venv\Scripts\python.exe manage.py verify_user --email <student@st.knust.edu.gh> --apply  # apply
   ```
   > [!CAUTION]
   > `verify_user` is strictly forbidden when `APP_ENV=production` and must **never** be enabled or documented for production.
