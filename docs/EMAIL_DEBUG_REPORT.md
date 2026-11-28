# STEW Email Debug & Root Cause Report

## 1. Proven Root Cause (Phase 0)
- **Primary Root Cause (Category A — App never called Brevo):**
  - Render `stew_backend` was running `staging` @ `094ecb6` with `EMAIL_BACKEND=anymail.backends.brevo.EmailBackend` set in Render's environment, **but `django-anymail` was not installed in `requirements.txt` and `ANYMAIL` was not configured in `stew_server/settings.py`**.
  - **Render Log Evidence (`2026-11-28`):**
    - `10:05:35 AM` — `ERROR ... views Failed to dispatch OTP email to [REDACTED]: No module named 'anymail'`
    - `10:08:40 AM` — `ERROR ... views Failed to dispatch OTP email to [REDACTED]: No module named 'anymail'`
    - `10:11:42 AM` — `ERROR ... views Failed to dispatch OTP email to [REDACTED]: No module named 'anymail'`
  - Because `_dispatch_otp_email` previously caught all exceptions and logged them without re-raising (`fail_silently=True` + `except Exception`), `POST /api/auth/register/` returned `201` even though `No module named 'anymail'` prevented any HTTPS request from ever reaching Brevo (explaining the 0 Brevo Transactional Logs).
- **Secondary Issues Observed:**
  1. `DEFAULT_FROM_EMAIL` on Render was set to `hello@stew.com` (an unowned/unverified domain in Brevo; Brevo rejects unverified sender domains with `400`).
  2. Opening `https://app.brevo.com` in the isolated browser session redirected to `https://onboarding.brevo.com/account/register/complete-profile` (step 2/2: organization address & plan selection), indicating either an incomplete Brevo profile or a separate browser session.
  3. Frontend `http()` in `src/lib/api.js` had a hardcoded `15000ms` timeout, which times out during Render Free cold starts (~39s measured).

### Ruled-Out Causes
- **Leftover SMTP `EMAIL_HOST*` variables:** Confirmed absent on Render (`EMAIL_HOST*` not set).
- **`ANYMAIL_BREVO_API_KEY` mismatch:** Render has `BREVO_API_KEY` (matching our `ANYMAIL = {'BREVO_API_KEY': BREVO_API_KEY}` mapping).

---

## 2. How to Interpret `scripts/brevo_direct_test.ps1`
Run `.\scripts\brevo_direct_test.ps1` locally to test your Brevo v3 API key and verified sender independently of Render:
- **JSON with `messageId`:** Key and sender work; any failure on Render is app/env config or recipient-side filtering.
- **HTTP `401`:** Wrong API key, or a Brevo **SMTP** key (`xsmtpsib-...`) was pasted instead of a **v3 API** key (`xkeysib-...`). Create a new v3 API key in Brevo and paste it into Render's `BREVO_API_KEY`.
- **HTTP `403`:** Brevo account is not activated yet (complete onboarding/activation), or **Security → Authorised IPs** is enabled (Render free instances have changing outbound IPs, so Authorised IPs must be off for this key).
- **HTTP `400`:** `DEFAULT_FROM_EMAIL` is unverified or invalid in Brevo (update `DEFAULT_FROM_EMAIL` to your Brevo-verified sender).

---

## 3. Fixes Implemented (`chore/email-fix` → `staging`)
- **Backend (`stew_backend`):**
  - Pinned `django-anymail==15.3`, added `'anymail'`, `EMAIL_TIMEOUT=10`, `BREVO_API_KEY`, `DEFAULT_REPLY_TO_EMAIL`, and startup guards refusing `anymail.backends.brevo.EmailBackend` without `BREVO_API_KEY` outside `development`.
  - Replaced `send_mail(..., fail_silently=True)` in `_dispatch_otp_email` with `EmailMessage(..., reply_to=...)` + `fail_silently=False`, raising `EmailDispatchError` so `register`, `resend-code`, unverified `login`, `login-code/request`, and `forgot-password` return HTTP `503` (`"We couldn't send the email. Please try again in a minute."`) while keeping unverified users able to resend without duplicate-email errors.
  - Added staging-only admin diagnostics (`GET /api/admin/diagnostics/email/` and `POST /api/admin/diagnostics/email/test/`, rate-limited `3/hour`, audit-logged).
  - Added staging/dev-only `manage.py verify_user --email <addr>` fallback (dry-run by default, `--apply` writes `AuditEntry(actor='cli', reason='manual staging verification')`).
- **Frontend (`stew`):**
  - Extended auth email request timeouts to `60000ms` (with `"Waking the server..."` indicator after 4s on signup), handled `503` send failures cleanly (preserving `stew.pending` so Resend works on `/app/verify`), and allowed staging-allowlisted non-campus emails when `VITE_APP_ENV=staging`.

---

## 4. Verification Results
- **SQLite full suite:** `190` tests passed (`OK`, `skipped=4` PG16-only concurrency tests)
- **PostgreSQL 16 full suite:** `190` tests passed (`OK`, `0` skipped)
- **Local invalid-provider-key check:** `2.19s` → `AnymailRequestsAPIError`, `provider_status=401`, clean `EmailDispatchError` (no hang, no OTP/key leak)
- **Frontend (`stew` `staging` @ `1089550`):** `npm run lint` (`0` errors, `11` warnings), `npm run build` fails without `VITE_API_URL` and passes for staging

## 5. Pending Live Verification (Awaiting Human Steps)
- Run `scripts/brevo_direct_test.ps1` and confirm Brevo onboarding/activation + Authorised IPs off.
- Update Render `DEFAULT_FROM_EMAIL` to your Brevo-verified sender email (never `hello@stew.com` or `@st.knust.edu.gh`) and `EMAIL_TIMEOUT=10`.
- Test `POST /api/admin/diagnostics/email/test/` and live signup/resend/login-code/reset with personal + student inboxes.
