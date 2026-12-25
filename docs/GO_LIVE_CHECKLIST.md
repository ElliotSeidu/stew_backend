# STEW go-live checklist

Written for the person who owns the Render, Vercel, Brevo and Paystack accounts. Do the steps in order. Everything marked
(code) is already done in the repository; everything else is a setting only you can change.

## 0. Decide first
- [ ] **Live Paystack keys or not?** If `APP_ENV=production` runs with `sk_test_` keys, anyone can "pay" with Paystack's public test card and chefs
  cook for no money. The server logs a loud warning but starts. Either switch to live keys in the same step as step 5, or keep taking
  orders only from friends who know it is a trial.
- [ ] **Do you want search engines to find STEW?** `vercel.json` sends `X-Robots-Tag: noindex, nofollow` on every page. Remove that header
  (frontend repo) when you are ready to be found.
- [ ] **Legal pages.** `src/pages/legal/content.js` still contains template placeholders ("[company name]", "[retention period]", ...) and some
  statements that no longer match the app (chefs do not receive phone numbers; cancellation is allowed until the kitchen starts, not for 2 minutes).
  Fill them in and have someone qualified read them, particularly the escrow wording.

## 1. Protect the data (Render PostgreSQL)
- [ ] The **free Render PostgreSQL database is deleted 30 days after creation**. Upgrade to a paid database before launch.
- [ ] Take a manual backup (`pg_dump`) now and once more right before the switch; restore it once into a scratch database to prove it works.
- [ ] Remove test data **while still on staging** (the command refuses to run in production):
  `python manage.py reset_test_data` (dry run), then `python manage.py reset_test_data --apply --i-understand`. Admin accounts are kept.
  If real friends already registered during testing, decide whether to keep them (the command deletes every non-admin).

## 2. Accounts and email
- [ ] The admin account must have a **@st.knust.edu.gh** address before step 5 (non-KNUST accounts, including the beta allowlist, stop working).
  Use `python manage.py promote_admin --email <address>` on a verified account.
- [ ] Verification codes are emailed through Brevo. Send a code to **real campus inboxes** (several students) and check it is not in junk.
  Confirm your Brevo daily limit covers sign-ups plus order and refund emails. Authenticate your sending domain if you have one.
- [ ] `BETA_EMAIL_ALLOWLIST` must be **empty** (the server refuses to start in production otherwise).

## 3. Render backend (Dashboard: stew_backend)
- [ ] Plan: always-on instance (a sleeping free instance makes the first request of the day take about a minute).
- [ ] Start command: `python manage.py migrate --noinput && gunicorn stew_server.wsgi:application --bind 0.0.0.0:$PORT --worker-class gthread --workers 2 --threads 4 --timeout 120`
  (one sync worker lets a single slow Paystack or email call block every student).
- [ ] Environment: `APP_ENV=production`, `DEBUG=False`, `ALLOWED_HOSTS`, `CORS_ALLOWED_ORIGINS`, `CSRF_TRUSTED_ORIGINS` (your real frontend origin), `SECRET_KEY`,
  `PAYSTACK_SECRET_KEY`, `PAYSTACK_PUBLIC_KEY`, `BREVO_API_KEY` + email settings, `TRUSTED_PROXY_COUNT` (see below), `VAPID_PUBLIC_KEY`, `VAPID_PRIVATE_KEY`,
  `VAPID_SUBJECT=mailto:you@yourdomain`. `PAYSTACK_ALLOW_MOCK` must be unset or False.
- [ ] `TRUSTED_PROXY_COUNT`: while logged in as admin, open `GET /api/admin/diagnostics/client-ip/` once (there is no screen for it) to confirm the real client IP is seen, then set it. A wrong value
  puts every student in one rate-limit bucket.
- [ ] **Scheduled jobs** (Render > New > Cron Job, same repo and environment). Without them: abandoned checkouts are still released (the app now does this
  itself) but reminders and refund retries do not run.

  | Command | Schedule | What it does |
  |---|---|---|
  | `python manage.py retry_pending_refunds` | every 15 min | pushes stuck refunds through Paystack |
  | `python manage.py expire_unpaid_orders` | every 10 min | belt and braces for the built-in cleanup |
  | `python manage.py send_pickup_reminders` | daily 08:00 | pickup-day push to students and kitchens |
  | `python manage.py send_standing_order_reminders` | daily 09:00 | weekly-order reminder |
  | `python manage.py cleanup_rate_limits --batch-size 1000 --margin-seconds 3600` | daily 03:15 | housekeeping |
- [ ] Generate push keys if you have not: `python manage.py generate_vapid_keys` (writes a git-ignored file; copy the two lines into Render).

## 4. Vercel frontend (Project: stew_frontend)
- [ ] Remove the `VITE_APP_ENV` variable (or set it to `production`) for the **Production** environment, then redeploy. (The TEST banner is already removed
  from the code; this also restores strict @st.knust.edu.gh validation on the sign-up form and drops the noindex meta tag.)
- [ ] Keep `VITE_API_URL=https://stew-backend.onrender.com/api` (or your new API origin). The build fails without it, by design.
- [ ] If you change the domain: update the Render variables above and `vercel.json` CSP `connect-src`.

## 5. Paystack
- [ ] Dashboard > Settings > API Keys & Webhooks: set the **webhook URL** to `https://<your api host>/api/payments/webhook/` for the mode you are using (test and live have separate webhook settings).
- [ ] With **test keys, before going live**, test these by hand once (a mock cannot): (a) open the payment popup, close it, tap Pay again and complete the payment;
  (b) cancel a paid order and watch the refund reach "refunded"; (c) pay, close the browser mid-payment, and check the order still turns paid (webhook).
- [ ] Switch to live keys on Render, redeploy, then make **one small real payment and one refund** yourself.

## 6. Final smoke test (10 minutes, real phone, mobile data)
Sign up with a real campus email, receive the code, order, pay, watch the kitchen see it, mark ready, enter the handoff code, review, and cancel one order.

## 7. Known follow-ups (not blockers)
- Payout batches are a **record** that you paid chefs by hand (MoMo); no money moves automatically. Order of work: open Admin > Payouts and read
  "who is owed what", press Create payout batch (it refuses if the amount changed since you opened the list), then pay each kitchen from that
  batch's list (`GET /api/admin/payouts/preview/?batch=PAY-xxxx`). Orders released afterwards simply wait for the next batch.
- Meal photos are sent inside the menu JSON, which is heavy on mobile data. Serving them as cacheable files is the next performance project.
- The login limiter is per account, not per IP; consider Cloudflare/Render firewall rules if you see credential-stuffing.
- Admins can see a customer's pickup code (needed for support). Everyone else cannot.

## 8. Database suspended, or moving hosts (Render free PostgreSQL / new provider)
Render **suspends free PostgreSQL databases after 30 days**. While the database is gone the API never finishes starting (the browser shows
"Service waking up" forever). Free web services also sleep after 15 minutes idle. Use a paid database and an always-on instance for launch.
- [ ] Create the new PostgreSQL database (same region as the API). The backend reads **separate variables, not a `DATABASE_URL`**:
  `DB_ENGINE=postgresql`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_HOST`, `DB_PORT` (default 5432), `DB_SSLMODE` (default `require`; use `disable` only on a private network).
  Copy the values from the database's connection details; never paste them into chat or commit them.
- [ ] Make sure `python manage.py migrate --noinput` runs on every deploy (build or pre-deploy command), or run it once in the service shell. A new database is empty until you do.
- [ ] Create the admin: register on the site with a @st.knust.edu.gh address, then `python manage.py promote_admin --email <address>`.
- [ ] Re-enter the cron jobs (section 3) and check `GET /api/health/` returns 200.
- [ ] Moving to your own domain or host: set `ALLOWED_HOSTS` and `CORS_ALLOWED_ORIGINS` to the new origins, rebuild the frontend with
  `VITE_API_URL=https://<new api host>/api`, update `connect-src` in the frontend `vercel.json` CSP (or your host's header config), and change the Paystack webhook URL.
  `deploy/` holds nginx, gunicorn and cron templates for a plain Linux server.

## 9. One command to check everything above
After the environment variables are set and the service has started, run this in the service shell. It is read-only, prints PASS / WARN / FAIL and never prints secrets:

    python manage.py launch_check

It exits with an error if anything is not ready (test Paystack keys, DEBUG on, allowlist not empty, no KNUST admin, unapplied migrations, and so on).
Fix every FAIL, read every WARN, then run section 6 on a real phone.
