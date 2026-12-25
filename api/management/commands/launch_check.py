"""Read-only go-live check. Run it on the production service (or locally with the production environment variables):

    python manage.py launch_check

Prints PASS / WARN / FAIL per item and exits non-zero if anything FAILs. It changes nothing and never prints secrets.
"""
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import connection
from django.db.migrations.executor import MigrationExecutor


class Command(BaseCommand):
    help = 'Read-only go-live readiness check (settings, keys, database, admin). Exits 1 on any FAIL.'

    def handle(self, *args, **options):
        results = []

        def add(level, text):
            results.append((level, text))

        s = settings
        add('PASS' if s.APP_ENV == 'production' else 'FAIL', f'APP_ENV is {s.APP_ENV!r} (needs "production")')
        add('PASS' if not s.DEBUG else 'FAIL', 'DEBUG is off' if not s.DEBUG else 'DEBUG is ON')
        add('PASS' if 'insecure' not in s.SECRET_KEY and len(s.SECRET_KEY) >= 40 else 'FAIL',
            'SECRET_KEY is set and long' if 'insecure' not in s.SECRET_KEY else 'SECRET_KEY is the insecure default')

        hosts = [h for h in s.ALLOWED_HOSTS if h not in ('localhost', '127.0.0.1')]
        add('PASS' if hosts else 'FAIL', 'ALLOWED_HOSTS lists a real host' if hosts else 'ALLOWED_HOSTS only has localhost')
        origins = list(getattr(s, 'CORS_ALLOWED_ORIGINS', []))
        bad = [o for o in origins if not o.startswith('https://')]
        add('PASS' if origins and not bad else 'FAIL',
            'CORS origins are all https' if origins and not bad else 'CORS_ALLOWED_ORIGINS empty or not https')

        add('PASS' if s.DATABASES['default']['ENGINE'].endswith('postgresql') else 'FAIL',
            'Database is PostgreSQL' if s.DATABASES['default']['ENGINE'].endswith('postgresql') else 'Database is not PostgreSQL (set DB_ENGINE=postgresql)')
        try:
            connection.ensure_connection()
            add('PASS', 'Database connection works')
            pending = MigrationExecutor(connection).migration_plan(MigrationExecutor(connection).loader.graph.leaf_nodes())
            add('PASS' if not pending else 'FAIL',
                'All migrations applied' if not pending else f'{len(pending)} migration(s) not applied: run migrate --noinput')
        except Exception as exc:  # report, never print connection details
            add('FAIL', f'Database connection failed ({type(exc).__name__})')

        sk = s.PAYSTACK_SECRET_KEY
        add('PASS' if sk.startswith('sk_live_') else 'FAIL',
            'Paystack secret key is a live key' if sk.startswith('sk_live_') else 'Paystack secret key is missing or a TEST key')
        pk = s.PAYSTACK_PUBLIC_KEY
        add('PASS' if pk.startswith('pk_live_') else 'FAIL',
            'Paystack public key is a live key' if pk.startswith('pk_live_') else 'Paystack public key is missing or a TEST key')
        add('PASS' if not s.PAYSTACK_ALLOW_MOCK else 'FAIL', 'Payment mock is off' if not s.PAYSTACK_ALLOW_MOCK else 'PAYSTACK_ALLOW_MOCK is on')
        add('PASS' if not s.BETA_EMAIL_ALLOWLIST else 'FAIL',
            'Beta email allowlist is empty (campus emails only)' if not s.BETA_EMAIL_ALLOWLIST else 'BETA_EMAIL_ALLOWLIST is not empty')

        backend = s.EMAIL_BACKEND
        add('PASS' if 'console' not in backend and 'locmem' not in backend else 'FAIL', 'Real email backend configured')
        add('PASS' if s.BREVO_API_KEY or 'smtp' in backend else 'WARN', 'Email provider key present' if s.BREVO_API_KEY else 'No BREVO_API_KEY (SMTP only)')
        add('PASS' if s.VAPID_PUBLIC_KEY and s.VAPID_PRIVATE_KEY else 'WARN',
            'Push (VAPID) keys set' if s.VAPID_PUBLIC_KEY and s.VAPID_PRIVATE_KEY else 'VAPID keys missing: push notifications stay off')
        add('PASS' if s.TRUSTED_PROXY_COUNT >= 1 else 'WARN',
            f'TRUSTED_PROXY_COUNT={s.TRUSTED_PROXY_COUNT}' if s.TRUSTED_PROXY_COUNT >= 1
            else 'TRUSTED_PROXY_COUNT is 0: all users share the proxy IP for rate limits (check /api/admin/diagnostics/client-ip/ then set it)')

        try:
            from api.models import User
            admins = list(User.objects.filter(is_admin=True, is_active=True).values_list('email', flat=True))
            knust = [a for a in admins if a.endswith('@st.knust.edu.gh') or a.endswith('@knust.edu.gh')]
            add('PASS' if knust else 'FAIL',
                'An active admin has a KNUST email' if knust else 'No active admin with a KNUST email (register, verify, then promote_admin)')
        except Exception:
            add('FAIL', 'Could not read admin accounts')

        colour = {'PASS': self.style.SUCCESS, 'WARN': self.style.WARNING, 'FAIL': self.style.ERROR}
        for level, text in results:
            self.stdout.write(colour[level](f'{level}  {text}'))
        fails = sum(1 for lv, _ in results if lv == 'FAIL')
        warns = sum(1 for lv, _ in results if lv == 'WARN')
        self.stdout.write(f'\n{len(results) - fails - warns} passed, {warns} warning(s), {fails} failure(s).')
        if fails:
            raise CommandError('Not ready to go live: fix the FAIL lines above.')
