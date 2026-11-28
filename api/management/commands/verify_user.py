from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from api.models import User
from api.validators import clean_knust_email
from api.views import record_audit


class Command(BaseCommand):
    help = 'Staging/development-only fallback to manually mark an existing eligible user as verified.'

    def add_arguments(self, parser):
        parser.add_argument('--email', required=True, help='Existing user email passing campus/allowlist rules.')
        parser.add_argument(
            '--apply',
            action='store_true',
            help='Apply verification (default is dry-run).',
        )

    def handle(self, *args, **options):
        app_env = str(getattr(settings, 'APP_ENV', 'production') or '').strip().lower()
        if app_env not in ('staging', 'development'):
            raise CommandError(
                f"verify_user refuses to run when APP_ENV={app_env!r}. Only staging or development is permitted."
            )

        try:
            email = clean_knust_email(options['email'])
        except Exception as exc:
            raise CommandError(f'Email is not eligible for verification: {exc}')

        apply_changes = bool(options.get('apply'))

        with transaction.atomic():
            try:
                user = User.objects.select_for_update().get(email=email)
            except User.DoesNotExist:
                raise CommandError(f'No user found with email {email}.')

            if not user.is_active:
                raise CommandError(f'User {email} is inactive and cannot be verified.')

            if user.verified:
                self.stdout.write(f'User {user.email} is already verified (no changes made).')
                return

            if not apply_changes:
                self.stdout.write(
                    f'DRY RUN (APP_ENV={app_env}): would mark {user.email} verified=True and clear pending OTP hashes.'
                )
                return

            user.verified = True
            user.verification_code_hash = ''
            user.verification_code_expires = None
            user.login_code_hash = ''
            user.login_code_expires = None
            user.reset_code_hash = ''
            user.reset_code_expires = None
            user.save(update_fields=[
                'verified',
                'verification_code_hash',
                'verification_code_expires',
                'login_code_hash',
                'login_code_expires',
                'reset_code_hash',
                'reset_code_expires',
                'updated_at',
            ])
            record_audit(
                'cli',
                'manual_staging_verification',
                'user',
                str(user.id),
                {'reason': 'manual staging verification'},
            )

        self.stdout.write(self.style.SUCCESS(f'Verified {user.email} (manual staging verification).'))
