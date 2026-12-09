"""Create a VAPID key pair for Web Push and write it to a git-ignored file (never printed).

    python manage.py generate_vapid_keys [--out .vapid-keys.env]
"""
import base64
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.core.management.base import BaseCommand, CommandError


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode()


class Command(BaseCommand):
    help = 'Generate VAPID keys for Web Push into a local env file.'

    def add_arguments(self, parser):
        parser.add_argument('--out', default='.vapid-keys.env')

    def handle(self, *args, **options):
        out = Path(options['out'])
        if out.exists():
            raise CommandError(f'{out} already exists; refusing to overwrite existing keys.')
        key = ec.generate_private_key(ec.SECP256R1())
        private = key.private_numbers().private_value.to_bytes(32, 'big')
        public = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        out.write_text(f'VAPID_PUBLIC_KEY={_b64(public)}\nVAPID_PRIVATE_KEY={_b64(private)}\n', encoding='utf8')
        self.stdout.write(f'Wrote VAPID keys to {out}. Add both lines to the server environment; keep the private key secret.')
