from django.core.management.base import BaseCommand

from api.models import Order
from api.views import initiate_refund


class Command(BaseCommand):
    help = 'Retry Paystack refunds for cancelled orders stuck in refund_pending (not in a payout batch).'

    def handle(self, *args, **options):
        # Only refunds that still need a nudge: never sent, failed, or flagged. A refund Paystack has already
        # accepted (pending/processing) completes on its own and is closed by the refund webhook.
        from django.utils import timezone
        now_ms = int(timezone.now().timestamp() * 1000)
        accepted = {'pending', 'processing'}
        pending_ids = []
        for oid, prep_at in Order.objects.filter(payment_status='refund_pending', payout_batch_id__isnull=True).values_list('id', 'prep_at'):
            meta = (prep_at or {}).get('_refund') or {}
            stale = (now_ms - int(meta.get('updatedAt') or 0)) > 24 * 3600 * 1000  # webhook may have been missed: re-check
            if meta.get('needsAttention') or meta.get('status') not in accepted or stale:
                pending_ids.append(oid)
        retried = 0
        refunded = 0
        for oid in pending_ids:
            order = initiate_refund(oid, reason='retry_pending', actor_email='manage_retry_pending_refunds')
            retried += 1
            if order.payment_status == 'refunded':
                refunded += 1
        self.stdout.write(
            self.style.SUCCESS(f'Retried {retried} pending refund(s); {refunded} now refunded.')
        )
