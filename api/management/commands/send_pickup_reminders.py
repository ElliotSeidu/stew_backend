"""Morning reminder for orders collected today. Safe to run more than once a day (each order is reminded once).

Schedule it daily (for example 08:00 Africa/Accra) with a cron job or Render Cron Job:
    python manage.py send_pickup_reminders
"""
from django.core.management.base import BaseCommand
from django.db import transaction
from django.utils import timezone

from api.models import Order
from api.push import push_enabled, send_push


class Command(BaseCommand):
    help = 'Send a pickup-day push reminder to customers (and a summary to each kitchen) for orders collected today.'

    def handle(self, *args, **options):
        if not push_enabled():
            self.stdout.write('Push is not configured (VAPID keys missing); nothing sent.')
            return
        today = timezone.localdate().isoformat()
        sent_customers, kitchens = 0, {}
        with transaction.atomic():
            orders = Order.objects.select_for_update(of=('self',)).select_related('vendor').filter(
                pickup_day=today, payment_status='paid', cancelled_at__isnull=True, collected_at__isnull=True,
            )
            for order in orders:
                prep_at = dict(order.prep_at or {})
                if prep_at.get('_pickupReminderAt'):
                    continue
                if order.customer_id:
                    send_push(
                        [order.customer_id],
                        'Pickup day',
                        f"Order {order.id} from {order.vendor_name} is for collection today. Check the chat for the meeting spot.",
                        url=f'/app/orders/{order.id}',
                        tag=f'order-{order.id}',
                    )
                    sent_customers += 1
                if order.vendor_id and order.vendor and order.vendor.user_id:
                    kitchens[order.vendor.user_id] = kitchens.get(order.vendor.user_id, 0) + 1
                prep_at['_pickupReminderAt'] = int(timezone.now().timestamp() * 1000)
                order.prep_at = prep_at
                order.save(update_fields=['prep_at'])
            for user_id, n in kitchens.items():
                send_push([user_id], 'Pickups today', f"{n} order{'s' if n != 1 else ''} to hand over today.", url='/app/vendor', tag='pickups-today')
        self.stdout.write(f'Reminded {sent_customers} customer(s) and {len(kitchens)} kitchen(s).')
