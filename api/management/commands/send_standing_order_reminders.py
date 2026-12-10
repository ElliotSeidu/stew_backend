"""Weekly reminder for standing orders, sent when the next pickup day is two days away (cooking lead time).
Never places or charges an order: the student taps the reminder and confirms through normal checkout.

Schedule daily (for example 09:00 Africa/Accra):
    python manage.py send_standing_order_reminders
"""
from datetime import timedelta

from django.core.management.base import BaseCommand
from django.utils import timezone

from api.models import StandingOrder
from api.push import push_enabled, send_push

LEAD_DAYS = 2


class Command(BaseCommand):
    help = 'Remind students to confirm their weekly standing orders.'

    def handle(self, *args, **options):
        if not push_enabled():
            self.stdout.write('Push is not configured (VAPID keys missing); nothing sent.')
            return
        today = timezone.localdate()
        target = (today + timedelta(days=LEAD_DAYS)).weekday()
        sent = 0
        for so in StandingOrder.objects.select_related('vendor').filter(active=True, weekday=target, vendor__active=True):
            if so.last_reminded_on == today:
                continue
            send_push([so.user_id], f'Your weekly order from {so.vendor.name}',
                      'Tap to confirm this week\'s order. Nothing is charged until you pay at checkout.',
                      url='/app/account#weekly-orders', tag=f'standing-{so.id}')
            so.last_reminded_on = today
            so.save(update_fields=['last_reminded_on'])
            sent += 1
        self.stdout.write(f'Sent {sent} weekly order reminder(s).')
