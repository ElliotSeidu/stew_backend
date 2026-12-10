"""Weekly standing orders: reminder only, never auto-charged."""
from datetime import datetime, timedelta
from io import StringIO
from unittest import mock

from django.core.management import call_command
from django.test import override_settings
from django.utils import timezone

from api.models import Order, StandingOrder
from api.tests_feature_helpers import KEYS, FeatureTestCase


class StandingOrderTests(FeatureTestCase):
    def test_repeat_a_paid_order_weekly(self):
        order = self.make_order(qty=2, day_offset=4)
        self.as_user(self.student)
        res = self.client.post('/api/standing-orders/', {'orderId': order.id}, format='json')
        self.assertEqual(res.status_code, 201, res.content)
        body = res.json()
        expected_weekday = datetime.strptime(order.pickup_day, '%Y-%m-%d').weekday()
        self.assertEqual((body['weekday'], body['vendorId'], body['lines'][0]['qty']), (expected_weekday, 'vf1', 2))
        self.assertTrue(body['lines'][0]['available'])
        self.assertEqual(len(self.client.get('/api/standing-orders/').json()), 1)
        # repeating the same kitchen/day again updates instead of duplicating
        self.client.post('/api/standing-orders/', {'orderId': order.id}, format='json')
        self.assertEqual(StandingOrder.objects.filter(user=self.student).count(), 1)

    def test_creating_a_standing_order_charges_nothing(self):
        order = self.make_order()
        before = Order.objects.count()
        self.as_user(self.student)
        self.client.post('/api/standing-orders/', {'orderId': order.id}, format='json')
        self.assertEqual(Order.objects.count(), before)

    def test_cannot_repeat_someone_elses_or_an_unpaid_order(self):
        theirs = self.make_order(customer=self.other)
        unpaid = self.make_order(payment_status='pending')
        self.as_user(self.student)
        self.assertEqual(self.client.post('/api/standing-orders/', {'orderId': theirs.id}, format='json').status_code, 404)
        self.assertEqual(self.client.post('/api/standing-orders/', {'orderId': unpaid.id}, format='json').status_code, 400)

    def test_only_the_owner_can_stop_it(self):
        so = StandingOrder.objects.create(user=self.student, vendor=self.vendor, lines=[{'mealId': 'mf1', 'qty': 1}], weekday=4)
        self.as_user(self.other)
        self.assertEqual(self.client.delete(f'/api/standing-orders/{so.id}/').status_code, 404)
        self.as_user(self.student)
        self.assertEqual(self.client.delete(f'/api/standing-orders/{so.id}/').status_code, 200)
        self.assertFalse(StandingOrder.objects.exists())

    @override_settings(**KEYS)
    def test_reminder_goes_out_two_days_before_and_only_once_a_day(self):
        target = (timezone.localdate() + timedelta(days=2)).weekday()
        StandingOrder.objects.create(user=self.student, vendor=self.vendor, lines=[{'mealId': 'mf1', 'qty': 1}], weekday=target)
        StandingOrder.objects.create(user=self.other, vendor=self.vendor, lines=[{'mealId': 'mf1', 'qty': 1}], weekday=(target + 1) % 7)
        with mock.patch('api.management.commands.send_standing_order_reminders.send_push') as sp:
            call_command('send_standing_order_reminders', stdout=StringIO())
            call_command('send_standing_order_reminders', stdout=StringIO())
        self.assertEqual(sp.call_count, 1)
        self.assertEqual([str(u) for u in sp.call_args.args[0]], [str(self.student.id)])
        self.assertIn('Nothing is charged', sp.call_args.args[2])
