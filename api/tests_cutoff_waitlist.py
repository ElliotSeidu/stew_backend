"""Order cut-off and sold-out waitlist."""
from datetime import datetime
from unittest import mock

from django.test import override_settings
from django.utils import timezone

from api.models import MealWaitlist
from api.tests_feature_helpers import KEYS, FeatureTestCase
from api.views import order_cutoff_at


class CutoffTests(FeatureTestCase):
    def test_no_cutoff_by_default(self):
        self.assertIsNone(order_cutoff_at(self.vendor, self.day(3)))

    def test_cutoff_time_is_days_before_pickup_at_the_set_time(self):
        self.vendor.cutoff_days, self.vendor.cutoff_time = 2, '18:00'
        at = timezone.localtime(order_cutoff_at(self.vendor, '2026-12-18'))
        self.assertEqual((at.date().isoformat(), at.hour, at.minute), ('2026-12-16', 18, 0))

    def test_order_after_cutoff_is_rejected_and_before_is_accepted(self):
        self.vendor.cutoff_days, self.vendor.cutoff_time = 2, '18:00'
        self.vendor.save()
        self.as_user(self.student)
        # pickup in 1 day with a 2-day cut-off: already closed
        res = self.client.post('/api/orders/', self.order_body(day_offset=1), format='json')
        self.assertEqual(res.status_code, 400, res.content)
        self.assertEqual(res.json()['code'], 'past_cutoff')
        # pickup in 5 days: still open
        res = self.client.post('/api/orders/', self.order_body(day_offset=5), format='json')
        self.assertEqual(res.status_code, 201, res.content)

    def test_vendor_sets_and_clears_cutoff(self):
        self.as_user(self.vendor_user)
        res = self.client.patch('/api/auth/me/', {'cutoffDays': 2, 'cutoffTime': '18:30'}, format='json')
        self.assertEqual(res.status_code, 200, res.content)
        self.assertEqual((res.json()['cutoffDays'], res.json()['cutoffTime']), (2, '18:30'))
        self.vendor.refresh_from_db()
        self.assertEqual((self.vendor.cutoff_days, self.vendor.cutoff_time), (2, '18:30'))
        self.assertEqual(self.client.get('/api/vendors/vf1/').json()['cutoffDays'], 2)
        self.assertEqual(self.client.patch('/api/auth/me/', {'cutoffDays': 9}, format='json').status_code, 400)
        self.assertEqual(self.client.patch('/api/auth/me/', {'cutoffTime': '25:00'}, format='json').status_code, 400)
        self.client.patch('/api/auth/me/', {'cutoffDays': None}, format='json')
        self.vendor.refresh_from_db()
        self.assertIsNone(self.vendor.cutoff_days)


class WaitlistTests(FeatureTestCase):
    def test_can_only_join_when_sold_out(self):
        self.as_user(self.student)
        self.assertEqual(self.client.post('/api/meals/mf1/waitlist/').status_code, 400)
        self.meal.left = 0
        self.meal.save()
        self.assertEqual(self.client.post('/api/meals/mf1/waitlist/').json(), {'waiting': True})
        self.assertEqual(self.client.get('/api/meals/mf1/waitlist/').json(), {'waiting': True})
        self.assertEqual(self.client.delete('/api/meals/mf1/waitlist/').json(), {'waiting': False})

    def test_anonymous_cannot_join(self):
        self.assertEqual(self.client.post('/api/meals/mf1/waitlist/').status_code, 401)

    @override_settings(**KEYS)
    def test_restock_notifies_waitlist_once(self):
        self.meal.left = 0
        self.meal.save()
        MealWaitlist.objects.create(meal=self.meal, user=self.student)
        MealWaitlist.objects.create(meal=self.meal, user=self.other)
        self.as_user(self.vendor_user)
        with mock.patch('api.views.send_push') as sp:
            res = self.client.patch('/api/meals/mf1/', {'stock': 4}, format='json')
        self.assertEqual(res.status_code, 200, res.content)
        self.assertEqual(sp.call_count, 1)
        self.assertCountEqual([str(u) for u in sp.call_args.args[0]], [str(self.student.id), str(self.other.id)])
        self.assertFalse(MealWaitlist.objects.exists())

    @override_settings(**KEYS)
    def test_cancellation_that_frees_portions_notifies_waitlist(self):
        self.meal.left = 0
        self.meal.save()
        order = self.make_order(customer=self.other)
        MealWaitlist.objects.create(meal=self.meal, user=self.student)
        self.as_user(self.other)
        with mock.patch('api.views.send_push') as sp, self.captureOnCommitCallbacks(execute=True):
            res = self.client.post(f'/api/orders/{order.id}/cancel/', {}, format='json')
        self.assertEqual(res.status_code, 200, res.content)
        waitlist_calls = [c for c in sp.call_args_list if 'is back' in c.args[1]]
        self.assertEqual(len(waitlist_calls), 1)
        self.assertEqual([str(u) for u in waitlist_calls[0].args[0]], [str(self.student.id)])
        self.assertFalse(MealWaitlist.objects.exists())
        self.assertIsInstance(datetime.now(), datetime)
