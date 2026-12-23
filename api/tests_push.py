"""Web Push: config endpoint, delivery triggers, expired-subscription cleanup, pickup reminders."""
import json
from io import StringIO
from unittest import mock

from django.core.management import call_command
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient


from api.models import Meal, Order, PushSubscription, User, Vendor
from api.security import _RATE_LIMIT_CACHE, generate_jwt_token

KEYS = {'VAPID_PUBLIC_KEY': 'pub-test-key', 'VAPID_PRIVATE_KEY': 'priv-test-key', 'VAPID_SUBJECT': 'mailto:t@example.com'}


def _user(email, **extra):
    base = dict(password='Password123', full_name=email.split('@')[0].title(), reference_id=str(20800000 + len(email)),
                phone='0241111111', hall='Africa Hall', verified=True, role='customer', account_type='customer')
    base.update(extra)
    return User.objects.create_user(email=email, **base)


class PushTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.student = _user('push.student@st.knust.edu.gh')
        cls.vendor_user = _user('push.vendor@st.knust.edu.gh', role='vendor', account_type='vendor', is_vendor=True,
                                reference_id='20899991', kitchen_name='Push Kitchen')
        cls.vendor = Vendor.objects.create(id='vp1', user=cls.vendor_user, name='Push Kitchen', hall='Africa Hall', open=True, active=True)
        cls.meal = Meal.objects.create(id='mp1', vendor=cls.vendor, name='Jollof', price=20, cat='Rice', left=10, on=True)
        for u, ep in ((cls.student, 'https://fcm.googleapis.com/fcm/send/student'), (cls.vendor_user, 'https://fcm.googleapis.com/fcm/send/vendor')):
            PushSubscription.objects.create(user=u, endpoint=ep, keys={'p256dh': 'k', 'auth': 'a'})

    def setUp(self):
        _RATE_LIMIT_CACHE.clear()
        self.client = APIClient()

    def _order(self, **extra):
        base = dict(id='STW-P' + str(Order.objects.count() + 1), customer=self.student, vendor=self.vendor, vendor_name='Push Kitchen',
                    customer_name='Push Student', email=self.student.email, lines=[{'mealId': 'mp1', 'name': 'Jollof', 'price': 20, 'qty': 1}],
                    subtotal=20, total=21, area='Africa Hall', pickup_day=timezone.localdate().isoformat(), pickup_slot='afternoon',
                    payment_status='paid')
        base.update(extra)
        return Order.objects.create(**base)

    def _as(self, user):
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {generate_jwt_token(user)}')

    def test_config_reports_disabled_without_keys(self):
        with override_settings(VAPID_PUBLIC_KEY='', VAPID_PRIVATE_KEY=''):
            res = self.client.get('/api/notifications/config/')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json(), {'enabled': False, 'publicKey': ''})

    def test_config_exposes_only_the_public_key(self):
        with override_settings(**KEYS):
            res = self.client.get('/api/notifications/config/')
        self.assertEqual(res.json(), {'enabled': True, 'publicKey': 'pub-test-key'})
        self.assertNotIn('priv-test-key', res.content.decode())

    @override_settings(**KEYS)
    def test_ready_stage_notifies_the_customer_only(self):
        order = self._order()
        self._as(self.vendor_user)
        with mock.patch('pywebpush.webpush') as wp, self.captureOnCommitCallbacks(execute=True):
            res = self.client.post(f'/api/orders/{order.id}/prep/', {'stage': 'ready'}, format='json')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(wp.call_count, 1)
        sent = wp.call_args.kwargs
        self.assertEqual(sent['subscription_info']['endpoint'], 'https://fcm.googleapis.com/fcm/send/student')
        payload = json.loads(sent['data'])
        self.assertIn('ready', payload['title'].lower())
        self.assertNotIn(self.student.email, sent['data'])

    @override_settings(**KEYS)
    def test_earlier_stages_do_not_notify(self):
        order = self._order()
        self._as(self.vendor_user)
        with mock.patch('pywebpush.webpush') as wp, self.captureOnCommitCallbacks(execute=True):
            self.client.post(f'/api/orders/{order.id}/prep/', {'stage': 'cooking'}, format='json')
        self.assertEqual(wp.call_count, 0)

    @override_settings(**KEYS)
    def test_paid_order_notifies_the_vendor_without_customer_details(self):
        from api.views import _send_vendor_push
        order = self._order()
        with mock.patch('pywebpush.webpush') as wp, self.captureOnCommitCallbacks(execute=True):
            _send_vendor_push(order)
        self.assertEqual(wp.call_count, 1)
        sent = wp.call_args.kwargs
        self.assertEqual(sent['subscription_info']['endpoint'], 'https://fcm.googleapis.com/fcm/send/vendor')
        for secret in (self.student.email, 'Push Student', self.student.phone):
            self.assertNotIn(secret, sent['data'])

    @override_settings(**KEYS)
    def test_vendor_cancel_notifies_customer_and_customer_cancel_notifies_vendor(self):
        a = self._order()
        self._as(self.vendor_user)
        with mock.patch('pywebpush.webpush') as wp, self.captureOnCommitCallbacks(execute=True):
            self.client.post(f'/api/orders/{a.id}/cancel/', {}, format='json')
        self.assertEqual([c.kwargs['subscription_info']['endpoint'] for c in wp.call_args_list], ['https://fcm.googleapis.com/fcm/send/student'])
        b = self._order()
        self._as(self.student)
        with mock.patch('pywebpush.webpush') as wp, self.captureOnCommitCallbacks(execute=True):
            res = self.client.post(f'/api/orders/{b.id}/cancel/', {}, format='json')
        self.assertEqual(res.status_code, 200, res.content)
        self.assertEqual([c.kwargs['subscription_info']['endpoint'] for c in wp.call_args_list], ['https://fcm.googleapis.com/fcm/send/vendor'])

    @override_settings(**KEYS)
    def test_gone_subscription_is_deleted(self):
        from pywebpush import WebPushException
        from api.push import _deliver
        gone = mock.Mock(status_code=410)
        with mock.patch('pywebpush.webpush', side_effect=WebPushException('gone', response=gone)):
            sent = _deliver([self.student.id], {'title': 't', 'body': 'b'})
        self.assertEqual(sent, 0)
        self.assertFalse(PushSubscription.objects.filter(user=self.student).exists())

    @override_settings(VAPID_PUBLIC_KEY='', VAPID_PRIVATE_KEY='')
    def test_nothing_is_sent_without_keys(self):
        order = self._order()
        self._as(self.vendor_user)
        with mock.patch('pywebpush.webpush') as wp, self.captureOnCommitCallbacks(execute=True):
            self.client.post(f'/api/orders/{order.id}/prep/', {'stage': 'ready'}, format='json')
        self.assertEqual(wp.call_count, 0)

    @override_settings(**KEYS)
    def test_pickup_reminder_runs_once_per_order(self):
        self._order()
        self._order(pickup_day='2099-01-01')  # not today
        self._order(payment_status='pending')  # unpaid
        with mock.patch('pywebpush.webpush') as wp, self.captureOnCommitCallbacks(execute=True):
            call_command('send_pickup_reminders', stdout=StringIO())
        endpoints = sorted(c.kwargs['subscription_info']['endpoint'] for c in wp.call_args_list)
        self.assertEqual(endpoints, ['https://fcm.googleapis.com/fcm/send/student', 'https://fcm.googleapis.com/fcm/send/vendor'])
        with mock.patch('pywebpush.webpush') as wp, self.captureOnCommitCallbacks(execute=True):
            call_command('send_pickup_reminders', stdout=StringIO())
        self.assertEqual(wp.call_count, 0)


class PushEndpointAllowlistTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.student = _user('push.allow@st.knust.edu.gh')

    def setUp(self):
        _RATE_LIMIT_CACHE.clear()
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {generate_jwt_token(self.student)}')

    def _sub(self, endpoint):
        return self.client.post('/api/notifications/subscribe/', {'endpoint': endpoint, 'keys': {'p256dh': 'k', 'auth': 'a'}}, format='json')

    def test_real_push_services_are_accepted(self):
        for ep in ('https://fcm.googleapis.com/fcm/send/abc', 'https://updates.push.services.mozilla.com/wpush/v2/abc',
                   'https://web.push.apple.com/abc', 'https://wns2-par02p.notify.windows.com/w/?token=abc'):
            self.assertEqual(self._sub(ep).status_code, 201, ep)

    def test_arbitrary_and_internal_hosts_are_refused(self):
        for ep in ('https://evil.example.com/x', 'https://127.0.0.1/x', 'https://169.254.169.254/latest', 'https://localhost/x',
                   'https://fcm.googleapis.com.evil.com/x', 'https://evilfcm.googleapis.com@evil.com/x',
                   'https://user:pw@fcm.googleapis.com/x', 'https://fcm.googleapis.com:8443/x', 'http://fcm.googleapis.com/x'):
            self.assertEqual(self._sub(ep).status_code, 400, ep)
        self.assertEqual(PushSubscription.objects.filter(user=self.student).count(), 0)

    @override_settings(**KEYS)
    def test_previously_stored_bad_endpoints_are_never_contacted(self):
        from api.push import _deliver
        PushSubscription.objects.create(user=self.student, endpoint='https://internal.example.com/x', keys={'p256dh': 'k', 'auth': 'a'})
        with mock.patch('pywebpush.webpush') as wp:
            self.assertEqual(_deliver([self.student.id], {'title': 't', 'body': 'b'}), 0)
        wp.assert_not_called()


class AsyncDeliveryTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.student = _user('push.async@st.knust.edu.gh')

    @override_settings(PUSH_ASYNC=True, **KEYS)
    def test_delivery_runs_on_a_background_thread_after_commit(self):
        import threading
        from api.push import send_push
        seen = {}

        def fake(ids, payload):
            seen['thread'] = threading.current_thread().name
            seen['payload'] = payload

        with mock.patch('api.push._deliver', side_effect=fake), self.captureOnCommitCallbacks(execute=True):
            send_push([self.student.id], 'Hello', 'World', url='/app', tag='t')
        import time
        for _ in range(50):
            if seen:
                break
            time.sleep(0.1)
        self.assertTrue(seen.get('thread', '').startswith('stew-push'), seen)
        self.assertEqual(seen['payload']['title'], 'Hello')
