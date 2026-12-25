"""Pre-launch fixes: lazy expiry of abandoned checkouts, unpaid-order cap, pickup-day validation, payment retry,
webhook retry signal, stale refund lock, account-deletion guard, suspended kitchens, phone masking."""
import hashlib
import hmac
import json
from datetime import timedelta
from unittest import mock

from django.test import override_settings
from django.utils import timezone

from api import views
from api.models import Meal, Order, Vendor
from api.security import mask_phone_numbers
from api.tests_feature_helpers import FeatureTestCase


class AbandonedCheckoutTests(FeatureTestCase):
    def test_stale_unpaid_order_is_released_by_the_menu_request_without_cron(self):
        order = self.make_order(payment_status='pending', qty=4)
        Meal.objects.filter(id='mf1').update(left=6)
        Order.objects.filter(id=order.id).update(created_at=timezone.now() - timedelta(minutes=45))
        views._last_unpaid_sweep[0] = 0.0
        self.assertEqual(self.client.get('/api/meals/').status_code, 200)
        order.refresh_from_db()
        self.assertIsNotNone(order.cancelled_at)
        self.assertEqual(order.payment_status, 'cancelled')
        self.assertEqual(Meal.objects.get(id='mf1').left, 10)  # 6 + the 4 portions that were reserved

    def test_fresh_unpaid_order_is_left_alone(self):
        order = self.make_order(payment_status='pending')
        views._last_unpaid_sweep[0] = 0.0
        self.client.get('/api/meals/')
        order.refresh_from_db()
        self.assertIsNone(order.cancelled_at)

    def test_a_student_cannot_hold_more_than_three_unpaid_orders(self):
        for _ in range(3):
            self.make_order(payment_status='pending')
        self.as_user(self.student)
        res = self.client.post('/api/orders/', self.order_body(), format='json')
        self.assertEqual(res.status_code, 400, res.content)
        self.assertEqual(res.json()['code'], 'too_many_unpaid')
        # another student is not affected
        self.as_user(self.other)
        self.assertEqual(self.client.post('/api/orders/', self.order_body(), format='json').status_code, 201)


class PickupDayValidationTests(FeatureTestCase):
    def test_bad_past_and_far_future_days_are_refused(self):
        self.as_user(self.student)
        for bad in ('tomorrow', '', None, self.day(-1), self.day(200), '2026-13-45'):
            res = self.client.post('/api/orders/', self.order_body(pickupDay=bad), format='json')
            self.assertEqual(res.status_code, 400, f'{bad!r} -> {res.status_code}')

    def test_a_normal_day_is_accepted(self):
        self.as_user(self.student)
        self.assertEqual(self.client.post('/api/orders/', self.order_body(day_offset=4), format='json').status_code, 201)


@override_settings(PAYSTACK_SECRET_KEY='sk_test_unit', PAYSTACK_PUBLIC_KEY='pk_test_unit')
class PaymentRetryTests(FeatureTestCase):
    def _post(self, order):
        self.as_user(self.student)
        return self.client.post('/api/payments/initialize/', {'orderId': order.id}, format='json')

    def test_second_pay_tap_reuses_the_first_paystack_session(self):
        order = self.make_order(payment_status='pending')
        fake = mock.Mock(ok=True)
        fake.json.return_value = {'status': True, 'data': {'access_code': 'AC123', 'authorization_url': 'https://checkout.paystack.com/AC123'}}
        with mock.patch('api.views.http_requests.post', return_value=fake) as post, \
                mock.patch('api.views._paystack_verify', return_value=(False, 402, 'not paid')):
            first = self._post(order)
            second = self._post(order)
        self.assertEqual(first.status_code, 200, first.content)
        self.assertEqual(second.status_code, 200, second.content)
        self.assertEqual(post.call_count, 1, 'Paystack must be asked to initialise the reference only once')
        self.assertEqual(second.json()['access_code'], 'AC123')
        self.assertEqual(first.json()['reference'], second.json()['reference'])
        self.assertNotIn('_psAccess', str(self.client.get(f'/api/orders/{order.id}/').json()))


@override_settings(PAYSTACK_SECRET_KEY='sk_test_unit')
class WebhookRetryTests(FeatureTestCase):
    def _hook(self, order, verify_result):
        order.payment_reference = 'PSK-HOOK1'
        order.payment_status = 'pending'
        order.save()
        body = json.dumps({'event': 'charge.success', 'data': {'reference': 'PSK-HOOK1', 'status': 'success', 'currency': 'GHS',
                                                              'amount': int(float(order.total) * 100)}}).encode()
        sig = hmac.new(b'sk_test_unit', body, hashlib.sha512).hexdigest()
        with mock.patch('api.views._paystack_verify', return_value=verify_result):
            return self.client.post('/api/payments/webhook/', data=body, content_type='application/json', HTTP_X_PAYSTACK_SIGNATURE=sig)

    def test_gateway_outage_asks_paystack_to_retry(self):
        res = self._hook(self.make_order(payment_status='pending'), (False, 503, 'down'))
        self.assertEqual(res.status_code, 503)

    def test_genuinely_failed_payment_is_not_retried(self):
        res = self._hook(self.make_order(payment_status='pending'), (False, 402, 'failed'))
        self.assertEqual(res.status_code, 200)


class RefundLockTests(FeatureTestCase):
    def _order_with_lock(self, age_seconds):
        ms = int((timezone.now() - timedelta(seconds=age_seconds)).timestamp() * 1000)
        return self.make_order(prep_at={'_refund': {'inFlight': True, 'updatedAt': ms}})

    @override_settings(PAYSTACK_SECRET_KEY='')
    def test_recent_lock_blocks_and_old_lock_is_ignored(self):
        recent = self._order_with_lock(30)
        self.assertEqual(views.initiate_refund(recent.id, 'test', 'sys').payment_status, 'paid')
        stale = self._order_with_lock(15 * 60)
        self.assertNotEqual(views.initiate_refund(stale.id, 'test', 'sys').payment_status, 'paid')


class AccountDeletionTests(FeatureTestCase):
    def test_cannot_delete_while_a_paid_order_is_open(self):
        self.make_order()
        self.as_user(self.student)
        res = self.client.delete('/api/auth/delete-account/')
        self.assertEqual(res.status_code, 409, res.content)
        self.assertEqual(res.json()['code'], 'open_orders')

    def test_chef_cannot_delete_while_holding_paid_orders_but_idle_student_can(self):
        self.make_order()
        self.as_user(self.vendor_user)
        self.assertEqual(self.client.delete('/api/auth/delete-account/').status_code, 409)
        self.as_user(self.other)
        self.assertEqual(self.client.delete('/api/auth/delete-account/').status_code, 200)


class SuspensionTests(FeatureTestCase):
    def test_suspending_a_chef_closes_the_kitchen(self):
        self.as_user(self.admin)
        res = self.client.patch(f'/api/admin/users/{self.vendor_user.id}/', {'active': False}, format='json')
        self.assertEqual(res.status_code, 200, res.content)
        self.assertFalse(Vendor.objects.get(id='vf1').open)
        self.as_user(self.student)
        self.assertEqual(self.client.post('/api/orders/', self.order_body(), format='json').status_code, 400)


class PhoneMaskTests(FeatureTestCase):
    def test_common_separators_are_masked(self):
        for text in ('Tel.0244123456', 'Kofi,0244123456', 'MTN/0244123456', 'call me...0244123456', '024/412/3456', 'call 024.123.4567 now', '0241234567', '024 123 4567', '024-123-4567', '024_123_4567', '+233 24 123 4567'):
            masked, hit = mask_phone_numbers(text)
            self.assertTrue(hit, text)
            self.assertNotRegex(masked, r'\d{3}.?\d{4}')

    def test_prices_and_codes_are_not_masked(self):
        for text in ('GH¢ 45.00 for 2', 'Order STW-1234', 'ready in 15 minutes', '1.5 kg', '20.00 15.00 10', 'GHS 20.00 / 15.00 / 10.00', '25/12/2026 2pm', '25.12.2026 12.30'):
            self.assertFalse(mask_phone_numbers(text)[1], text)


class PayoutPreviewTests(FeatureTestCase):
    def _released(self, meal, qty):
        return self.make_order(meal=meal, qty=qty, payment_status='released', settlement_status='released', prep_stage='collected',
                               collected_at=timezone.now())

    def test_admin_sees_what_each_kitchen_is_owed_and_batches_clear_the_list(self):
        self.vendor_user.payout = '0245550001'
        self.vendor_user.save()
        v2_user = self.other
        v2_user.is_vendor, v2_user.role, v2_user.payout = True, 'vendor', '0245550002'
        v2_user.save()
        v2 = Vendor.objects.create(id='vf2', user=v2_user, name='Second Kitchen', hall='Africa Hall', open=True, active=True)
        meal2 = Meal.objects.create(id='mf2', vendor=v2, name='Waakye', price=15, cat='Rice & sides', left=10, on=True)
        self._released(self.meal, 2)   # 2 x 20 = 40
        self._released(self.meal, 1)   # +20 = 60 for kitchen 1
        self._released(meal2, 3)       # 45 for kitchen 2
        self.as_user(self.admin)
        body = self.client.get('/api/admin/payouts/preview/').json()
        by_kitchen = {r['kitchen']: r for r in body['rows']}
        self.assertEqual((by_kitchen['Feat Kitchen']['amount'], by_kitchen['Feat Kitchen']['orders'], by_kitchen['Feat Kitchen']['payoutNumber']), (60.0, 2, '0245550001'))
        self.assertEqual((by_kitchen['Second Kitchen']['amount'], by_kitchen['Second Kitchen']['payoutNumber']), (45.0, '0245550002'))
        self.assertEqual(body['total'], 105.0)
        batch = self.client.post('/api/payouts/batches/', {}, format='json').json()
        self.assertEqual(self.client.get('/api/admin/payouts/preview/').json()['rows'], [])
        inside = self.client.get(f"/api/admin/payouts/preview/?batch={batch['id']}").json()
        self.assertEqual(inside['total'], 105.0)

    def test_students_and_vendors_cannot_read_payout_numbers(self):
        for u in (self.student, self.vendor_user):
            self.as_user(u)
            self.assertEqual(self.client.get('/api/admin/payouts/preview/').status_code, 403)


@override_settings(PAYSTACK_SECRET_KEY='sk_test_unit')
class RefundRetryTests(FeatureTestCase):
    def _pending(self, meta):
        return self.make_order(payment_status='refund_pending', payment_reference=f'PSK-RR-{Order.objects.count()}', prep_at={'_refund': meta})

    def test_job_skips_refunds_paystack_already_accepted_and_retries_failed_ones(self):
        from io import StringIO
        from django.core.management import call_command
        accepted = self._pending({'status': 'processing', 'needsAttention': False, 'updatedAt': int(timezone.now().timestamp() * 1000)})
        old = self._pending({'status': 'processing', 'needsAttention': False, 'updatedAt': 1000})
        failed = self._pending({'status': 'failed', 'needsAttention': True})
        fake = mock.Mock(status_code=200)
        fake.json.return_value = {'data': {'id': 7, 'status': 'pending'}}
        with mock.patch('api.views.http_requests.post', return_value=fake) as post:
            call_command('retry_pending_refunds', stdout=StringIO())
        self.assertEqual(post.call_count, 2)  # the failed one and the accepted-but-never-confirmed one
        self.assertEqual(Order.objects.get(id=accepted.id).prep_at['_refund']['status'], 'processing')
        self.assertEqual(Order.objects.get(id=failed.id).prep_at['_refund']['status'], 'pending')

    def test_student_is_emailed_once_per_status_change(self):
        from django.core import mail
        order = self._pending({})
        fake = mock.Mock(status_code=200)
        fake.json.return_value = {'data': {'id': 9, 'status': 'pending'}}
        with mock.patch('api.views.http_requests.post', return_value=fake):
            views.initiate_refund(order.id, 'cancel', 'sys')
            views.initiate_refund(order.id, 'retry', 'sys')
        self.assertEqual(len(mail.outbox), 1)


class OrderNotePrivacyTests(FeatureTestCase):
    def test_phone_numbers_in_dish_and_order_notes_never_reach_the_kitchen(self):
        self.as_user(self.student)
        body = self.order_body(orderNote='call me on 024.123.4567', contactNote='0241234567 at the gate')
        body['lines'][0]['note'] = 'text 024 123 4567 please'
        res = self.client.post('/api/orders/', body, format='json')
        self.assertEqual(res.status_code, 201, res.content)
        self.as_user(self.vendor_user)
        # paid orders only are visible to the kitchen: mark paid then read as vendor
        Order.objects.filter(id=res.json()['id']).update(payment_status='paid', paid_at=timezone.now())
        seen = self.client.get(f"/api/orders/{res.json()['id']}/").content.decode()
        for digits in ('123.4567', '123 4567', '0241234567'):
            self.assertNotIn(digits, seen)
        self.assertIn('[phone hidden]', seen)


class LoginTimingTests(FeatureTestCase):
    def test_unknown_email_still_pays_for_a_password_hash(self):
        with mock.patch('api.views._burn_password_hash_time') as burn:
            res = self.client.post('/api/auth/login/', {'email': 'nobody.here@st.knust.edu.gh', 'password': 'x'}, format='json')
        self.assertEqual(res.status_code, 400)
        burn.assert_called_once()


class PickupDayStoredCleanTests(FeatureTestCase):
    def test_junk_suffix_is_not_stored(self):
        self.as_user(self.student)
        body = self.order_body(day_offset=3)
        body['pickupDay'] = body['pickupDay'] + 'zzzz'
        res = self.client.post('/api/orders/', body, format='json')
        self.assertEqual(res.status_code, 201, res.content)
        self.assertEqual(Order.objects.get(id=res.json()['id']).pickup_day, body['pickupDay'][:10])


class ReviewRound2Tests(FeatureTestCase):
    def test_push_url_backslash_and_odd_hosts_are_refused(self):
        from api.push import is_allowed_push_endpoint as ok
        self.assertTrue(ok('https://fcm.googleapis.com/fcm/send/abc'))
        for bad in ('https://10.0.0.1\\.fcm.googleapis.com/x', 'https://evil.example\\@fcm.googleapis.com/x',
                    'https://fcm.googleapis.com /x', 'https://fcm.googleapis.com/x\n', 'https://exa mple.fcm.googleapis.com/x',
                    'https://fcm.googleapis.com:8443/x', 'http://fcm.googleapis.com/x'):
            self.assertFalse(ok(bad), bad)

    @override_settings(PAYSTACK_SECRET_KEY='sk_test_unit')
    def test_verify_outage_codes_are_retryable(self):
        order = self.make_order(payment_status='pending')
        resp = mock.Mock(ok=False, status_code=502)
        resp.json.return_value = {'message': 'bad gateway'}
        with mock.patch('api.views.http_requests.get', return_value=resp):
            ok_, code, _ = views._paystack_verify('PSK-X', order)
        self.assertEqual((ok_, code), (False, 503))

    @override_settings(PAYSTACK_SECRET_KEY='')
    def test_payment_arriving_after_cancel_starts_the_refund_at_once(self):
        order = self.make_order(payment_status='pending', cancelled_at=timezone.now())
        with self.captureOnCommitCallbacks(execute=True):
            result = views._mark_order_paid(order, 'paystack_webhook', 'PSK-LATE')
        self.assertEqual(result.payment_status, 'refund_pending')
        self.assertIn('_refund', Order.objects.get(id=order.id).prep_at)  # the refund was attempted straight away, not left for cron


class PayoutExpectedTotalTests(FeatureTestCase):
    def test_batch_is_refused_when_more_orders_were_released_since_the_admin_looked(self):
        self.make_order(qty=2, payment_status='released', settlement_status='released', prep_stage='collected', collected_at=timezone.now())
        self.as_user(self.admin)
        shown = self.client.get('/api/admin/payouts/preview/').json()['total']
        self.make_order(qty=1, payment_status='released', settlement_status='released', prep_stage='collected', collected_at=timezone.now())
        res = self.client.post('/api/payouts/batches/', {'expectedTotal': shown}, format='json')
        self.assertEqual(res.status_code, 409, res.content)
        self.assertEqual(res.json()['code'], 'payout_changed')
        again = self.client.get('/api/admin/payouts/preview/').json()['total']
        self.assertEqual(self.client.post('/api/payouts/batches/', {'expectedTotal': again}, format='json').status_code, 201)


from django.test import TestCase  # noqa: E402


class LaunchCheckCommandTests(TestCase):
    def test_runs_read_only_and_fails_on_a_test_environment(self):
        from io import StringIO
        from django.core.management import call_command
        from django.core.management.base import CommandError
        out = StringIO()
        with self.assertRaises(CommandError):
            call_command('launch_check', stdout=out)
        text = out.getvalue()
        self.assertIn('FAIL', text)
        self.assertNotIn('sk_', text)
