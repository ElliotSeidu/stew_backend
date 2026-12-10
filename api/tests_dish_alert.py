"""'Tell me when food is up': one-time alert when a kitchen publishes a dish."""
from unittest import mock

from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from api.models import DishAlert, User, Vendor
from api.security import _RATE_LIMIT_CACHE, generate_jwt_token

KEYS = {'VAPID_PUBLIC_KEY': 'pub', 'VAPID_PRIVATE_KEY': 'priv', 'VAPID_SUBJECT': 'mailto:t@example.com'}


def _user(email, ref, **extra):
    base = dict(password='Password123', full_name='T', reference_id=ref, phone='0241111111', hall='Africa Hall',
                verified=True, role='customer', account_type='customer')
    base.update(extra)
    return User.objects.create_user(email=email, **base)


class DishAlertTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.student = _user('alert.student@st.knust.edu.gh', '20877701')
        cls.other = _user('alert.other@st.knust.edu.gh', '20877702')
        cls.vendor_user = _user('alert.vendor@st.knust.edu.gh', '20877703', role='vendor', account_type='vendor', is_vendor=True)
        cls.vendor = Vendor.objects.create(id='va1', user=cls.vendor_user, name='Alert Kitchen', hall='Africa Hall', open=True, active=True)

    def setUp(self):
        _RATE_LIMIT_CACHE.clear()
        self.client = APIClient()

    def _as(self, u):
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {generate_jwt_token(u)}')

    def _add_dish(self):
        self._as(self.vendor_user)
        return self.client.post('/api/meals/', {'name': 'Waakye', 'desc': 'Rice and beans with stew.', 'price': 15, 'stock': 5, 'cat': 'Rice & sides'}, format='json')

    def test_student_can_ask_check_and_cancel(self):
        self._as(self.student)
        self.assertEqual(self.client.get('/api/notifications/dish-alert/').json(), {'waiting': False})
        self.assertEqual(self.client.post('/api/notifications/dish-alert/').json(), {'waiting': True})
        self.client.post('/api/notifications/dish-alert/')  # idempotent
        self.assertEqual(DishAlert.objects.filter(user=self.student).count(), 1)
        self.assertEqual(self.client.delete('/api/notifications/dish-alert/').json(), {'waiting': False})

    def test_anonymous_cannot_use_it(self):
        self.assertEqual(self.client.post('/api/notifications/dish-alert/').status_code, 401)

    @override_settings(**KEYS)
    def test_first_dish_notifies_waiting_students_once(self):
        DishAlert.objects.create(user=self.student)
        DishAlert.objects.create(user=self.other)
        with mock.patch('api.views.send_push') as sp, self.captureOnCommitCallbacks(execute=True):
            res = self._add_dish()
        self.assertEqual(res.status_code, 201, res.content)
        self.assertEqual(sp.call_count, 1)
        self.assertCountEqual([str(u) for u in sp.call_args.args[0]], [str(self.student.id), str(self.other.id)])
        self.assertIn('Waakye', sp.call_args.args[2])
        self.assertFalse(DishAlert.objects.exists())
        with mock.patch('api.views.send_push') as sp:
            self._add_dish()
        sp.assert_not_called()

    @override_settings(VAPID_PUBLIC_KEY='', VAPID_PRIVATE_KEY='')
    def test_alerts_are_kept_until_push_is_configured(self):
        DishAlert.objects.create(user=self.student)
        with mock.patch('api.views.send_push') as sp:
            self._add_dish()
        sp.assert_not_called()
        self.assertTrue(DishAlert.objects.filter(user=self.student).exists())
