"""Shared fixtures for the feature tests (cut-off, waitlist, standing orders, allergens, photos, referrals, metrics)."""
from datetime import timedelta

from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from api.models import Meal, Order, User, Vendor
from api.security import _RATE_LIMIT_CACHE, generate_jwt_token

KEYS = {'VAPID_PUBLIC_KEY': 'pub', 'VAPID_PRIVATE_KEY': 'priv', 'VAPID_SUBJECT': 'mailto:t@example.com'}
_n = [0]


def make_user(email, **extra):
    _n[0] += 1
    base = dict(password='Password123', full_name=email.split('@')[0].replace('.', ' ').title(),
                reference_id=str(20860000 + _n[0]), phone='0241111111', hall='Africa Hall',
                verified=True, role='customer', account_type='customer')
    base.update(extra)
    return User.objects.create_user(email=email, **base)


class FeatureTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.student = make_user('feat.student@st.knust.edu.gh')
        cls.other = make_user('feat.other@st.knust.edu.gh')
        cls.vendor_user = make_user('feat.vendor@st.knust.edu.gh', role='vendor', account_type='vendor', is_vendor=True, kitchen_name='Feat Kitchen')
        cls.vendor = Vendor.objects.create(id='vf1', user=cls.vendor_user, name='Feat Kitchen', hall='Africa Hall', open=True, active=True)
        cls.meal = Meal.objects.create(id='mf1', vendor=cls.vendor, name='Jollof', price=20, cat='Rice & sides', left=10, on=True)
        cls.admin = User.objects.create_superuser(email='feat.admin@st.knust.edu.gh', password='AdminPassword123', full_name='Feat Admin')

    def setUp(self):
        _RATE_LIMIT_CACHE.clear()
        self.client = APIClient()

    def as_user(self, user):
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {generate_jwt_token(user)}')

    def day(self, offset):
        return (timezone.localdate() + timedelta(days=offset)).isoformat()

    def order_body(self, meal=None, qty=1, day_offset=3, **extra):
        meal = meal or self.meal
        price = float(meal.price)
        body = {
            'vendorId': meal.vendor_id, 'vendorName': meal.vendor.name,
            'lines': [{'mealId': meal.id, 'name': meal.name, 'price': price, 'qty': qty, 'note': ''}],
            'area': 'Africa Hall', 'contactNote': '', 'phone': '0241234567', 'pickupDay': self.day(day_offset),
            'pickupSlot': 'afternoon', 'orderNote': '', 'subtotal': price * qty,
            'expectedTotal': round(price * qty * 1.05, 2),
        }
        body.update(extra)
        return body

    def make_order(self, customer=None, meal=None, qty=1, day_offset=3, **fields):
        meal = meal or self.meal
        customer = customer or self.student
        base = dict(id=f'STW-F{Order.objects.count() + 1}', customer=customer, vendor=meal.vendor, vendor_name=meal.vendor.name,
                    customer_name=customer.full_name, email=customer.email,
                    lines=[{'mealId': meal.id, 'name': meal.name, 'price': float(meal.price), 'qty': qty}],
                    subtotal=float(meal.price) * qty, total=round(float(meal.price) * qty * 1.05, 2), area='Africa Hall',
                    pickup_day=self.day(day_offset), pickup_slot='afternoon', payment_status='paid')
        base.update(fields)
        return Order.objects.create(**base)
