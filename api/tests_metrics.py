"""Admin metrics: aggregates only."""
from api.tests_feature_helpers import FeatureTestCase


class MetricsTests(FeatureTestCase):
    def test_admin_only(self):
        self.as_user(self.student)
        self.assertEqual(self.client.get('/api/admin/metrics/').status_code, 403)
        self.client.credentials()
        self.assertEqual(self.client.get('/api/admin/metrics/').status_code, 401)

    def test_numbers_add_up(self):
        self.make_order(qty=2)                      # student, paid
        self.make_order(qty=1)                      # student again -> repeat customer
        self.make_order(customer=self.other, qty=3)  # other, paid
        from django.utils import timezone
        self.make_order(customer=self.other, qty=1, cancelled_at=timezone.now(), payment_status='refunded')
        self.make_order(qty=5, payment_status='pending')  # unpaid: ignored
        self.as_user(self.admin)
        m = self.client.get('/api/admin/metrics/').json()
        self.assertEqual(m['last30']['orders'], 4)
        self.assertEqual(m['last30']['cancelled'], 1)
        self.assertEqual(m['last30']['cancellationRate'], 0.25)
        self.assertEqual((m['customers']['buyers'], m['customers']['repeat']), (2, 2))
        self.assertEqual(len(m['weeks']), 8)
        self.assertEqual(m['weeks'][-1]['orders'], 4)
        self.assertEqual(m['topDishes'][0], {'name': 'Jollof', 'portions': 6})
        hall = next(h for h in m['halls'] if h['hall'] == 'Africa Hall')
        self.assertEqual((hall['orders'], hall['kitchens']), (4, 1))
        body = str(m)
        for secret in (self.student.email, self.student.phone, self.student.full_name):
            self.assertNotIn(secret, body)
