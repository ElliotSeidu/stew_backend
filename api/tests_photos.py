"""Photo reviews (shown only after moderation) and kitchen photos."""
from api.models import Review
from api.tests_feature_helpers import FeatureTestCase

PNG = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=='
SVG = 'data:image/svg+xml;base64,PHN2Zz48L3N2Zz4='


class PhotoTests(FeatureTestCase):
    def _collected_order(self):
        return self.make_order(payment_status='released', prep_stage='collected', settlement_status='released')

    def test_review_photo_is_hidden_until_approved(self):
        order = self._collected_order()
        self.as_user(self.student)
        res = self.client.post('/api/reviews/', {'orderId': order.id, 'rating': 5, 'text': 'Lovely jollof, would buy again.', 'photo': PNG}, format='json')
        self.assertIn(res.status_code, (200, 201), res.content)
        review = Review.objects.get(order_id=order.id)
        self.assertEqual(review.photo, PNG)
        self.client.credentials()
        public = self.client.get('/api/vendors/vf1/reviews/').json()
        self.assertEqual(public[0]['photo'], '')
        self.as_user(self.admin)
        queue = self.client.get('/api/admin/reviews/queue/').json()
        self.assertEqual(next(r for r in queue if r['orderId'] == order.id)['photo'], PNG)
        review.moderation_status = 'visible'
        review.save()
        self.client.credentials()
        self.assertEqual(self.client.get('/api/vendors/vf1/reviews/').json()[0]['photo'], PNG)

    def test_svg_review_photo_is_rejected(self):
        order = self._collected_order()
        self.as_user(self.student)
        res = self.client.post('/api/reviews/', {'orderId': order.id, 'rating': 4, 'text': 'Good food, fair price.', 'photo': SVG}, format='json')
        self.assertEqual(res.status_code, 400)
        self.assertFalse(Review.objects.filter(order_id=order.id).exists())

    def test_kitchen_photos_up_to_four_on_the_public_page(self):
        self.as_user(self.vendor_user)
        res = self.client.patch('/api/auth/me/', {'kitchenPhotos': [PNG, PNG]}, format='json')
        self.assertEqual(res.status_code, 200, res.content)
        self.assertEqual(len(res.json()['kitchenPhotos']), 2)
        self.assertEqual(self.client.patch('/api/auth/me/', {'kitchenPhotos': [PNG] * 5}, format='json').status_code, 400)
        self.assertEqual(self.client.patch('/api/auth/me/', {'kitchenPhotos': [SVG]}, format='json').status_code, 400)
        self.client.credentials()
        self.assertEqual(len(self.client.get('/api/vendors/vf1/').json()['photos']), 2)
        self.assertNotIn('photos', self.client.get('/api/vendors/').json()[0])
