"""Allergen and diet tags on dishes."""
from api.models import Meal
from api.tests_feature_helpers import FeatureTestCase


class AllergenTests(FeatureTestCase):
    def test_vendor_tags_a_new_dish_and_unknown_tags_are_dropped(self):
        self.as_user(self.vendor_user)
        res = self.client.post('/api/meals/', {'name': 'Fish stew', 'desc': 'Tilapia in tomato stew.', 'price': 30, 'stock': 5,
                                               'allergens': ['fish', 'FISH', 'glitter'], 'diet': ['spicy', 'carnivore']}, format='json')
        self.assertEqual(res.status_code, 201, res.content)
        self.assertEqual((res.json()['allergens'], res.json()['diet']), (['fish'], ['spicy']))

    def test_vendor_updates_tags_and_public_menu_shows_them(self):
        self.as_user(self.vendor_user)
        res = self.client.patch('/api/meals/mf1/', {'allergens': ['groundnuts', 'eggs'], 'diet': ['vegetarian']}, format='json')
        self.assertEqual(res.status_code, 200, res.content)
        self.client.credentials()
        meal = next(m for m in self.client.get('/api/meals/').json() if m['id'] == 'mf1')
        self.assertEqual((meal['allergens'], meal['diet']), (['eggs', 'groundnuts'], ['vegetarian']))

    def test_tags_must_be_a_list(self):
        self.as_user(self.vendor_user)
        res = self.client.patch('/api/meals/mf1/', {'allergens': 'fish'}, format='json')
        self.assertEqual(res.status_code, 400)
        self.assertEqual(Meal.objects.get(id='mf1').allergens, [])
