"""Release-hardening tests: deny-by-default and an explicit public-endpoint allowlist."""
from django.conf import settings
from django.test import TestCase
from rest_framework.test import APIClient

from api import urls as api_urls

# Endpoints that are intentionally reachable without a login. Anything else must answer 401/403
# when called anonymously. Adding a route here is a deliberate security decision.
PUBLIC = {
    'health', 'register', 'verify_email', 'resend_code', 'login', 'forgot_password', 'reset_password',
    'request_login_code', 'login_with_code', 'check_reference', 'vendors_list', 'vendor_detail',
    'vendor_reviews', 'meals_list', 'order_policy', 'paystack_webhook', 'analytics_events', 'push_config',
}


class DenyByDefaultTests(TestCase):
    def test_default_permission_is_not_allow_any(self):
        defaults = settings.REST_FRAMEWORK.get('DEFAULT_PERMISSION_CLASSES')
        self.assertTrue(defaults)
        self.assertNotIn('rest_framework.permissions.AllowAny', defaults)

    def test_every_non_public_route_rejects_anonymous_requests(self):
        client = APIClient()
        checked = []
        for pattern in api_urls.urlpatterns:
            name = pattern.name
            if name in PUBLIC:
                continue
            route = str(pattern.pattern)
            for placeholder in ('<str:pk>', '<str:code>', '<str:orderId>', '<str:vendorId>'):
                route = route.replace(placeholder, 'x')
            url = '/api/' + route
            for method in ('get', 'post'):
                resp = getattr(client, method)(url, {}, format='json')
                self.assertIn(
                    resp.status_code, (401, 403),
                    f'{method.upper()} {url} ({name}) answered {resp.status_code} anonymously',
                )
            checked.append(name)
        self.assertGreater(len(checked), 30)

    def test_public_allowlist_only_names_real_routes(self):
        names = {p.name for p in api_urls.urlpatterns}
        self.assertEqual(PUBLIC - names, set())
