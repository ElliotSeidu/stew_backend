"""Referral codes: tracking only, no rewards."""
from unittest import mock

from api.models import User
from api.tests_feature_helpers import FeatureTestCase


class ReferralTests(FeatureTestCase):
    def _register(self, email, **extra):
        body = {'fullName': 'New Student', 'email': email, 'referenceId': '20899123', 'phone': '0245555555',
                'hall': 'Africa Hall', 'password': 'Password123', 'accountType': 'customer'}
        body.update(extra)
        with mock.patch('api.views._dispatch_otp_email'):
            return self.client.post('/api/auth/register/', body, format='json')

    def test_each_student_gets_one_stable_code(self):
        self.as_user(self.student)
        a = self.client.get('/api/referrals/me/').json()
        b = self.client.get('/api/referrals/me/').json()
        self.assertRegex(a['code'], r'^STEW[A-Z2-9]{5}$')
        self.assertEqual(a['code'], b['code'])
        self.assertEqual((a['joined'], a['verified']), (0, 0))

    def test_signing_up_with_a_code_is_counted_without_revealing_names(self):
        self.as_user(self.student)
        code = self.client.get('/api/referrals/me/').json()['code']
        self.client.credentials()
        res = self._register('new.friend@st.knust.edu.gh', referralCode=code.lower())
        self.assertEqual(res.status_code, 201, res.content)
        friend = User.objects.get(email='new.friend@st.knust.edu.gh')
        self.assertEqual(str(friend.referred_by_id), str(self.student.id))
        self.as_user(self.student)
        mine = self.client.get('/api/referrals/me/').json()
        self.assertEqual((mine['joined'], mine['verified']), (1, 0))
        self.assertNotIn('new.friend', str(mine))

    def test_unknown_code_does_not_block_signup(self):
        res = self._register('no.code@st.knust.edu.gh', referralCode='STEWNOPE1')
        self.assertEqual(res.status_code, 201, res.content)
        self.assertIsNone(User.objects.get(email='no.code@st.knust.edu.gh').referred_by_id)

    def test_admin_leaderboard_and_access(self):
        self.as_user(self.student)
        code = self.client.get('/api/referrals/me/').json()['code']
        self.client.credentials()
        self._register('a.friend@st.knust.edu.gh', referralCode=code)
        User.objects.filter(email='a.friend@st.knust.edu.gh').update(verified=True)
        self.as_user(self.student)
        self.assertEqual(self.client.get('/api/admin/referrals/').status_code, 403)
        self.as_user(self.admin)
        rows = self.client.get('/api/admin/referrals/').json()
        self.assertEqual((rows[0]['code'], rows[0]['joined'], rows[0]['verified']), (code, 1, 1))
