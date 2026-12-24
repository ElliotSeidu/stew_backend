import hmac
import hashlib
import json
import logging
import re
import requests as http_requests
import secrets
from datetime import datetime, timedelta
from decimal import Decimal, ROUND_HALF_UP, InvalidOperation
from urllib.parse import urlparse
from django.conf import settings
from django.core.mail import EmailMessage, send_mail
from django.db import models, transaction
from django.db.models import Avg, Count, Sum, Min, Max, Exists, OuterRef
from django.db.models.functions import ExtractWeekDay
from django.utils import timezone as dj_timezone
from django.utils.html import strip_tags
from rest_framework import status
from rest_framework.decorators import api_view, authentication_classes, permission_classes, throttle_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.exceptions import ValidationError


def escape(value) -> str:
    """Strips HTML tags and angle brackets while preserving normal punctuation (e.g. apostrophes) for JSON responses."""
    return strip_tags(str(value or '')).replace('<', '').replace('>', '')

from api.authentication import JWTAuthentication, IsStudentUser, IsVendorUser, IsAdminUser, is_platform_admin
from api.models import (
    User, Vendor, Meal, Order, Review, Compliance,
    PayoutBatch, SupportCase, PushSubscription, AuditEntry, AnalyticsEvent,
    FailedLoginEvent,
)
from api.serializers import (
    UserSerializer, RegisterSerializer, VendorSerializer,
    MealSerializer, OrderSerializer, ReviewSerializer,
    ComplianceSerializer, PayoutBatchSerializer, SupportCaseSerializer,
    AuditEntrySerializer, AdminUserSerializer
)
from api.security import (
    generate_6digit_code, hash_token, verify_hashed_token,
    generate_jwt_token, check_rate_limit, revoke_jwt_token, get_client_ip
)
from api.validators import clean_knust_email, validate_student_ref_id, validate_ghana_phone
from api.push import is_allowed_push_endpoint, push_enabled, send_push
from api.models import DishAlert, MealWaitlist, StandingOrder

logger = logging.getLogger(__name__)


def record_audit(actor, action, entity_type, entity_id, extra=None):
    """Appends an immutable audit log entry."""
    try:
        entry_id = f"AUD-{int(dj_timezone.now().timestamp() * 1000)}-{secrets.token_hex(2)}"
        AuditEntry.objects.create(
            id=entry_id,
            actor=str(actor)[:150],
            action=str(action)[:100],
            entity_type=str(entity_type)[:64],
            entity_id=str(entity_id)[:64],
            extra=extra or {}
        )
    except Exception as e:
        logger.error(f"Audit log failure: {e}")


def _is_order_owner(user, order) -> bool:
    if not (user and user.is_authenticated):
        return False
    return bool(
        (order.customer_id and str(order.customer_id) == str(user.id))
        or (order.email and order.email == user.email)
    )


def _is_order_vendor(user, order) -> bool:
    return bool(
        user
        and user.is_authenticated
        and order.vendor
        and order.vendor.user_id
        and str(order.vendor.user_id) == str(user.id)
    )


def _is_order_participant(user, order) -> bool:
    return _is_order_owner(user, order) or _is_order_vendor(user, order) or is_platform_admin(user)


def _is_order_vendor_or_admin(user, order) -> bool:
    return _is_order_vendor(user, order) or is_platform_admin(user)


def _hidden_from_vendor(user, order) -> bool:
    """True when the caller is acting solely as the assigned vendor on an unpaid order."""
    return bool(
        _is_order_vendor(user, order)
        and not _is_order_owner(user, order)
        and not is_platform_admin(user)
        and not order.is_vendor_visible
    )


def _inactive_vendor_response(user, vendor):
    """Returns a 403 Response if a non-admin caller operates on a suspended or missing kitchen."""
    if is_platform_admin(user):
        return None
    if not vendor or not vendor.active:
        return Response(
            {'message': 'Your kitchen is currently suspended or inactive.'},
            status=status.HTTP_403_FORBIDDEN,
        )
    return None


def _terminal_order_response(order):
    """Returns a 400 Response if an order is already cancelled or collected."""
    if order.cancelled_at or order.collected_at or order.prep_stage == 'collected':
        return Response(
            {'message': 'This order is already completed or cancelled.'},
            status=status.HTTP_400_BAD_REQUEST,
        )
    return None


ALLERGENS = ('fish', 'shellfish', 'groundnuts', 'tree_nuts', 'eggs', 'milk', 'gluten', 'soy')
DIETS = ('vegetarian', 'vegan', 'spicy')


def _clean_tags(raw, allowed, field):
    """Keep only known tags; reject anything that is not a list."""
    if raw in (None, ''):
        return []
    if not isinstance(raw, list):
        raise ValidationError({field: 'Send a list.'})
    return sorted({str(t).strip().lower() for t in raw if str(t).strip().lower() in allowed})


def order_cutoff_at(vendor, pickup_day):
    """When orders for `pickup_day` (YYYY-MM-DD) close for this kitchen, or None if it has no cut-off."""
    if vendor is None or vendor.cutoff_days is None:
        return None
    try:
        day = datetime.strptime(str(pickup_day)[:10], '%Y-%m-%d').date()
        hh, mm = (int(x) for x in str(vendor.cutoff_time or '18:00').split(':', 1))
    except (TypeError, ValueError):
        return None
    close_day = day - timedelta(days=int(vendor.cutoff_days))
    return dj_timezone.make_aware(datetime(close_day.year, close_day.month, close_day.day, hh, mm))


def _notify_meal_waitlist(meal_ids) -> None:
    """Tell students waiting on these dishes that portions are back (once), if any are now available."""
    if not push_enabled():
        return
    for meal in Meal.objects.select_related('vendor').filter(id__in=list(meal_ids), left__gt=0, on=True, vendor__active=True):
        with transaction.atomic():
            waiting = MealWaitlist.objects.select_for_update().filter(meal=meal)
            user_ids = list(waiting.values_list('user_id', flat=True))
            if not user_ids:
                continue
            waiting.delete()
            send_push(user_ids, f'{meal.name} is back', f"{meal.vendor.name} has {meal.left} portion{'s' if meal.left != 1 else ''} again. Order before it sells out.",
                      url=f'/app/vendors/{meal.vendor_id}', tag=f'waitlist-{meal.id}')


_last_unpaid_sweep = [0.0]


def sweep_expired_unpaid_orders(limit: int = 50, force: bool = False) -> int:
    """Cancel unpaid orders past their time limit and give the stock back.

    The management command does the same on a schedule; this runs opportunistically from busy request
    paths (at most once a minute per process) so abandoned checkouts never hold stock if no scheduler runs.
    """
    import time
    now_mono = time.monotonic()
    if not force and now_mono - _last_unpaid_sweep[0] < 60:
        return 0
    _last_unpaid_sweep[0] = now_mono
    ttl = max(1, int(getattr(settings, 'UNPAID_ORDER_TTL_MINUTES', 30)))
    cutoff = dj_timezone.now() - timedelta(minutes=ttl)
    ids = list(
        Order.objects.filter(cancelled_at__isnull=True, paid_at__isnull=True, payment_status='pending', created_at__lte=cutoff)
        .order_by('created_at', 'id').values_list('id', flat=True)[:limit]
    )
    expired = 0
    for oid in ids:
        with transaction.atomic():
            locked = Order.objects.select_for_update().filter(pk=oid).first()
            if (not locked or locked.cancelled_at is not None or locked.is_vendor_visible
                    or locked.payment_status != 'pending' or (locked.created_at and locked.created_at > cutoff)):
                continue
            prep_at = dict(locked.prep_at or {})
            prep_at['_expired'] = True
            locked.cancelled_at = dj_timezone.now()
            locked.payment_status = 'cancelled'
            locked.prep_at = prep_at
            locked.save(update_fields=['cancelled_at', 'payment_status', 'prep_at'])
            _restore_order_stock(locked)
            record_audit('system', 'order_expired_unpaid', 'order', locked.id, {'ttlMinutes': ttl, 'lazy': True})
            expired += 1
    return expired


MAX_OPEN_UNPAID_ORDERS = 3
_DUMMY_PASSWORD_HASH = []


def _burn_password_hash_time(password) -> None:
    from django.contrib.auth.hashers import check_password, make_password
    if not _DUMMY_PASSWORD_HASH:
        _DUMMY_PASSWORD_HASH.append(make_password('stew-timing-equaliser'))
    check_password(str(password or ''), _DUMMY_PASSWORD_HASH[0])


def _no_phones(text: str) -> str:
    """Free-text notes the other party can read must not carry phone numbers (contact stays inside the app)."""
    from api.security import mask_phone_numbers
    return mask_phone_numbers(text)[0]


def _restore_order_stock(order) -> None:
    """Idempotently restores meal stock quantities for every item line on a cancelled order."""
    with transaction.atomic():
        locked_order = Order.objects.select_for_update().get(pk=order.pk)
        prep_at = dict(locked_order.prep_at or {})
        if prep_at.get('_stockRestored'):
            return
        qty_by_meal = {}
        for line in locked_order.lines or []:
            try:
                qty = int(line.get('qty') or 0)
            except (TypeError, ValueError):
                continue
            meal_id = str(line.get('mealId') or '').strip()
            if meal_id and qty > 0:
                qty_by_meal[meal_id] = qty_by_meal.get(meal_id, 0) + qty
        if qty_by_meal:
            sorted_ids = sorted(qty_by_meal.keys())
            list(Meal.objects.select_for_update().filter(id__in=sorted_ids).order_by('id'))
            for meal_id in sorted_ids:
                Meal.objects.filter(id=meal_id).update(left=models.F('left') + qty_by_meal[meal_id])
        prep_at['_stockRestored'] = True
        locked_order.prep_at = prep_at
        locked_order.save(update_fields=['prep_at'])
    if qty_by_meal:
        transaction.on_commit(lambda: _notify_meal_waitlist(qty_by_meal.keys()))
        order.prep_at = prep_at


def _parse_pagination(request, default_limit: int = 200, max_limit: int = 500):
    try:
        raw_limit = int(request.query_params.get('limit', default_limit))
    except (TypeError, ValueError):
        raw_limit = default_limit
    try:
        raw_offset = int(request.query_params.get('offset', 0))
    except (TypeError, ValueError):
        raw_offset = 0
    return max(1, min(max_limit, raw_limit)), max(0, raw_offset)


def _bound_queryset(request, queryset, default_limit: int = 200, max_limit: int = 500):
    """Slices a queryset using optional ?limit=&offset= params while keeping a hard upper bound."""
    limit, offset = _parse_pagination(request, default_limit=default_limit, max_limit=max_limit)
    return queryset[offset:offset + limit]


def _paginated_response(request, queryset, serializer_cls, default_limit: int = 200, max_limit: int = 500, context=None) -> Response:
    """Returns serialized slice with X-Total-Count / X-Truncated headers or ?envelope=true wrapper."""
    limit, offset = _parse_pagination(request, default_limit=default_limit, max_limit=max_limit)
    total = queryset.count()
    items = list(queryset[offset:offset + limit])
    truncated = (offset + len(items)) < total
    serialized = serializer_cls(items, many=True, context=context or {}).data
    wants_envelope = str(request.query_params.get('envelope', '')).strip().lower() in ('1', 'true', 'yes')
    payload = {
        'results': serialized,
        'total': total,
        'limit': limit,
        'offset': offset,
        'truncated': truncated,
    } if wants_envelope else serialized
    resp = Response(payload)
    resp['X-Total-Count'] = str(total)
    resp['X-Result-Limit'] = str(limit)
    resp['X-Result-Offset'] = str(offset)
    resp['X-Truncated'] = 'true' if truncated else 'false'
    return resp


_WEEKDAY_LABELS = {2: 'Mon', 3: 'Tue', 4: 'Wed', 5: 'Thu', 6: 'Fri', 7: 'Sat', 1: 'Sun'}
_ORDERED_DAY_KEYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']


def _zero_sales_by_day():
    return [{'d': d, 'v': 0.0} for d in _ORDERED_DAY_KEYS]


_SAFE_DATA_IMAGE_RE = re.compile(r'^data:image/(?:png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/]+={0,2}$', re.IGNORECASE)


def _sanitize_media_url(raw_val, max_len: int = 600000) -> str:
    """Allows empty string, validated raster data:image/*;base64 URIs, https:// URLs, or single-slash relative paths."""
    val = str(raw_val or '').strip()
    if not val:
        return ''
    if len(val) > max_len:
        raise ValidationError(f'Image or URL exceeds maximum length ({max_len} characters).')
    if _SAFE_DATA_IMAGE_RE.match(val):
        return val
    if val.startswith('https://') and len(val) <= 2048:
        parsed = urlparse(val)
        if parsed.netloc:
            return val
    if val.startswith('/') and not val.startswith('//') and len(val) <= 512:
        return val
    raise ValidationError('Image or logo must be a valid JPEG/PNG/WebP/GIF data URI, https:// URL, or relative path.')


def _safe_price(raw, field='price') -> Decimal:
    """Parses a GHS price as 2-decimal Decimal; rejects NaN/inf/negative/zero and absurd values."""
    if isinstance(raw, bool):
        raise ValidationError({field: 'Price must be a number.'})
    try:
        val = Decimal(str(raw).strip())
    except (InvalidOperation, TypeError, ValueError):
        raise ValidationError({field: 'Price must be a number.'})
    if not val.is_finite() or val < Decimal('0.50') or val > Decimal('10000.00'):
        raise ValidationError({field: 'Price must be between GH₵ 0.50 and GH₵ 10,000.'})
    return val.quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)


def _safe_int(raw, lo: int, hi: int, field: str, default=None) -> int:
    if raw in (None, '') and default is not None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, (int, str)):
        raise ValidationError({field: f'{field} must be a whole number.'})
    if isinstance(raw, str):
        raw = raw.strip()
        if not re.match(r'^-?\d+$', raw):
            raise ValidationError({field: f'{field} must be a whole number.'})
    try:
        val = int(raw)
    except (TypeError, ValueError):
        raise ValidationError({field: f'{field} must be a whole number.'})
    if val < lo or val > hi:
        raise ValidationError({field: f'{field} must be between {lo} and {hi}.'})
    return val


def _unique_id(model, prefix: str, field: str = 'pk') -> str:
    """Generates a short human-friendly ID (e.g. STW-4821) guaranteed unique in the table."""
    for _ in range(20):
        candidate = f"{prefix}-{secrets.randbelow(9000) + 1000}"
        if not model.objects.filter(**{field: candidate}).exists():
            return candidate
    # Namespace is crowded: fall back to a longer random suffix
    return f"{prefix}-{secrets.token_hex(4).upper()}"


def _paystack_mock_allowed() -> bool:
    return bool(getattr(settings, 'DEBUG', False) and getattr(settings, 'PAYSTACK_ALLOW_MOCK', False))


class EmailDispatchError(Exception):
    """Raised when sending an OTP or transactional email fails."""


def _email_dispatch_failed_response():
    return Response(
        {'message': "We couldn't send the email. Please try again in a minute."},
        status=status.HTTP_503_SERVICE_UNAVAILABLE,
    )


def _dispatch_otp_email(email: str, code: str, purpose: str) -> None:
    """Sends a 6-digit OTP email via Django's configured EMAIL_BACKEND.
    In local console development (DEBUG=True + console backend), prints a banner for local testing.
    Never logs or prints OTP codes or API keys in production.
    """
    is_dev_console = (
        getattr(settings, 'DEBUG', False)
        and getattr(settings, 'EMAIL_BACKEND', '') == 'django.core.mail.backends.console.EmailBackend'
    )
    if is_dev_console:
        banner = (
            f"\n{'=' * 64}\n"
            f"  [STEW OTP] {purpose}\n"
            f"  To:   {email}\n"
            f"  Code: {code}\n"
            f"{'=' * 64}\n"
        )
        print(banner, flush=True)
    from_email = getattr(settings, 'DEFAULT_FROM_EMAIL', 'STEW KNUST <noreply@stew.knust.edu.gh>')
    reply_to_addr = str(getattr(settings, 'DEFAULT_REPLY_TO_EMAIL', '') or '').strip() or from_email
    msg = EmailMessage(
        subject=f"Your STEW {purpose} code: {code}",
        body=(
            f"Hi there,\n\n"
            f"Your 6-digit STEW {purpose.lower()} code is:\n\n"
            f"    {code}\n\n"
            f"This code expires in 15 minutes. If you did not request this, you can ignore this email.\n"
        ),
        from_email=from_email,
        to=[email],
        reply_to=[reply_to_addr],
    )
    try:
        msg.send(fail_silently=False)
        anymail_status = getattr(msg, 'anymail_status', None)
        if anymail_status is not None:
            logger.info(
                "Dispatched OTP email (%s): message_id=%s status=%s",
                purpose,
                getattr(anymail_status, 'message_id', None),
                getattr(anymail_status, 'status', None),
            )
    except Exception as exc:
        provider_status = getattr(exc, 'status_code', None)
        logger.error(
            "Failed to dispatch OTP email (%s): exc=%s provider_status=%s",
            purpose,
            type(exc).__name__,
            provider_status,
        )
        raise EmailDispatchError(type(exc).__name__) from exc



# ============================================================================
# AUTHENTICATION ENDPOINTS
# ============================================================================

@api_view(['POST'])
@permission_classes([AllowAny])
def register_view(request):
    """
    Registers a new student account.
    Strictly verifies that the email is a valid KNUST student email (@st.knust.edu.gh).
    Generates a 6-digit confirmation code.
    """
    serializer = RegisterSerializer(data=request.data)
    if not serializer.is_valid():
        return Response({'errors': serializer.errors, 'message': 'Invalid registration details.'}, status=status.HTTP_400_BAD_REQUEST)

    data = serializer.validated_data
    email = data['email']
    phone = data['phone']
    reference_id = data['referenceId']
    full_name = data['fullName']
    account_type = data['accountType']
    wants_vendor = account_type in ['vendor', 'both']
    kitchen_name = data.get('kitchenName', '').strip()
    sells = data.get('sells', [])
    hall = data.get('hall') or data.get('area') or ''

    # Rate limiting on registration (per-email + generous per-IP NAT ceiling before DB queries)
    ip = get_client_ip(request)
    if not check_rate_limit(f"reg_email_{email}", limit=5, window_seconds=600) or not check_rate_limit(f"reg_{ip}", limit=600, window_seconds=3600):
        return Response({'detail': 'Too many registration requests. Please try again later.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)

    # Check for existing user (after rate limit to prevent email enumeration at scale)
    existing_user = User.objects.filter(email=email).first()
    if existing_user and (existing_user.verified or not existing_user.is_active):
        return Response({
            'errors': {'email': 'An account with this email already exists.'},
            'message': 'An account with this email already exists.'
        }, status=status.HTTP_400_BAD_REQUEST)

    if User.objects.filter(reference_id=reference_id, verified=True).exclude(email=email).exists():
        return Response({
            'errors': {'referenceId': 'This student reference ID is already registered.'},
            'message': 'This student reference ID is already registered.'
        }, status=status.HTTP_400_BAD_REQUEST)

    # Generate 6-digit verification code
    code = generate_6digit_code()
    code_hash = hash_token(code)
    expires_at = dj_timezone.now() + timedelta(minutes=15)

    with transaction.atomic():
        if existing_user and not existing_user.verified:
            user = existing_user
            user.set_password(data['password'])
            user.full_name = full_name
            user.reference_id = reference_id
            user.phone = phone
            user.hall = hall
            user.role = 'vendor' if wants_vendor else 'customer'
            user.account_type = account_type
            user.is_vendor = wants_vendor
            user.kitchen_name = kitchen_name if wants_vendor else ''
            user.sells = sells if wants_vendor else []
            user.verification_code_hash = code_hash
            user.verification_code_expires = expires_at
            user.save()
        else:
            user = User.objects.create_user(
                email=email,
                password=data['password'],
                full_name=full_name,
                reference_id=reference_id,
                phone=phone,
                hall=hall,
                role='vendor' if wants_vendor else 'customer',
                account_type=account_type,
                is_vendor=wants_vendor,
                kitchen_name=kitchen_name if wants_vendor else '',
                sells=sells if wants_vendor else [],
                verified=False,
                verification_code_hash=code_hash,
                verification_code_expires=expires_at,
            )
            ref = str(request.data.get('referralCode') or '').strip().upper()[:16]
            if ref:
                referrer = User.objects.filter(referral_code=ref).exclude(id=user.id).first()
                if referrer:
                    user.referred_by = referrer
                    user.save(update_fields=['referred_by'])

            # If creating a vendor, setup initial vendor record (inactive until email is verified)
            if wants_vendor and kitchen_name:
                v_id = f"v_{secrets.token_hex(4)}"
                Vendor.objects.create(
                    id=v_id,
                    user=user,
                    name=kitchen_name,
                    hall=hall,
                    open=False,
                    active=False,
                    rating=0.0,
                    reviews=0,
                    prep=6
                )

        record_audit(user.email, 'account_registered', 'user', user.id, {'accountType': account_type})

    try:
        _dispatch_otp_email(email, code, 'Email Verification')
    except EmailDispatchError:
        return _email_dispatch_failed_response()
    return Response({'email': email, 'ok': True}, status=status.HTTP_201_CREATED)


@api_view(['POST'])
@permission_classes([AllowAny])
def verify_email_view(request):
    """
    Verifies a student's email using the 6-digit code.
    Protects against brute-force attacks with strict rate limiting.
    """
    raw_email = request.data.get('email', '')
    code = str(request.data.get('code', '')).strip()

    try:
        email = clean_knust_email(raw_email)
    except ValidationError as e:
        return Response({'message': str(e.detail.get('email', e.detail))}, status=status.HTTP_400_BAD_REQUEST)

    # Brute-force protection: max 5 attempts per 10 minutes per email; burn OTP on lockout
    if not check_rate_limit(f"verify_{email}", limit=5, window_seconds=600):
        User.objects.filter(email=email).update(verification_code_hash='', verification_code_expires=None)
        return Response({'message': 'Too many failed verification attempts. Request a new code and wait 10 minutes.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)

    try:
        user = User.objects.get(email=email, is_active=True)
    except User.DoesNotExist:
        return Response({'message': 'Invalid or expired code'}, status=status.HTTP_400_BAD_REQUEST)

    # Constant-time hashed comparison only — no hardcoded bypass codes permitted
    code_valid = False
    if user.verification_code_hash and user.verification_code_expires and dj_timezone.now() < user.verification_code_expires:
        code_valid = verify_hashed_token(code, user.verification_code_hash)

    if not code_valid:
        return Response({'message': 'Invalid or expired code'}, status=status.HTTP_400_BAD_REQUEST)

    user.verified = True
    user.verification_code_hash = ''
    user.verification_code_expires = None
    # Bridge for frontend post-verification auto-login (Auth.jsx calls auth.loginWithCode immediately after auth.verify).
    # Intentional: single-use short-lived (2m) login_code_hash cleared immediately on redemption.
    user.login_code_hash = hash_token(code)
    user.login_code_expires = dj_timezone.now() + timedelta(minutes=2)
    user.save(update_fields=[
        'verified',
        'verification_code_hash',
        'verification_code_expires',
        'login_code_hash',
        'login_code_expires',
    ])

    token = generate_jwt_token(user)
    record_audit(user.email, 'email_verified', 'user', user.id)
    return Response({'ok': True, 'access': token, 'user': UserSerializer(user).data})


@api_view(['POST'])
@permission_classes([AllowAny])
def resend_code_view(request):
    """Resends a verification code to a KNUST student email."""
    raw_email = request.data.get('email', '')
    try:
        email = clean_knust_email(raw_email)
    except ValidationError as e:
        return Response({'message': str(e.detail.get('email', e.detail))}, status=status.HTTP_400_BAD_REQUEST)

    if not check_rate_limit(f"resend_{email}", limit=3, window_seconds=300):
        return Response({'message': 'Please wait a few minutes before requesting another code.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)

    try:
        user = User.objects.get(email=email, is_active=True)
        code = generate_6digit_code()
        user.verification_code_hash = hash_token(code)
        user.verification_code_expires = dj_timezone.now() + timedelta(minutes=15)
        user.save(update_fields=['verification_code_hash', 'verification_code_expires'])
        try:
            _dispatch_otp_email(email, code, 'Email Verification (Resend)')
        except EmailDispatchError:
            return _email_dispatch_failed_response()
    except User.DoesNotExist:
        # Prevent email enumeration
        pass

    return Response({'ok': True})


def _record_failed_login(request, email_attempted: str, reason: str, endpoint: str) -> None:
    """Record a failed auth attempt in FailedLoginEvent, bounded by FAILED_LOGIN_IP_HOURLY_CAP."""
    ip = get_client_ip(request)
    cap = max(1, int(getattr(settings, 'FAILED_LOGIN_IP_HOURLY_CAP', 60)))
    one_hour_ago = dj_timezone.now() - timedelta(hours=1)
    if FailedLoginEvent.objects.filter(ip_address=ip, created_at__gte=one_hour_ago).count() >= cap:
        return
    ua = str((getattr(request, 'META', None) or {}).get('HTTP_USER_AGENT') or '')[:255]
    FailedLoginEvent.objects.create(
        email_attempted=str(email_attempted or '').strip().lower()[:254],
        ip_address=ip,
        user_agent=ua,
        reason=str(reason or 'unknown')[:64],
        endpoint=str(endpoint or '')[:64],
    )


@api_view(['POST'])
@permission_classes([AllowAny])
def login_view(request):
    """
    Logs in a student using KNUST email and password.
    Rejects any non-student email format immediately.
    """
    raw_email = request.data.get('email', '')
    password = request.data.get('password', '')

    try:
        email = clean_knust_email(raw_email)
    except ValidationError:
        _record_failed_login(request, raw_email, 'invalid_email_domain', '/api/auth/login/')
        return Response({'message': 'Only KNUST student emails (@st.knust.edu.gh) are allowed.'}, status=status.HTTP_400_BAD_REQUEST)

    if not check_rate_limit(f"login_{email}", limit=10, window_seconds=300):
        return Response({'message': 'Too many login attempts. Please wait 5 minutes.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)

    try:
        user = User.objects.get(email=email)
    except User.DoesNotExist:
        _burn_password_hash_time(password)  # same cost as a real check, so response time does not reveal which emails exist
        _record_failed_login(request, email, 'unknown_account', '/api/auth/login/')
        return Response({'message': 'Incorrect email or password'}, status=status.HTTP_400_BAD_REQUEST)

    if not user.check_password(password):
        _record_failed_login(request, email, 'invalid_credentials', '/api/auth/login/')
        return Response({'message': 'Incorrect email or password'}, status=status.HTTP_400_BAD_REQUEST)

    if not user.is_active:
        _record_failed_login(request, email, 'inactive_account', '/api/auth/login/')
        return Response({'message': 'This account has been suspended. Contact support.'}, status=status.HTTP_403_FORBIDDEN)

    if not user.verified:
        code = generate_6digit_code()
        user.verification_code_hash = hash_token(code)
        user.verification_code_expires = dj_timezone.now() + timedelta(minutes=15)
        user.save(update_fields=['verification_code_hash', 'verification_code_expires'])
        try:
            _dispatch_otp_email(email, code, 'Email Verification')
        except EmailDispatchError:
            return _email_dispatch_failed_response()
        return Response({'code': 'unverified', 'message': 'Please verify your email first'}, status=status.HTTP_400_BAD_REQUEST)

    token = generate_jwt_token(user)
    serializer = UserSerializer(user)
    record_audit(user.email, 'login_success', 'user', user.id)
    return Response({'access': token, 'user': serializer.data})


@api_view(['POST'])
@permission_classes([AllowAny])
def request_login_code_view(request):
    """Emails a one-time 6-digit login code to a KNUST student email."""
    raw_email = request.data.get('email', '')
    try:
        email = clean_knust_email(raw_email)
    except ValidationError:
        return Response({'message': 'Only KNUST student emails (@st.knust.edu.gh) are permitted.'}, status=status.HTTP_400_BAD_REQUEST)

    if not check_rate_limit(f"login_code_req_{email}", limit=5, window_seconds=600):
        return Response({'message': 'Too many code requests. Please wait a few minutes.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)

    try:
        user = User.objects.get(email=email, is_active=True, verified=True)
        code = generate_6digit_code()
        user.login_code_hash = hash_token(code)
        user.login_code_expires = dj_timezone.now() + timedelta(minutes=10)
        user.save(update_fields=['login_code_hash', 'login_code_expires'])
        try:
            _dispatch_otp_email(email, code, 'One-Time Login Code')
        except EmailDispatchError:
            return _email_dispatch_failed_response()
    except User.DoesNotExist:
        # Never reveal account presence or bypass email verification
        pass

    return Response({'ok': True})


@api_view(['POST'])
@permission_classes([AllowAny])
def login_with_code_view(request):
    """Authenticates a student using an emailed 6-digit login code."""
    raw_email = request.data.get('email', '')
    code = str(request.data.get('code', '')).strip()

    try:
        email = clean_knust_email(raw_email)
    except ValidationError:
        _record_failed_login(request, raw_email, 'invalid_email_domain', '/api/auth/login-code/verify/')
        return Response({'message': 'Only KNUST student emails (@st.knust.edu.gh) are permitted.'}, status=status.HTTP_400_BAD_REQUEST)

    if not check_rate_limit(f"login_code_try_{email}", limit=5, window_seconds=600):
        User.objects.filter(email=email).update(login_code_hash='', login_code_expires=None)
        return Response({'message': 'Too many failed attempts. Request a new login code after waiting 10 minutes.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)

    try:
        user = User.objects.get(email=email, is_active=True)
    except User.DoesNotExist:
        _record_failed_login(request, email, 'unknown_or_inactive_account', '/api/auth/login-code/verify/')
        return Response({'message': 'Invalid or expired code'}, status=status.HTTP_400_BAD_REQUEST)

    if not user.verified:
        return Response({'code': 'unverified', 'message': 'Please verify your email first'}, status=status.HTTP_400_BAD_REQUEST)

    code_valid = False
    if user.login_code_hash and user.login_code_expires and dj_timezone.now() < user.login_code_expires:
        code_valid = verify_hashed_token(code, user.login_code_hash)

    if not code_valid:
        _record_failed_login(request, email, 'invalid_login_code', '/api/auth/login-code/verify/')
        return Response({'message': 'Invalid or expired code'}, status=status.HTTP_400_BAD_REQUEST)

    # Invalidate code — single-use enforcement
    user.login_code_hash = ''
    user.login_code_expires = None
    user.save(update_fields=['login_code_hash', 'login_code_expires'])

    token = generate_jwt_token(user)
    serializer = UserSerializer(user)
    record_audit(user.email, 'login_code_success', 'user', user.id)
    return Response({'access': token, 'user': serializer.data})


@api_view(['POST'])
@permission_classes([AllowAny])
def forgot_password_view(request):
    """Initiates a password reset by sending a reset code."""
    raw_email = request.data.get('email', '')
    try:
        email = clean_knust_email(raw_email)
    except ValidationError:
        return Response({'message': 'Only KNUST student emails (@st.knust.edu.gh) are permitted.'}, status=status.HTTP_400_BAD_REQUEST)

    ip = get_client_ip(request)
    if not check_rate_limit(f"forgot_{email}", limit=5, window_seconds=600) or not check_rate_limit(f"forgot_ip_{ip}", limit=100, window_seconds=3600):
        return Response({'message': 'Too many password reset requests. Please wait a few minutes.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)

    try:
        user = User.objects.get(email=email, is_active=True)
        code = generate_6digit_code()
        user.reset_code_hash = hash_token(code)
        user.reset_code_expires = dj_timezone.now() + timedelta(minutes=15)
        user.save(update_fields=['reset_code_hash', 'reset_code_expires'])
        try:
            _dispatch_otp_email(email, code, 'Password Reset Code')
        except EmailDispatchError:
            return _email_dispatch_failed_response()
    except User.DoesNotExist:
        pass

    return Response({'ok': True})


@api_view(['POST'])
@permission_classes([AllowAny])
def reset_password_view(request):
    """Resets password after verifying the 6-digit reset code."""
    raw_email = request.data.get('email', '')
    code = str(request.data.get('code', '')).strip()
    new_password = request.data.get('password', '')

    try:
        email = clean_knust_email(raw_email)
    except ValidationError:
        return Response({'message': 'Invalid KNUST student email.'}, status=status.HTTP_400_BAD_REQUEST)

    ip = get_client_ip(request)
    if not check_rate_limit(f"reset_try_{email}", limit=5, window_seconds=600):
        User.objects.filter(email=email).update(reset_code_hash='', reset_code_expires=None)
        return Response({'message': 'Too many reset attempts. Request a new code after waiting 10 minutes.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)
    if not check_rate_limit(f"reset_ip_{ip}", limit=100, window_seconds=3600):
        return Response({'message': 'Too many reset attempts from this network. Please wait a few minutes.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)

    if len(new_password) < 8 or not any(c.isalpha() for c in new_password) or not any(c.isdigit() for c in new_password):
        return Response({'errors': {'password': 'Password must be at least 8 characters and contain letters and numbers.'}}, status=status.HTTP_400_BAD_REQUEST)

    try:
        user = User.objects.get(email=email, is_active=True)
    except User.DoesNotExist:
        _record_failed_login(request, email, 'invalid_reset_code', '/api/auth/reset-password/')
        return Response({'message': 'Invalid or expired code'}, status=status.HTTP_400_BAD_REQUEST)

    code_valid = False
    if user.reset_code_hash and user.reset_code_expires and dj_timezone.now() < user.reset_code_expires:
        code_valid = verify_hashed_token(code, user.reset_code_hash)

    if not code_valid:
        _record_failed_login(request, email, 'invalid_reset_code', '/api/auth/reset-password/')
        return Response({'message': 'Invalid or expired code'}, status=status.HTTP_400_BAD_REQUEST)

    user.set_password(new_password)
    user.reset_code_hash = ''
    user.reset_code_expires = None
    user.save(update_fields=['password', 'reset_code_hash', 'reset_code_expires'])

    record_audit(user.email, 'password_reset_success', 'user', user.id)
    return Response({'ok': True})


@api_view(['POST'])
@permission_classes([AllowAny])
def check_reference_view(request):
    """Verifies that a student reference ID exists on KNUST records."""
    ip = get_client_ip(request)
    if not check_rate_limit(f"check_ref_{ip}", limit=120, window_seconds=60):
        return Response({'detail': 'Too many requests. Please slow down.', 'message': 'Too many requests. Please slow down.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)
    ref_id = request.data.get('referenceId', '')
    try:
        validate_student_ref_id(ref_id)
        return Response({'ok': True})
    except ValidationError as e:
        status_code = status.HTTP_404_NOT_FOUND if str(ref_id).strip() == '00000000' else status.HTTP_400_BAD_REQUEST
        msg = e.detail.get('referenceId', e.detail) if isinstance(e.detail, dict) else e.detail
        return Response({'detail': msg, 'message': msg}, status=status_code)


@api_view(['GET', 'PATCH'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def me_view(request):
    """Retrieves or updates current student profile."""
    user = request.user
    if request.method == 'GET':
        return Response(UserSerializer(user).data)

    data = request.data
    # Email is the verified identity of the account and drives order ownership.
    # It can never be changed via profile PATCH (would allow claiming an unverified address).
    if 'email' in data:
        new_email = clean_knust_email(data['email'])
        if new_email != user.email:
            return Response({'errors': {'email': 'Your KNUST email cannot be changed here. Contact support.'}}, status=status.HTTP_400_BAD_REQUEST)

    changed_fields = []
    if 'fullName' in data:
        name = escape(str(data['fullName']).strip())[:150]
        if len(name) < 3:
            return Response({'errors': {'fullName': 'Enter your full name.'}}, status=status.HTTP_400_BAD_REQUEST)
        user.full_name = name
        changed_fields.append('full_name')
    if 'area' in data or 'hall' in data:
        user.hall = escape(str(data.get('area') or data.get('hall') or '').strip())[:100]
        changed_fields.append('hall')
    if 'phone' in data:
        user.phone = validate_ghana_phone(data['phone'])
        changed_fields.append('phone')
    if 'kitchenName' in data:
        user.kitchen_name = escape(str(data['kitchenName']).strip())[:150]
        changed_fields.append('kitchen_name')
    if 'sells' in data and isinstance(data['sells'], list):
        user.sells = [escape(str(s).strip())[:60] for s in data['sells'][:20] if str(s).strip()]
        changed_fields.append('sells')
    if 'bio' in data:
        user.bio = escape(str(data['bio']).strip()[:500])
        changed_fields.append('bio')
    if 'prep' in data:
        try:
            prep_val = _safe_int(data.get('prep'), 1, 240, 'prep')
            user.prep = prep_val
            changed_fields.append('prep')
        except ValidationError:
            return Response({'errors': {'prep': 'Prep time must be a whole number between 1 and 240.'}}, status=status.HTTP_400_BAD_REQUEST)
    if 'payout' in data:
        user.payout = validate_ghana_phone(data['payout'])
        changed_fields.append('payout')
    if 'logo' in data:
        try:
            user.logo = _sanitize_media_url(data.get('logo'), max_len=600000)
            changed_fields.append('logo')
        except ValidationError as e:
            return Response({'errors': {'logo': str(e.detail[0] if isinstance(e.detail, list) else e.detail)}}, status=status.HTTP_400_BAD_REQUEST)

    if changed_fields:
        user.save(update_fields=changed_fields + ['updated_at'])

    # Keep Vendor record synchronized when a vendor updates their kitchen profile
    if user.is_vendor or user.role == 'vendor' or user.account_type in ('vendor', 'both'):
        vendor = Vendor.objects.filter(user=user).first()
        if vendor:
            if user.kitchen_name:
                vendor.name = user.kitchen_name
            if user.hall:
                vendor.hall = user.hall
            vendor.bio = user.bio
            vendor.prep = user.prep
            vendor.logo = user.logo
            if 'kitchenPhotos' in data:
                raw = data.get('kitchenPhotos') or []
                if not isinstance(raw, list) or len(raw) > 4:
                    return Response({'errors': {'kitchenPhotos': 'Add up to 4 photos.'}}, status=status.HTTP_400_BAD_REQUEST)
                try:
                    vendor.photos = [p for p in (_sanitize_media_url(x, max_len=600000) for x in raw) if p]
                except ValidationError:
                    return Response({'errors': {'kitchenPhotos': 'Photos must be JPG, PNG, WebP or GIF images.'}}, status=status.HTTP_400_BAD_REQUEST)
            if 'cutoffDays' in data:
                raw = data.get('cutoffDays')
                if raw in (None, '', 'none'):
                    vendor.cutoff_days = None
                else:
                    try:
                        days = int(raw)
                    except (TypeError, ValueError):
                        days = -1
                    if not 0 <= days <= 6:
                        return Response({'errors': {'cutoffDays': 'Choose 0 to 6 days before pickup.'}}, status=status.HTTP_400_BAD_REQUEST)
                    vendor.cutoff_days = days
            if 'cutoffTime' in data:
                t = str(data.get('cutoffTime') or '').strip()
                if not re.fullmatch(r'([01]\d|2[0-3]):[0-5]\d', t):
                    return Response({'errors': {'cutoffTime': 'Use a time like 18:00.'}}, status=status.HTTP_400_BAD_REQUEST)
                vendor.cutoff_time = t
            if vendor.active and ('open' in data or 'kitchenOpen' in data):
                raw_open = data.get('open', data.get('kitchenOpen'))
                vendor.open = raw_open is True or str(raw_open).lower() in ('true', '1')
            vendor.save()

    record_audit(user.email, 'profile_updated', 'user', user.id)
    return Response(UserSerializer(user).data)


@api_view(['POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def logout_view(request):
    """Revokes the caller's current JWT access token."""
    if request.auth:
        revoke_jwt_token(str(request.auth))
    record_audit(request.user.email, 'logout', 'user', request.user.id)
    return Response({'ok': True})


@api_view(['DELETE'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def delete_account_view(request):
    """Permanently deletes student or vendor account (admin cannot be deleted)."""
    user = request.user
    if is_platform_admin(user):
        return Response({'message': 'Admin accounts cannot be deleted.'}, status=status.HTTP_400_BAD_REQUEST)

    open_orders = Order.objects.filter(
        models.Q(customer=user) | models.Q(vendor__user=user)
    ).filter(
        models.Q(payment_status__in=['paid', 'refund_pending'])
        | models.Q(payment_status='released', payout_batch_id__isnull=True, vendor__user=user)
    )
    if open_orders.exists():
        return Response(
            {'code': 'open_orders',
             'message': 'You still have paid orders in progress or money waiting to be settled. Finish or cancel them first, then delete your account.'},
            status=status.HTTP_409_CONFLICT,
        )

    user_email = user.email
    user_id = user.id
    with transaction.atomic():
        # Soft delete or delete records
        Vendor.objects.filter(user=user).delete()
        user.delete()
        record_audit(user_email, 'account_deleted', 'user', user_id)

    return Response({'ok': True})


# ============================================================================
# VENDORS & MEALS
# ============================================================================

@api_view(['GET'])
@permission_classes([AllowAny])
def vendors_list_view(request):
    """Lists all active student kitchen vendors."""
    return _paginated_response(request, Vendor.objects.filter(active=True), VendorSerializer)


@api_view(['GET'])
@permission_classes([AllowAny])
def vendor_detail_view(request, pk):
    """Retrieves vendor details."""
    try:
        vendor = Vendor.objects.get(id=pk)
    except Vendor.DoesNotExist:
        return Response({'message': 'Kitchen not found'}, status=status.HTTP_404_NOT_FOUND)
    if not vendor.active:
        allow_inactive = False
        try:
            auth_res = JWTAuthentication().authenticate(request)
            if auth_res:
                auth_user = auth_res[0]
                allow_inactive = bool(
                    is_platform_admin(auth_user)
                    or (vendor.user_id and str(vendor.user_id) == str(auth_user.id))
                )
        except Exception:
            allow_inactive = False
        if not allow_inactive:
            return Response({'message': 'Kitchen not found'}, status=status.HTTP_404_NOT_FOUND)
    return Response({**VendorSerializer(vendor).data, 'photos': list(vendor.photos or [])})


@api_view(['GET', 'POST'])
@permission_classes([AllowAny])
def meals_list_view(request):
    """Lists available meals, or allows vendor to add a new dish."""
    if request.method == 'GET':
        sweep_expired_unpaid_orders()
        if request.query_params.get('mine') == 'true':
            auth_res = JWTAuthentication().authenticate(request)
            if not auth_res:
                return Response({'message': 'Unauthorized'}, status=status.HTTP_401_UNAUTHORIZED)
            user, _ = auth_res
            return _paginated_response(
                request,
                Meal.objects.select_related('vendor').filter(vendor__user=user).order_by('-created_at'),
                MealSerializer,
            )
        return _paginated_response(
            request,
            Meal.objects.select_related('vendor').filter(on=True, vendor__active=True),
            MealSerializer,
        )

    # Adding a meal requires verified, active vendor authentication
    auth_header = request.headers.get('Authorization')
    if not auth_header:
        return Response({'message': 'Unauthorized'}, status=status.HTTP_401_UNAUTHORIZED)

    jwt_auth = JWTAuthentication()
    auth_res = jwt_auth.authenticate(request)
    if not auth_res:
        return Response({'message': 'Unauthorized'}, status=status.HTTP_401_UNAUTHORIZED)
    user, _ = auth_res
    if not user.verified:
        return Response({'message': 'Please verify your email first.'}, status=status.HTTP_403_FORBIDDEN)
    if not (user.is_vendor or user.role == 'vendor' or user.account_type in ('vendor', 'both') or is_platform_admin(user)):
        return Response({'message': 'Permission denied.'}, status=status.HTTP_403_FORBIDDEN)

    vendor = Vendor.objects.filter(user=user).first()
    if not vendor:
        return Response({'message': 'Vendor profile not found for this account.'}, status=status.HTTP_400_BAD_REQUEST)
    blocked = _inactive_vendor_response(user, vendor)
    if blocked:
        return blocked

    data = request.data
    name = escape(str(data.get('name', '')).strip())[:150]
    if len(name) < 2:
        return Response({'errors': {'name': 'Give the dish a name.'}}, status=status.HTTP_400_BAD_REQUEST)
    try:
        price = _safe_price(data.get('price'))
        left = _safe_int(data.get('stock') if data.get('stock') not in (None, '') else data.get('left'), 0, 9999, 'stock', default=10)
        image = _sanitize_media_url(data.get('image'), max_len=600000)
        allergens = _clean_tags(data.get('allergens'), ALLERGENS, 'allergens')
        diet = _clean_tags(data.get('diet'), DIETS, 'diet')
    except ValidationError as e:
        return Response({'errors': e.detail, 'message': 'Please check the dish details.'}, status=status.HTTP_400_BAD_REQUEST)

    meal_id = f"m_{secrets.token_hex(4)}"
    meal = Meal.objects.create(
        id=meal_id,
        vendor=vendor,
        name=name,
        desc=escape(str(data.get('desc', '')).strip())[:1000],
        price=price,
        cat=escape(str(data.get('cat', 'Soups')))[:64],
        left=left,
        image=image,
        allergens=allergens,
        diet=diet,
        on=True
    )
    record_audit(user.email, 'meal_created', 'meal', meal.id, {'name': meal.name})
    _fire_dish_alerts(vendor, meal)
    return Response(MealSerializer(meal).data, status=status.HTTP_201_CREATED)


def _fire_dish_alerts(vendor, meal) -> None:
    """One-time 'food is up' push for students who asked while the menu was empty. Kept until push works."""
    if not push_enabled() or not vendor.active:
        return
    with transaction.atomic():
        alerts = DishAlert.objects.select_for_update().exclude(user_id=vendor.user_id)
        user_ids = list(alerts.values_list('user_id', flat=True))
        if not user_ids:
            return
        alerts.delete()
        send_push(user_ids, 'Food is up on STEW', f"{vendor.name} just added {meal.name}. Order before it sells out.",
                  url='/app/discover', tag='dish-alert')


@api_view(['PATCH', 'DELETE'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsVendorUser])
def meal_detail_view(request, pk):
    """Edits or deletes a dish on the vendor's menu."""
    try:
        meal = Meal.objects.get(id=pk)
    except Meal.DoesNotExist:
        return Response({'message': 'Meal not found'}, status=status.HTTP_404_NOT_FOUND)

    # Permission check: must belong to user's vendor unless admin
    if not is_platform_admin(request.user) and (
        not meal.vendor.user_id or str(meal.vendor.user_id) != str(request.user.id)
    ):
        return Response({'message': 'Permission denied.'}, status=status.HTTP_403_FORBIDDEN)
    blocked = _inactive_vendor_response(request.user, meal.vendor)
    if blocked:
        return blocked

    if request.method == 'DELETE':
        meal.delete()
        record_audit(request.user.email, 'meal_deleted', 'meal', pk)
        return Response({'ok': True})

    data = request.data
    try:
        if 'name' in data:
            name = escape(str(data['name']).strip())[:150]
            if len(name) < 2:
                raise ValidationError({'name': 'Give the dish a name.'})
            meal.name = name
        if 'price' in data:
            meal.price = _safe_price(data['price'])
        was_sold_out = meal.left == 0
        if 'stock' in data or 'left' in data:
            meal.left = _safe_int(data.get('stock', data.get('left')), 0, 9999, 'stock')
        if 'desc' in data:
            meal.desc = escape(str(data['desc']).strip())[:1000]
        if 'cat' in data:
            meal.cat = escape(str(data['cat']))[:64]
        if 'on' in data:
            meal.on = data['on'] is True or str(data['on']).lower() in ('true', '1')
        if 'image' in data:
            meal.image = _sanitize_media_url(data['image'], max_len=600000)
        if 'allergens' in data:
            meal.allergens = _clean_tags(data['allergens'], ALLERGENS, 'allergens')
        if 'diet' in data:
            meal.diet = _clean_tags(data['diet'], DIETS, 'diet')
    except ValidationError as e:
        return Response({'errors': e.detail, 'message': 'Please check the dish details.'}, status=status.HTTP_400_BAD_REQUEST)

    meal.save()
    record_audit(request.user.email, 'meal_updated', 'meal', pk)
    if was_sold_out and meal.left > 0:
        _notify_meal_waitlist([meal.id])
    return Response(MealSerializer(meal).data)


WEEKDAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday']
MAX_STANDING_ORDERS = 5


def _standing_order_json(so):
    meals = {m.id: m for m in Meal.objects.filter(id__in=[str(line.get('mealId')) for line in so.lines or []])}
    lines = []
    for line in so.lines or []:
        meal = meals.get(str(line.get('mealId')))
        lines.append({
            'mealId': str(line.get('mealId')), 'qty': int(line.get('qty') or 1), 'note': str(line.get('note') or '')[:80],
            'name': meal.name if meal else 'No longer on the menu',
            'price': float(meal.price) if meal else None,
            'available': bool(meal and meal.on and meal.left > 0 and meal.vendor_id == so.vendor_id),
        })
    return {
        'id': so.id, 'vendorId': so.vendor_id, 'vendorName': so.vendor.name, 'vendorOpen': so.vendor.open and so.vendor.active,
        'weekday': so.weekday, 'weekdayName': WEEKDAYS[so.weekday], 'pickupSlot': so.pickup_slot,
        'active': so.active, 'lines': lines, 'createdAt': int(so.created_at.timestamp() * 1000),
    }


_REF_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'  # no 0/O/1/I


def _ensure_referral_code(user):
    if user.referral_code:
        return user.referral_code
    for _ in range(10):
        code = 'STEW' + ''.join(secrets.choice(_REF_ALPHABET) for _ in range(5))
        if not User.objects.filter(referral_code=code).exists():
            User.objects.filter(id=user.id, referral_code__isnull=True).update(referral_code=code)
            user.refresh_from_db(fields=['referral_code'])
            return user.referral_code
    raise RuntimeError('Could not allocate a referral code')


@api_view(['GET'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def my_referrals_view(request):
    """My invite code and how many students joined with it (counts only, no names)."""
    code = _ensure_referral_code(request.user)
    joined = User.objects.filter(referred_by=request.user)
    return Response({'code': code, 'joined': joined.count(), 'verified': joined.filter(verified=True).count()})


PAID_EVER = ('paid', 'released', 'refund_pending', 'refunded')


@api_view(['GET'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAdminUser])
def admin_metrics_view(request):
    """Growth and health numbers for the admin overview. Aggregates only, no personal data."""
    now = dj_timezone.now()
    since_30 = now - timedelta(days=30)
    paid = Order.objects.filter(payment_status__in=PAID_EVER)

    weeks = []
    start_of_week = dj_timezone.localdate() - timedelta(days=dj_timezone.localdate().weekday())
    for i in range(7, -1, -1):
        wk_start = start_of_week - timedelta(weeks=i)
        lo = dj_timezone.make_aware(datetime(wk_start.year, wk_start.month, wk_start.day))
        hi = lo + timedelta(days=7)
        wk = paid.filter(created_at__gte=lo, created_at__lt=hi)
        kept = wk.filter(cancelled_at__isnull=True)
        weeks.append({
            'weekStart': wk_start.isoformat(),
            'orders': wk.count(),
            'revenue': float(kept.aggregate(s=Sum('total'))['s'] or 0),
            'fees': float(sum(((o.total or 0) - (o.subtotal or 0)) for o in kept.only('total', 'subtotal'))),
        })

    recent = paid.filter(created_at__gte=since_30)
    recent_count = recent.count()
    cancelled = recent.filter(cancelled_at__isnull=False).count()
    per_customer = list(paid.exclude(customer__isnull=True).values('customer').annotate(n=Count('id')).values_list('n', flat=True))
    buyers = len(per_customer)
    repeat = sum(1 for n in per_customer if n >= 2)

    halls = {}
    for row in recent.values('area').annotate(n=Count('id')):
        halls[row['area'] or 'Unknown'] = {'orders': row['n'], 'kitchens': 0}
    for row in Vendor.objects.filter(active=True).values('hall').annotate(n=Count('id')):
        halls.setdefault(row['hall'] or 'Unknown', {'orders': 0, 'kitchens': 0})['kitchens'] = row['n']

    dishes = {}
    for lines in recent.filter(cancelled_at__isnull=True).values_list('lines', flat=True):
        for line in lines or []:
            name = str(line.get('name') or '')[:80]
            if name:
                try:
                    dishes[name] = dishes.get(name, 0) + int(line.get('qty') or 0)
                except (TypeError, ValueError):
                    continue

    return Response({
        'weeks': weeks,
        'last30': {
            'orders': recent_count,
            'cancelled': cancelled,
            'cancellationRate': round(cancelled / recent_count, 3) if recent_count else 0,
        },
        'customers': {'buyers': buyers, 'repeat': repeat, 'repeatRate': round(repeat / buyers, 3) if buyers else 0},
        'halls': sorted(({'hall': h, **v} for h, v in halls.items()), key=lambda r: (-r['orders'], r['hall'])),
        'topDishes': [{'name': n, 'portions': q} for n, q in sorted(dishes.items(), key=lambda kv: -kv[1])[:10]],
        'kitchens': {'active': Vendor.objects.filter(active=True).count(), 'open': Vendor.objects.filter(active=True, open=True).count(),
                     'pending': Vendor.objects.filter(active=False).count()},
        'students': User.objects.filter(verified=True, is_admin=False).count(),
    })


@api_view(['GET'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAdminUser])
def admin_referrals_view(request):
    """Leaderboard of who brought in the most verified students."""
    rows = (User.objects.filter(referrals__isnull=False)
            .annotate(ref_joined=Count('referrals', distinct=True),
                      ref_verified=Count('referrals', filter=models.Q(referrals__verified=True), distinct=True))
            .order_by('-ref_verified', '-ref_joined')[:50])
    return Response([{'name': u.full_name, 'code': u.referral_code, 'hall': u.hall, 'joined': u.ref_joined, 'verified': u.ref_verified} for u in rows])


@api_view(['GET', 'POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def standing_orders_view(request):
    """GET: my weekly orders. POST {orderId}: repeat one of my past orders every week (reminder only, never auto-charged)."""
    if request.method == 'GET':
        items = StandingOrder.objects.select_related('vendor').filter(user=request.user, active=True)
        return Response([_standing_order_json(so) for so in items])
    if not check_rate_limit(f"standing_{request.user.id}", limit=10, window_seconds=60):
        return Response({'message': 'Too many requests. Please wait.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)
    order = Order.objects.select_related('vendor').filter(id=str(request.data.get('orderId') or '')).first()
    if not order or not _is_order_owner(request.user, order):
        return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)
    if order.cancelled_at or order.payment_status in ('pending', 'cancelled') or not order.vendor_id:
        return Response({'message': 'Only a paid order can be repeated weekly.'}, status=status.HTTP_400_BAD_REQUEST)
    if StandingOrder.objects.filter(user=request.user, active=True).count() >= MAX_STANDING_ORDERS:
        return Response({'message': f'You can keep up to {MAX_STANDING_ORDERS} weekly orders.'}, status=status.HTTP_400_BAD_REQUEST)
    try:
        weekday = datetime.strptime(str(order.pickup_day)[:10], '%Y-%m-%d').weekday()
    except ValueError:
        weekday = dj_timezone.localdate().weekday()
    lines = [{'mealId': str(line.get('mealId')), 'qty': max(1, min(50, int(line.get('qty') or 1))), 'note': str(line.get('note') or '')[:80]}
             for line in (order.lines or []) if line.get('mealId')]
    existing = StandingOrder.objects.filter(user=request.user, vendor_id=order.vendor_id, weekday=weekday, active=True).first()
    if existing:
        existing.lines, existing.pickup_slot = lines, order.pickup_slot
        existing.save(update_fields=['lines', 'pickup_slot'])
        so = existing
    else:
        so = StandingOrder.objects.create(user=request.user, vendor_id=order.vendor_id, lines=lines, weekday=weekday, pickup_slot=order.pickup_slot)
    return Response(_standing_order_json(so), status=status.HTTP_201_CREATED)


@api_view(['DELETE'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def standing_order_detail_view(request, pk):
    """Stop a weekly order."""
    deleted, _ = StandingOrder.objects.filter(id=pk, user=request.user).delete()
    if not deleted:
        return Response({'message': 'Not found'}, status=status.HTTP_404_NOT_FOUND)
    return Response({'ok': True})


@api_view(['GET', 'POST', 'DELETE'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def meal_waitlist_view(request, pk):
    """Join or leave the waitlist for a sold-out dish."""
    meal = Meal.objects.filter(id=pk, on=True, vendor__active=True).first()
    if not meal:
        return Response({'message': 'Meal not found'}, status=status.HTTP_404_NOT_FOUND)
    if request.method == 'POST':
        if not check_rate_limit(f"waitlist_{request.user.id}", limit=20, window_seconds=60):
            return Response({'message': 'Too many requests. Please wait.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)
        if meal.left > 0:
            return Response({'message': 'This dish is still available. Order it now.'}, status=status.HTTP_400_BAD_REQUEST)
        MealWaitlist.objects.get_or_create(meal=meal, user=request.user)
    elif request.method == 'DELETE':
        MealWaitlist.objects.filter(meal=meal, user=request.user).delete()
    return Response({'waiting': MealWaitlist.objects.filter(meal=meal, user=request.user).exists()})


_FORBIDDEN_ID_KEYS = {
    'iddoc', 'id_doc', 'iddocument', 'id_document', 'idnumber', 'id_number',
    'studentid', 'student_id', 'studentidphoto', 'student_id_photo',
    'studentiddoc', 'student_id_doc', 'studentidnumber', 'student_id_number',
    'nationalid', 'national_id', 'ghanacard', 'ghana_card',
    'passport', 'passportphoto', 'passport_photo',
    'driverslicense', 'drivers_license', 'idphoto', 'id_photo',
    'idfront', 'id_front', 'idback', 'id_back',
}
_VALID_VERIFICATION_METHODS = {'in_person', 'video_call', 'vouched'}


def _has_forbidden_id_field(data):
    """Return True if request data contains any identity/ID document key."""
    if not isinstance(data, dict):
        return False
    for k, v in data.items():
        if str(k).lower() in _FORBIDDEN_ID_KEYS:
            return True
        if isinstance(v, dict) and _has_forbidden_id_field(v):
            return True
    return False


@api_view(['POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def vendor_apply_view(request):
    """Submits vendor onboarding application."""
    user = request.user
    data = request.data
    if _has_forbidden_id_field(data) or _has_forbidden_id_field(getattr(request, 'FILES', {})):
        return Response(
            {'message': 'STEW does not collect or accept student IDs or identity documents.'},
            status=status.HTTP_400_BAD_REQUEST,
        )
    if not check_rate_limit(f"vendor_apply_{user.id}", limit=5, window_seconds=300):
        return Response({'message': 'Too many kitchen applications. Please wait a few minutes.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)
    kitchen_name = escape(str(data.get('kitchen') or data.get('kitchenName') or '').strip())[:150]
    if len(kitchen_name) < 2:
        return Response({'errors': {'kitchen': 'Give your kitchen a name.'}}, status=status.HTTP_400_BAD_REQUEST)
    hall = escape(str(data.get('hall') or data.get('area') or user.hall).strip())[:100]
    sells = data.get('sells', [])
    if isinstance(sells, str):
        sells = [escape(s.strip())[:60] for s in sells.split(',') if s.strip()][:20]
    elif isinstance(sells, list):
        sells = [escape(str(s).strip())[:60] for s in sells if str(s).strip()][:20]
    else:
        sells = []

    existing_vendor = Vendor.objects.filter(user=user).first()
    if existing_vendor and not existing_vendor.active:
        return Response(
            {'message': 'Your kitchen is currently suspended and cannot be reactivated without admin approval.'},
            status=status.HTTP_403_FORBIDDEN,
        )

    with transaction.atomic():
        user.kitchen_name = kitchen_name
        user.hall = hall
        user.sells = sells
        user.is_vendor = True
        user.role = 'vendor' if not is_platform_admin(user) else user.role
        user.account_type = 'both' if user.account_type == 'customer' else user.account_type
        if 'payout' in data:
            user.payout = validate_ghana_phone(data['payout'])
        if 'about' in data:
            user.bio = escape(str(data['about']).strip()[:500])
        if 'logo' in data:
            try:
                user.logo = _sanitize_media_url(data['logo'], max_len=600000)
            except ValidationError as e:
                return Response({'errors': {'logo': str(e.detail[0] if isinstance(e.detail, list) else e.detail)}}, status=status.HTTP_400_BAD_REQUEST)
        user.save()

        # Update or create vendor profile (new applications remain pending until admin approval)
        vendor, _ = Vendor.objects.get_or_create(
            user=user,
            defaults={
                'id': f"v_{secrets.token_hex(4)}",
                'name': kitchen_name,
                'hall': hall,
                'bio': user.bio,
                'logo': user.logo,
                'prep': user.prep,
                'rating': 0.0,
                'reviews': 0,
                'open': False,
                'active': False,
            }
        )
        vendor.name = kitchen_name
        vendor.hall = hall
        vendor.bio = user.bio
        if user.logo:
            vendor.logo = user.logo
        vendor.prep = user.prep
        vendor.save()

        record_audit(user.email, 'vendor_applied', 'vendor', vendor.id)

    return Response({'status': 'active' if vendor.active else 'pending', 'ok': True, 'user': UserSerializer(user).data})


@api_view(['POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def vendor_activate_view(request):
    """Marks user as an active vendor."""
    user = request.user
    existing_vendor = Vendor.objects.filter(user=user).first()
    if existing_vendor and not existing_vendor.active and not is_platform_admin(user):
        return Response(
            {'message': 'Your kitchen is currently suspended and cannot be reactivated without admin approval.'},
            status=status.HTTP_403_FORBIDDEN,
        )
    user.is_vendor = True
    if not is_platform_admin(user):
        user.role = 'vendor'
    if user.account_type == 'customer':
        user.account_type = 'both'
    user.save()
    return Response(UserSerializer(user).data)


# ============================================================================
# ORDERS & ESCROW LIFECYCLE
# ============================================================================

@api_view(['GET', 'POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def orders_view(request):
    """Creates a new order, or lists orders for the user/vendor/admin."""
    user = request.user

    if request.method == 'GET':
        scope = request.query_params.get('scope', '').strip().lower()
        if is_platform_admin(user):
            orders = Order.objects.select_related('vendor', 'customer').all().order_by('-created_at')
        elif scope == 'vendor' and (user.is_vendor or user.role in ['vendor', 'both']):
            orders = Order.vendor_visible(
                Order.objects.select_related('vendor', 'customer').filter(vendor__user=user)
            ).order_by('-created_at')
        elif scope == 'customer':
            orders = Order.objects.select_related('vendor', 'customer').filter(
                models.Q(customer=user) | models.Q(email=user.email)
            ).order_by('-created_at')
        elif user.is_vendor or user.role in ['vendor', 'both']:
            # Vendors only see kitchen orders once payment is confirmed, plus their own customer orders
            orders = Order.objects.select_related('vendor', 'customer').filter(
                (models.Q(vendor__user=user) & Order.vendor_visible_q())
                | models.Q(customer=user)
                | models.Q(email=user.email)
            ).distinct().order_by('-created_at')
        else:
            orders = Order.objects.select_related('vendor', 'customer').filter(
                models.Q(customer=user) | models.Q(email=user.email)
            ).order_by('-created_at')
        # Annotate whether each order has a review to avoid N+1 queries in OrderSerializer.get_reviewed
        orders = orders.annotate(_has_review=Exists(Review.objects.filter(order_id=OuterRef('pk'))))
        return _paginated_response(request, orders, OrderSerializer, context={'request': request})

    # POST: Place order
    if not check_rate_limit(f"order_create_{user.id}", limit=20, window_seconds=60):
        return Response({'message': 'Too many orders placed too quickly. Please wait a moment.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)
    data = request.data

    # Abandoned checkouts must not keep portions reserved; and one student cannot reserve the whole menu.
    sweep_expired_unpaid_orders()
    open_unpaid = Order.objects.filter(customer=user, payment_status='pending', cancelled_at__isnull=True).count()
    if open_unpaid >= MAX_OPEN_UNPAID_ORDERS:
        return Response(
            {'code': 'too_many_unpaid',
             'message': f'You have {open_unpaid} orders waiting for payment. Pay for or cancel one before placing another.'},
            status=status.HTTP_400_BAD_REQUEST,
        )

    # --- Validate order lines schema ----------------------------------------
    raw_lines = data.get('lines', [])
    if not isinstance(raw_lines, list) or len(raw_lines) == 0:
        return Response({'errors': {'lines': 'Order must contain at least one item.'}}, status=status.HTTP_400_BAD_REQUEST)
    MAX_LINES = 20
    if len(raw_lines) > MAX_LINES:
        return Response({'errors': {'lines': f'An order cannot contain more than {MAX_LINES} items.'}}, status=status.HTTP_400_BAD_REQUEST)

    validated_lines = []
    requested_qty = {}
    subtotal_acc = Decimal('0.00')
    line_vendor = None
    for idx, line in enumerate(raw_lines):
        if not isinstance(line, dict):
            return Response({'errors': {'lines': f'Item at position {idx + 1} is malformed.'}}, status=status.HTTP_400_BAD_REQUEST)
        if 'mealId' not in line or 'qty' not in line:
            return Response({'errors': {'lines': f'Item at position {idx + 1} is missing mealId or qty.'}}, status=status.HTTP_400_BAD_REQUEST)
        try:
            qty = _safe_int(line['qty'], 1, 50, 'qty')
        except ValidationError:
            return Response({'errors': {'lines': f'Item at position {idx + 1} has an invalid quantity.'}}, status=status.HTTP_400_BAD_REQUEST)
        meal_id_str = str(line['mealId'])[:64]
        # Authoritative lookup: price, name and vendor ALWAYS come from the database.
        # Unknown meals are rejected so a client can never supply its own price.
        db_meal = Meal.objects.select_related('vendor').filter(id=meal_id_str).first()
        if not db_meal or not db_meal.on or not db_meal.vendor.active:
            return Response({'errors': {'lines': f'"{escape(str(line.get("name", "This dish")))[:60]}" is no longer available.'}}, status=status.HTTP_400_BAD_REQUEST)
        if line_vendor is None:
            line_vendor = db_meal.vendor
        elif db_meal.vendor_id != line_vendor.id:
            return Response({'errors': {'lines': 'A tray can only contain food from one kitchen.'}}, status=status.HTTP_400_BAD_REQUEST)
        line_price = Decimal(str(db_meal.price)).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)
        requested_qty[db_meal.id] = requested_qty.get(db_meal.id, 0) + qty
        if requested_qty[db_meal.id] > 50:
            return Response({'errors': {'lines': 'Cannot order more than 50 portions of a single dish.'}}, status=status.HTTP_400_BAD_REQUEST)
        subtotal_acc += line_price * Decimal(qty)
        validated_lines.append({
            'mealId': db_meal.id,
            'name': db_meal.name,
            # Numeric float preserved in JSON snapshot for frontend contract compatibility.
            'price': float(line_price),
            'qty': qty,
            'note': _no_phones(escape(str(line.get('note', '') or '').strip()))[:200],
            'image': db_meal.image[:300] if (db_meal.image.startswith('https://') or (db_meal.image.startswith('/') and not db_meal.image.startswith('//'))) else '',
        })
    # ------------------------------------------------------------------------

    vendor = line_vendor
    if not vendor.open:
        return Response({'message': f'{vendor.name} is not taking orders right now.'}, status=status.HTTP_400_BAD_REQUEST)
    if vendor.user_id and str(vendor.user_id) == str(user.id):
        return Response({'message': 'You cannot order from your own kitchen.'}, status=status.HTTP_400_BAD_REQUEST)
    try:
        pickup_date = datetime.strptime(str(data.get('pickupDay') or '').strip()[:10], '%Y-%m-%d').date()
    except ValueError:
        return Response({'errors': {'pickupDay': 'Choose a pickup day.'}, 'message': 'Choose a pickup day.'}, status=status.HTTP_400_BAD_REQUEST)
    today_local = dj_timezone.localdate()
    if pickup_date < today_local or pickup_date > today_local + timedelta(days=60):
        return Response({'errors': {'pickupDay': 'Choose a pickup day in the coming weeks.'}, 'message': 'Choose a pickup day in the coming weeks.'}, status=status.HTTP_400_BAD_REQUEST)
    closes_at = order_cutoff_at(vendor, pickup_date.isoformat())
    if closes_at and dj_timezone.now() >= closes_at:
        return Response(
            {'code': 'past_cutoff',
             'message': f"{vendor.name} has closed orders for that day. Pick a later pickup day."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    # Exact Decimal subtotal directly accumulated from DB Decimal prices (no float round-trip)
    subtotal = subtotal_acc.quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)
    fee = (subtotal * Decimal('0.05')).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)
    total = (subtotal + fee).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)

    if data.get('expectedTotal') is not None:
        try:
            expected_total = Decimal(str(data.get('expectedTotal'))).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)
        except (InvalidOperation, ValueError, TypeError):
            expected_total = None
        if expected_total is None or expected_total != total:
            return Response(
                {
                    'code': 'price_changed',
                    'message': 'Menu prices changed while you were reviewing your order. Please confirm the updated total.',
                    'expectedTotal': float(expected_total) if expected_total is not None else None,
                    'serverTotal': float(total),
                    'subtotal': float(subtotal),
                    'fee': float(fee),
                    'lines': validated_lines,
                },
                status=status.HTTP_409_CONFLICT,
            )

    # The order always belongs to the authenticated account's verified email —
    # never a client-supplied address (that would grant another student access to it).
    order_email = user.email
    phone = validate_ghana_phone(data.get('phone') or user.phone)
    vendor_name = vendor.name

    # Cryptographically random 6-digit pickup handover verification code
    handoff_code = generate_6digit_code()
    now_ms = int(dj_timezone.now().timestamp() * 1000)

    with transaction.atomic():
        # Lock meals in ascending PK order and enforce stock so two students cannot buy the last portion
        sorted_meal_ids = sorted(requested_qty.keys())
        locked = {m.id: m for m in Meal.objects.select_for_update().filter(id__in=sorted_meal_ids).order_by('id')}
        for meal_id in sorted_meal_ids:
            want = requested_qty[meal_id]
            m = locked.get(meal_id)
            if m is None or m.left < want:
                left = m.left if m else 0
                return Response({'errors': {'lines': f'Only {left} portion(s) of "{m.name if m else "a dish"}" left.'}}, status=status.HTTP_400_BAD_REQUEST)
        for meal_id in sorted_meal_ids:
            Meal.objects.filter(id=meal_id).update(left=models.F('left') - requested_qty[meal_id])

        order_id = _unique_id(Order, 'STW')
        order = Order.objects.create(
            id=order_id,
            customer=user,
            customer_name=escape(str(user.full_name or user.email.split('@')[0]))[:150],
            email=order_email,
            phone=phone,
            area=escape(str(data.get('area') or user.hall or 'Campus'))[:100],
            contact_note=_no_phones(escape(str(data.get('contactNote', '') or '')))[:200],
            vendor=vendor,
            vendor_name=vendor_name,
            lines=validated_lines,
            subtotal=subtotal,
            fee=fee,
            total=total,
            order_note=_no_phones(escape(str(data.get('orderNote', '') or '')))[:500],
            handoff_code=handoff_code,
            pickup_day=pickup_date.isoformat(),
            pickup_slot=escape(str(data.get('pickupSlot', '') or 'afternoon'))[:32],
            prep_stage='accepted',
            prep_at={'accepted': now_ms},
            payment_status='pending',
            payment_provider='paystack',
            settlement_status='pending',
            messages=[]
        )
        record_audit(user.email, 'order_created', 'order', order.id, {'total': float(total), 'vendor': vendor_name})

    return Response(OrderSerializer(order, context={'request': request}).data, status=status.HTTP_201_CREATED)


@api_view(['GET'])
@permission_classes([AllowAny])
def order_policy_view(request):
    """Returns active customer cancellation policy settings."""
    return Response({
        'customerCancelUntilPrepStarts': bool(getattr(settings, 'CUSTOMER_CANCEL_UNTIL_PREP_STARTS', True)),
        'customerCancelWindowSeconds': max(0, int(getattr(settings, 'CUSTOMER_CANCEL_WINDOW_SECONDS', 120))),
        'customerPaidCancelsPerDay': max(1, int(getattr(settings, 'CUSTOMER_PAID_CANCELS_PER_DAY', 5))),
    })


@api_view(['GET'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def order_detail_view(request, pk):
    """
    Retrieves full details for a single order.
    Protected against IDOR: Only customer, assigned vendor, or admin can access.
    """
    try:
        order = Order.objects.select_related('vendor', 'customer').get(id=pk)
    except Order.DoesNotExist:
        return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)

    if not _is_order_participant(request.user, order):
        return Response({'message': 'Permission denied.'}, status=status.HTTP_403_FORBIDDEN)
    if _hidden_from_vendor(request.user, order):
        return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)

    return Response(OrderSerializer(order, context={'request': request}).data)


@api_view(['POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def cancel_order_view(request, pk):
    """
    Cancels an order within the cancellation window (120 seconds, before prep starts).
    Enforces escrow refund states under row lock.
    """
    user = request.user
    with transaction.atomic():
        try:
            order = Order.objects.select_for_update().get(id=pk)
        except Order.DoesNotExist:
            return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)

        is_owner = _is_order_owner(user, order)
        is_order_vendor = _is_order_vendor(user, order)
        if not (is_owner or is_order_vendor or is_platform_admin(user)):
            return Response({'message': 'Permission denied.'}, status=status.HTTP_403_FORBIDDEN)
        if _hidden_from_vendor(user, order):
            return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)

        if order.cancelled_at:
            return Response({'message': 'This order is already cancelled.'}, status=status.HTTP_400_BAD_REQUEST)
        if order.collected_at or order.prep_stage == 'collected':
            return Response({'message': 'This order was already handed over and cannot be cancelled. Open a support case instead.'}, status=status.HTTP_400_BAD_REQUEST)

        # If student, enforce prep stage (and either until-prep-starts + daily cap or time window)
        # once payment is confirmed; unpaid orders remain cancellable until paid or expired.
        if is_owner and not (is_platform_admin(user) or is_order_vendor):
            if order.is_vendor_visible:
                if order.prep_stage != 'accepted':
                    return Response({'message': 'The kitchen has already started on this order.'}, status=status.HTTP_400_BAD_REQUEST)
                if getattr(settings, 'CUSTOMER_CANCEL_UNTIL_PREP_STARTS', True):
                    daily_cap = max(1, int(getattr(settings, 'CUSTOMER_PAID_CANCELS_PER_DAY', 5)))
                    recent_paid_cancels = Order.objects.filter(
                        customer=user,
                        paid_at__isnull=False,
                        cancelled_at__gte=dj_timezone.now() - timedelta(days=1),
                    ).count()
                    if recent_paid_cancels >= daily_cap:
                        return Response(
                            {'message': f'Daily cancellation limit ({daily_cap} paid orders per day) reached.'},
                            status=status.HTTP_429_TOO_MANY_REQUESTS,
                        )
                else:
                    window_secs = max(0, int(getattr(settings, 'CUSTOMER_CANCEL_WINDOW_SECONDS', 120)))
                    elapsed_seconds = (dj_timezone.now() - order.created_at).total_seconds()
                    if elapsed_seconds > window_secs:
                        return Response(
                            {'message': f'This order can no longer be cancelled ({window_secs}s limit passed).'},
                            status=status.HTTP_400_BAD_REQUEST,
                        )

        if order.payout_batch_id:
            return Response(
                {'message': 'This order is already in a payout batch and cannot be refunded automatically.'},
                status=status.HTTP_409_CONFLICT,
            )

        order.cancelled_at = dj_timezone.now()
        was_paid = order.payment_status in ['paid', 'released']
        if was_paid:
            if getattr(settings, 'PAYSTACK_SECRET_KEY', '') and order.payment_reference:
                order.payment_status = 'refund_pending'
            elif order.settlement_status == 'released':
                order.payment_status = 'refund_pending'
            else:
                order.payment_status = 'refunded'
        else:
            order.payment_status = 'cancelled'

        order.save(update_fields=['cancelled_at', 'payment_status'])
        _restore_order_stock(order)
        record_audit(user.email, 'order_cancelled', 'order', order.id, {'status': 'cancelled'})
        if is_order_vendor and not is_owner and order.customer_id:
            send_push(
                [order.customer_id],
                'Order cancelled by the kitchen',
                f"{order.vendor_name} cancelled order {order.id}."
                + (' Your full refund is on its way.' if was_paid else ''),
                url=f'/app/orders/{order.id}',
                tag=f'order-{order.id}',
            )
        elif is_owner and was_paid and order.vendor_id and order.vendor and order.vendor.user_id:
            send_push(
                [order.vendor.user_id],
                f'Order {order.id} cancelled',
                'The student cancelled before you started. Nothing to cook for this one.',
                url='/app/vendor',
                tag=f'order-{order.id}',
            )

    if was_paid and getattr(settings, 'PAYSTACK_SECRET_KEY', '') and order.payment_reference:
        order = initiate_refund(order.id, reason='order_cancelled', actor_email=user.email)

    return Response(OrderSerializer(order, context={'request': request}).data)


# ============================================================================
# PAYSTACK & ESCROW PAYMENTS
# ============================================================================

def initiate_refund(order_id: str, reason: str, actor_email: str) -> Order:
    """
    Initiates a full Paystack refund for a cancelled paid order.
    Acquires row lock to claim/mark inFlight, releases lock before HTTP call,
    reconciles 409 duplicates via GET /refund?reference=..., then re-locks to persist.
    """
    with transaction.atomic():
        order = Order.objects.select_for_update().get(id=order_id)
        if order.payout_batch_id or order.payment_status == 'refunded':
            return order
        ref = str(order.payment_reference or '').strip()
        amount_pesewas = int((Decimal(str(order.total)) * Decimal('100')).to_integral_value(rounding=ROUND_HALF_UP))
        prep_at = dict(order.prep_at or {})
        refund_meta = dict(prep_at.get('_refund') or {})
        prev_refund_status = refund_meta.get('status')
        now_ms = int(dj_timezone.now().timestamp() * 1000)
        if refund_meta.get('inFlight') and now_ms - int(refund_meta.get('updatedAt') or 0) < 5 * 60 * 1000:
            return order
        refund_meta.update({
            'inFlight': True,
            'reason': reason,
            'updatedAt': int(dj_timezone.now().timestamp() * 1000),
        })
        prep_at['_refund'] = refund_meta
        order.prep_at = prep_at
        if order.payment_status in ('paid', 'released'):
            order.payment_status = 'refund_pending'
        order.save(update_fields=['payment_status', 'prep_at'])

    secret_key = getattr(settings, 'PAYSTACK_SECRET_KEY', '')
    new_status = 'refund_pending'
    ps_refund_status = 'pending'
    refund_id = refund_meta.get('refundId')
    needs_attention = False
    last_error = ''

    if not secret_key:
        if _paystack_mock_allowed():
            new_status = 'refunded'
            ps_refund_status = 'processed'
        else:
            needs_attention = True
            last_error = 'PAYSTACK_SECRET_KEY not configured'
    elif not ref:
        needs_attention = True
        last_error = 'Missing payment reference'
    else:
        headers = {'Authorization': f'Bearer {secret_key}'}
        try:
            resp = http_requests.post(
                'https://api.paystack.co/refund',
                headers=headers,
                json={
                    'transaction': ref,
                    'amount': amount_pesewas,
                    'merchant_note': f'STEW refund for {order_id} ({reason})',
                },
                timeout=15,
            )
            # 409 = Paystack already has this refund. For a refund it accepted earlier, a 400 means the same
            # (e.g. already reversed), so look it up instead of calling it failed.
            if resp.status_code == 409 or (resp.status_code == 400 and prev_refund_status in ('pending', 'processing')):
                get_resp = http_requests.get(
                    f'https://api.paystack.co/refund?reference={ref}',
                    headers=headers,
                    timeout=15,
                )
                gdata = get_resp.json() if get_resp.ok else {}
                rec = gdata.get('data')
                if isinstance(rec, list):
                    rec = rec[0] if rec else {}
                if isinstance(rec, dict):
                    refund_id = rec.get('id') or refund_id
                    ps_refund_status = str(rec.get('status') or 'pending').lower()
            elif resp.status_code in (200, 201):
                pdata = resp.json()
                rec = pdata.get('data') if isinstance(pdata, dict) else {}
                if isinstance(rec, dict):
                    refund_id = rec.get('id') or refund_id
                    ps_refund_status = str(rec.get('status') or 'pending').lower()
            else:
                needs_attention = True
                ps_refund_status = 'failed'
                last_error = f'Paystack HTTP {resp.status_code}'
        except (http_requests.RequestException, ValueError) as exc:
            needs_attention = True
            ps_refund_status = 'failed'
            last_error = str(exc)[:200]

        if ps_refund_status == 'processed':
            new_status = 'refunded'
            needs_attention = False
        elif ps_refund_status in ('failed', 'needs_attention'):
            new_status = 'refund_pending'
            needs_attention = True

    with transaction.atomic():
        order = Order.objects.select_for_update().get(id=order_id)
        if order.payment_status != 'refunded':
            order.payment_status = new_status
        prep_at = dict(order.prep_at or {})
        meta = dict(prep_at.get('_refund') or {})
        meta.update({
            'inFlight': False,
            'reason': reason,
            'status': ps_refund_status,
            'refundId': refund_id,
            'needsAttention': needs_attention,
            'lastError': last_error,
            'updatedAt': int(dj_timezone.now().timestamp() * 1000),
        })
        prep_at['_refund'] = meta
        order.prep_at = prep_at
        order.save(update_fields=['payment_status', 'prep_at'])
        record_audit(
            actor_email,
            'refund_initiated',
            'order',
            order.id,
            {'reason': reason, 'paymentStatus': order.payment_status, 'refundStatus': ps_refund_status},
        )
        cust_email = order.email
        order_total = order.total

    # Tell the student only when the refund state actually changed (the retry job runs repeatedly).
    if cust_email and ps_refund_status != prev_refund_status:
        try:
            send_mail(
                subject=f'STEW refund update for order {order_id}',
                message=(
                    f'Your refund for order {order_id} (GHS {order_total:.2f}) is now {ps_refund_status}. '
                    'Refunds may take up to 10 business days to appear on your MoMo or card.'
                ),
                from_email=getattr(settings, 'DEFAULT_FROM_EMAIL', 'no-reply@stew.local'),
                recipient_list=[cust_email],
                fail_silently=True,
            )
        except Exception:
            logger.warning("Refund update email could not be sent for order %s", order_id)
    return order

@api_view(['POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def init_payment_view(request):
    """Initializes Paystack payment for an order (locks row and avoids overwriting existing reference)."""
    if not check_rate_limit(f"pay_init_{request.user.id}", limit=15, window_seconds=60):
        return Response({'message': 'Too many payment attempts. Please wait a moment.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)
    order_id = request.data.get('orderId')
    public_key = getattr(settings, 'PAYSTACK_PUBLIC_KEY', '')
    secret_key = getattr(settings, 'PAYSTACK_SECRET_KEY', '')

    with transaction.atomic():
        try:
            order = Order.objects.select_for_update().get(id=order_id)
        except Order.DoesNotExist:
            return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)

        # IDOR defense: only the order's customer or an admin can initialize payment
        if not (_is_order_owner(request.user, order) or is_platform_admin(request.user)):
            return Response({'message': 'Permission denied.'}, status=status.HTTP_403_FORBIDDEN)

        if order.cancelled_at:
            return Response({'message': 'This order was cancelled'}, status=status.HTTP_400_BAD_REQUEST)
        if order.payment_status in ['paid', 'released']:
            return Response({'message': 'This order is already paid'}, status=status.HTTP_400_BAD_REQUEST)
        if order.payment_status != 'pending':
            return Response({'message': 'This order can no longer be paid for'}, status=status.HTTP_400_BAD_REQUEST)

        # Pre-flight re-check: vendor still active & open, and meals still on & at the same price
        vendor_obj = Vendor.objects.filter(id=order.vendor_id).first() if order.vendor_id else None
        if not vendor_obj or not vendor_obj.active or not vendor_obj.open:
            return Response(
                {'code': 'vendor_unavailable', 'message': 'This kitchen is no longer accepting orders.'},
                status=status.HTTP_409_CONFLICT,
            )
        order_lines = order.lines or []
        meal_ids = [ln.get('mealId') for ln in order_lines if isinstance(ln, dict) and ln.get('mealId')]
        meals_by_id = {m.id: m for m in Meal.objects.filter(id__in=meal_ids)}
        for ln in order_lines:
            if not isinstance(ln, dict):
                continue
            m = meals_by_id.get(ln.get('mealId'))
            if not m or not m.on:
                return Response(
                    {'code': 'meal_unavailable', 'message': f'"{ln.get("name", "An item")}" is no longer available.'},
                    status=status.HTTP_409_CONFLICT,
                )
            line_price = Decimal(str(ln.get('price', 0))).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)
            db_price = Decimal(str(m.price)).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)
            if line_price != db_price:
                return Response(
                    {'code': 'price_changed', 'message': f'Price of "{m.name}" changed before payment. Please place a fresh order.'},
                    status=status.HTTP_409_CONFLICT,
                )

        amount_pesewas = int((Decimal(str(order.total)) * Decimal('100')).to_integral_value(rounding=ROUND_HALF_UP))
        existing_ref = str(order.payment_reference or '').strip()
        order_email = order.email
        locked_order_id = order.id

        if not secret_key:
            if not _paystack_mock_allowed():
                logger.error("PAYSTACK_SECRET_KEY is not configured; refusing to take payments.")
                return Response({'message': 'Payments are not configured yet. Please contact support.'}, status=status.HTTP_503_SERVICE_UNAVAILABLE)

            # Development-only simulated payment (strictly requires DEBUG=True and PAYSTACK_ALLOW_MOCK=True)
            reference = existing_ref or f"PSK-{secrets.token_hex(8).upper()}"
            if not existing_ref:
                order.payment_reference = reference
                order.save(update_fields=['payment_reference'])
            return Response({
                'reference': reference,
                'amount': amount_pesewas,
                'currency': 'GHS',
                'publicKey': public_key,
                'email': order_email,
                'mock': True,
            })

    # Live Paystack mode: perform external HTTP verification/initialization outside DB locks
    if existing_ref:
        ok_existing, _, _ = _paystack_verify(existing_ref, order)
        if ok_existing:
            updated = _mark_order_paid(order, request.user.email, existing_ref)
            if updated.cancelled_at or updated.payment_status in ('refund_pending', 'refunded', 'cancelled'):
                return Response({'message': 'This order was cancelled and a refund is pending.'}, status=status.HTTP_400_BAD_REQUEST)
            return Response({'message': 'This order is already paid'}, status=status.HTTP_400_BAD_REQUEST)

    # A second tap on Pay (popup closed, MoMo prompt timed out) must not ask Paystack to initialise the same
    # reference again: reuse the session we saved the first time.
    if existing_ref:
        saved = dict(Order.objects.filter(id=locked_order_id).values_list('prep_at', flat=True).first() or {})
        if saved.get('_psRef') == existing_ref and (saved.get('_psAccess') or saved.get('_psUrl')):
            return Response({
                'reference': existing_ref,
                'amount': amount_pesewas,
                'currency': 'GHS',
                'publicKey': public_key,
                'email': order_email,
                'access_code': saved.get('_psAccess'),
                'checkout_url': saved.get('_psUrl'),
            })

    reference = existing_ref or f"PSK-{secrets.token_hex(8).upper()}"
    try:
        ps_resp = http_requests.post(
            'https://api.paystack.co/transaction/initialize',
            headers={'Authorization': f'Bearer {secret_key}', 'Content-Type': 'application/json'},
            json={
                'email': order_email,
                'amount': amount_pesewas,
                'currency': 'GHS',
                'reference': reference,
                'channels': ['mobile_money', 'card'],
                'metadata': {'orderId': locked_order_id},
            },
            timeout=10,
        )
        ps_data = ps_resp.json()
    except (http_requests.RequestException, ValueError) as exc:
        logger.error("Paystack initialize failed: %s", exc)
        return Response({'message': 'Payment gateway unavailable. Please retry.'}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
    if not ps_resp.ok or not ps_data.get('status'):
        logger.warning("Paystack initialize rejected for order %s: %s", locked_order_id, ps_data.get('message'))
        return Response({'message': 'The payment could not be started. Please try again.'}, status=status.HTTP_502_BAD_GATEWAY)

    with transaction.atomic():
        locked = Order.objects.select_for_update().get(id=locked_order_id)
        if locked.cancelled_at or locked.payment_status != 'pending':
            return Response({'message': 'This order can no longer be paid for'}, status=status.HTTP_400_BAD_REQUEST)
        if not locked.payment_reference:
            locked.payment_reference = reference
            locked.save(update_fields=['payment_reference'])
        elif locked.payment_reference != reference:
            # A parallel request initialised a different session first: never pair its reference with our session.
            saved = dict(locked.prep_at or {})
            if saved.get('_psRef') == locked.payment_reference and (saved.get('_psAccess') or saved.get('_psUrl')):
                return Response({
                    'reference': locked.payment_reference, 'amount': amount_pesewas, 'currency': 'GHS',
                    'publicKey': public_key, 'email': order_email,
                    'access_code': saved.get('_psAccess'), 'checkout_url': saved.get('_psUrl'),
                })
            return Response({'message': 'Your payment is already being set up. Please try again in a moment.'}, status=status.HTTP_409_CONFLICT)
        ps = ps_data.get('data') or {}
        saved_meta = dict(locked.prep_at or {})
        saved_meta.update({'_psRef': reference, '_psAccess': ps.get('access_code'), '_psUrl': ps.get('authorization_url')})
        locked.prep_at = saved_meta
        locked.save(update_fields=['prep_at'])

    ps = ps_data.get('data') or {}
    return Response({
        'reference': reference,
        'amount': amount_pesewas,
        'currency': 'GHS',
        'publicKey': public_key,
        'email': order_email,
        'access_code': ps.get('access_code'),
        'checkout_url': ps.get('authorization_url'),
    })


def _send_vendor_push(order) -> int:
    """Queues web-push dispatch metadata to the vendor's subscribed devices without leaking customer PII."""
    vendor_user_id = order.vendor.user_id if (order.vendor_id and order.vendor) else None
    if not vendor_user_id:
        return 0
    subs = PushSubscription.objects.filter(user_id=vendor_user_id).count()
    if not subs:
        return 0
    lines = len(order.lines or [])
    send_push(
        [vendor_user_id],
        f"New paid order {order.id}",
        f"{lines} item line{'s' if lines != 1 else ''}, GH\u20b5 {Decimal(str(order.subtotal or 0)):.2f} for you. Open your kitchen to start.",
        url='/app/vendor',
        tag=f"order-{order.id}",
    )
    return subs


def _notify_vendor_order_paid(order) -> None:
    """Sends post-payment vendor email and push alert strictly without handoffCode, customer email, or payment reference."""
    vendor = order.vendor if order.vendor_id else None
    vendor_user = vendor.user if (vendor and vendor.user_id) else None
    if vendor_user and vendor_user.email:
        try:
            send_mail(
                subject=f"STEW: New paid order {order.id} for {order.vendor_name}",
                message=(
                    f"Hi {vendor_user.full_name or order.vendor_name},\n\n"
                    f"Payment has been confirmed for order {order.id} "
                    f"(total GH\u20b5 {Decimal(str(order.total or 0)):.2f}, {len(order.lines or [])} item line(s)).\n"
                    f"Open your kitchen dashboard (/app/vendor) to accept and prepare the order.\n"
                ),
                from_email=getattr(settings, 'DEFAULT_FROM_EMAIL', 'noreply@stew.knust.edu.gh'),
                recipient_list=[vendor_user.email],
                fail_silently=True,
            )
        except Exception as exc:
            logger.error("Failed to send vendor order email for %s: %s", order.id, exc)
    try:
        _send_vendor_push(order)
    except Exception as exc:
        logger.error("Failed to dispatch vendor push for %s: %s", order.id, exc)


def _refund_late_payment(order_id, actor) -> None:
    try:
        initiate_refund(order_id, 'paid_after_cancel', str(actor)[:120])
    except Exception:
        logger.exception("Automatic refund for a late payment failed for order %s; the retry job will pick it up", order_id)


def _mark_order_paid(order, actor, reference):
    """Idempotently moves an order into escrow-held 'paid' state, or 'refund_pending' if paid after cancellation."""
    should_notify = False
    with transaction.atomic():
        locked = Order.objects.select_for_update().get(pk=order.pk)
        if locked.payment_status in ('paid', 'released', 'refunded', 'refund_pending'):
            return locked
        if locked.cancelled_at or locked.payment_status == 'cancelled':
            locked.payment_status = 'refund_pending'
            if not locked.paid_at:
                locked.paid_at = dj_timezone.now()
            update_fields = ['payment_status', 'paid_at']
            if reference and not locked.payment_reference:
                locked.payment_reference = reference
                update_fields.append('payment_reference')
            locked.save(update_fields=update_fields)
            record_audit(
                actor,
                'payment_received_after_cancel',
                'order',
                locked.id,
                {
                    'reference': reference,
                    'amount': str(locked.total),
                    'payment_status': 'refund_pending',
                },
            )
            # Money arrived for an order we had already released: start the refund now, not only when cron runs.
            _late_id = locked.id
            transaction.on_commit(lambda: _refund_late_payment(_late_id, actor))
            return locked
        now = dj_timezone.now()
        prep_at = dict(locked.prep_at or {})
        if not prep_at.get('_vendorNotifiedAt'):
            prep_at['_vendorNotifiedAt'] = int(now.timestamp() * 1000)
            should_notify = True
        locked.payment_status = 'paid'
        locked.paid_at = now
        locked.settlement_status = 'pending'  # Escrow held until student confirms collection
        locked.prep_at = prep_at
        locked.save(update_fields=['payment_status', 'paid_at', 'settlement_status', 'prep_at'])
        if should_notify:
            AnalyticsEvent.objects.create(
                event='vendor_order_placed',
                payload={'vendorId': locked.vendor_id or '', 'itemCount': len(locked.lines or [])},
            )
        record_audit(actor, 'payment_verified', 'order', locked.id, {'reference': reference, 'amount': str(locked.total)})
    if should_notify:
        _notify_vendor_order_paid(locked)
    return locked


def _paystack_verify(reference, order):
    """Returns (ok, http_status, message) after verifying a transaction with Paystack."""
    secret_key = getattr(settings, 'PAYSTACK_SECRET_KEY', '')
    try:
        ps_resp = http_requests.get(
            f"https://api.paystack.co/transaction/verify/{reference}",
            headers={'Authorization': f'Bearer {secret_key}'},
            timeout=10,
        )
        ps_data = ps_resp.json()
    except (http_requests.RequestException, ValueError) as exc:
        logger.error("Paystack API call failed: %s", exc)
        return False, status.HTTP_503_SERVICE_UNAVAILABLE, 'Payment gateway unavailable. Please retry.'
    http_code = getattr(ps_resp, 'status_code', 0)
    if isinstance(http_code, int) and (http_code == 429 or http_code >= 500):
        logger.warning("Paystack verify unavailable (HTTP %s)", http_code)
        return False, status.HTTP_503_SERVICE_UNAVAILABLE, 'Payment gateway unavailable. Please retry.'
    tx = ps_data.get('data') or {}
    if not ps_resp.ok or tx.get('status') != 'success':
        logger.warning("Paystack verification failed for ref=%s: %s", reference, ps_data.get('message'))
        return False, status.HTTP_402_PAYMENT_REQUIRED, 'Payment could not be verified. Please try again.'
    if tx.get('reference') != reference or str(tx.get('currency') or '').upper() != 'GHS':
        return False, status.HTTP_402_PAYMENT_REQUIRED, 'Payment details do not match this order.'
    # Validate amount to prevent partial-payment attacks
    expected_pesewas = int((Decimal(str(order.total)) * Decimal('100')).to_integral_value(rounding=ROUND_HALF_UP))
    try:
        tx_amount = int(tx.get('amount'))
    except (TypeError, ValueError):
        return False, status.HTTP_402_PAYMENT_REQUIRED, 'Payment amount does not match order total.'
    if tx_amount < expected_pesewas:
        logger.warning("Payment amount mismatch for order %s (ref=%s)", order.id, reference)
        return False, status.HTTP_402_PAYMENT_REQUIRED, 'Payment amount does not match order total.'
    return True, status.HTTP_200_OK, ''


@api_view(['POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def verify_payment_view(request):
    """
    Verifies payment with Paystack and updates order escrow state.
    Calls the Paystack /transaction/verify/:reference endpoint with the SECRET key
    before marking the order as paid. Payment becomes 'paid' and money is HELD by
    STEW pending student collection (escrow).
    """
    if not check_rate_limit(f"pay_verify_{request.user.id}", limit=30, window_seconds=60):
        return Response({'message': 'Too many payment verification checks. Please wait a moment.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)
    order_id = request.data.get('orderId')
    reference = str(request.data.get('reference', '')).strip()

    if not order_id or not reference:
        return Response({'message': 'orderId and reference are required.'}, status=status.HTTP_400_BAD_REQUEST)

    try:
        order = Order.objects.get(id=order_id)
    except Order.DoesNotExist:
        return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)

    # IDOR: only the order owner may verify their own payment
    user = request.user
    if not (_is_order_owner(user, order) or is_platform_admin(user)):
        return Response({'message': 'Permission denied.'}, status=status.HTTP_403_FORBIDDEN)

    if order.payment_status in ['paid', 'released'] and not order.cancelled_at:
        return Response(OrderSerializer(order, context={'request': request}).data)

    if order.payment_status in ('refund_pending', 'refunded'):
        return Response(
            {
                'message': 'This order was cancelled and a refund is pending.',
                'code': 'refund_pending',
                'paymentStatus': order.payment_status,
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    if order.cancelled_at and not order.payment_reference:
        return Response({'message': 'This order was cancelled.'}, status=status.HTTP_400_BAD_REQUEST)

    # The reference MUST be the one we issued for this order — prevents replaying a
    # successful reference from a different (cheaper or already-paid) order.
    if not order.payment_reference or not secrets.compare_digest(order.payment_reference, reference):
        return Response({'message': 'That payment reference does not match this order.'}, status=status.HTTP_400_BAD_REQUEST)

    if getattr(settings, 'PAYSTACK_SECRET_KEY', ''):
        ok, code, msg = _paystack_verify(reference, order)
        if not ok:
            return Response({'message': msg}, status=code)
    elif _paystack_mock_allowed():
        logger.warning("PAYSTACK_SECRET_KEY not configured; skipping live verification (dev mode).")
    else:
        return Response({'message': 'Payments are not configured yet. Please contact support.'}, status=status.HTTP_503_SERVICE_UNAVAILABLE)

    order = _mark_order_paid(order, user.email, reference)
    if order.cancelled_at or order.payment_status != 'paid':
        return Response(
            {
                'message': 'This order was cancelled and a refund is pending.',
                'code': 'refund_pending',
                'paymentStatus': order.payment_status,
            },
            status=status.HTTP_400_BAD_REQUEST,
        )
    return Response(OrderSerializer(order, context={'request': request}).data)


@api_view(['POST'])
@authentication_classes([])
@permission_classes([AllowAny])
def paystack_webhook_view(request):
    """
    Paystack server-to-server webhook. Handles the case where a student closes the
    browser mid-payment (common with MoMo approvals). Authenticity is proven by the
    HMAC-SHA512 signature of the raw body using our secret key.
    """
    secret_key = getattr(settings, 'PAYSTACK_SECRET_KEY', '')
    signature = request.headers.get('X-Paystack-Signature', '')
    if not secret_key or not signature:
        return Response({'ok': False}, status=status.HTTP_400_BAD_REQUEST)
    expected = hmac.new(secret_key.encode('utf-8'), request.body, hashlib.sha512).hexdigest()
    if not hmac.compare_digest(expected, signature):
        logger.warning("Rejected Paystack webhook with invalid signature.")
        return Response({'ok': False}, status=status.HTTP_401_UNAUTHORIZED)

    try:
        payload = json.loads(request.body.decode('utf-8'))
    except (ValueError, UnicodeDecodeError):
        return Response({'ok': False}, status=status.HTTP_400_BAD_REQUEST)

    if payload.get('event') == 'charge.success':
        ev_data = payload.get('data')
        if isinstance(ev_data, dict):
            reference = str(ev_data.get('reference') or '').strip()
            ev_status = str(ev_data.get('status') or '').lower()
            ev_currency = str(ev_data.get('currency') or '').upper()
            order = Order.objects.filter(payment_reference=reference).first() if reference else None
            if (
                order
                and order.payment_status not in ['paid', 'released', 'refunded', 'refund_pending']
                and ev_status == 'success'
                and ev_currency == 'GHS'
            ):
                expected_pesewas = int((Decimal(str(order.total)) * Decimal('100')).to_integral_value(rounding=ROUND_HALF_UP))
                try:
                    ev_amount = int(ev_data.get('amount'))
                except (TypeError, ValueError):
                    ev_amount = -1
                if ev_amount >= expected_pesewas:
                    # Re-verify with Paystack rather than trusting the webhook payload alone
                    ok, verify_code, _ = _paystack_verify(reference, order)
                    if ok:
                        _mark_order_paid(order, 'paystack_webhook', reference)
                    elif verify_code == status.HTTP_503_SERVICE_UNAVAILABLE:
                        # Could not reach Paystack: answer with an error so Paystack delivers this event again.
                        return Response({'ok': False}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
    elif str(payload.get('event') or '') in (
        'refund.pending',
        'refund.processing',
        'refund.processed',
        'refund.failed',
        'refund.needs_attention',
    ):
        ev_name = str(payload.get('event'))
        ev_data = payload.get('data') or {}
        if isinstance(ev_data, dict):
            tx_obj = ev_data.get('transaction')
            tx_ref = str(
                ev_data.get('transaction_reference')
                or (tx_obj.get('reference') if isinstance(tx_obj, dict) else '')
                or ''
            ).strip()
            if tx_ref:
                with transaction.atomic():
                    order = Order.objects.select_for_update().filter(payment_reference=tx_ref).first()
                    if order and not order.payout_batch_id:
                        prep_at = dict(order.prep_at or {})
                        meta = dict(prep_at.get('_refund') or {})
                        ps_status = ev_name.split('.', 1)[1]
                        meta.update({
                            'inFlight': False,
                            'status': ps_status,
                            'refundId': ev_data.get('id') or meta.get('refundId'),
                            'needsAttention': ev_name in ('refund.failed', 'refund.needs_attention'),
                            'updatedAt': int(dj_timezone.now().timestamp() * 1000),
                        })
                        prep_at['_refund'] = meta
                        order.prep_at = prep_at
                        if ev_name == 'refund.processed':
                            order.payment_status = 'refunded'
                        elif order.payment_status != 'refunded':
                            order.payment_status = 'refund_pending'
                        order.save(update_fields=['payment_status', 'prep_at'])
                        record_audit(
                            'paystack_webhook',
                            f'webhook_{ev_name.replace(".", "_")}',
                            'order',
                            order.id,
                            {'refundStatus': ps_status, 'paymentStatus': order.payment_status},
                        )
    # Always 200 so Paystack stops retrying once the signature is valid
    return Response({'ok': True})


@api_view(['GET'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsVendorUser])
def payouts_ledger_view(request):
    """
    Calculates escrow earnings ledger and dashboard aggregates over the full queryset:
    held vs released totals, weekly sales breakdown, stage counts, and admin overview KPIs.
    """
    user = request.user
    vendor = Vendor.objects.filter(user=user).first()
    if not vendor and not is_platform_admin(user):
        return Response({
            'held': 0,
            'released': 0,
            'heldCount': 0,
            'releasedCount': 0,
            'collected': 0,
            'fees': 0,
            'weekTotal': 0.0,
            'salesByDay': _zero_sales_by_day(),
            'inProgressCount': 0,
            'readyCount': 0,
            'newCount': 0,
        })

    orders_query = Order.objects.filter(cancelled_at__isnull=True)
    if not is_platform_admin(user):
        orders_query = Order.vendor_visible(orders_query.filter(vendor=vendor))

    paid_qs = Order.vendor_visible(orders_query).filter(payment_status__in=['paid', 'released'])
    held_agg = paid_qs.filter(payment_status='paid').exclude(settlement_status='released').aggregate(
        held_sum=Sum('subtotal'), held_count=Count('id')
    )
    released_agg = paid_qs.filter(settlement_status='released').aggregate(
        released_sum=Sum('subtotal'), released_count=Count('id')
    )
    fees_agg = paid_qs.aggregate(fees_sum=Sum('fee'), total_collected=Sum('total'))

    week_cutoff = dj_timezone.now() - timedelta(days=7)
    week_qs = paid_qs.filter(created_at__gte=week_cutoff)
    # Intentional 2-decimal float formatting for read-only JSON display (all ledger math stays Decimal).
    week_total = round(float(week_qs.aggregate(total_sub=Sum('subtotal'))['total_sub'] or 0), 2)
    day_totals = {d: 0.0 for d in _ORDERED_DAY_KEYS}
    for row in week_qs.annotate(wd=ExtractWeekDay('created_at')).values('wd').annotate(day_sum=Sum('subtotal')):
        label = _WEEKDAY_LABELS.get(row['wd'])
        if label:
            day_totals[label] = round(float(row['day_sum'] or 0), 2)
    sales_by_day = [{'d': d, 'v': day_totals[d]} for d in _ORDERED_DAY_KEYS]

    stage_counts = paid_qs.aggregate(
        in_progress=Count('id', filter=~models.Q(prep_stage='collected')),
        ready=Count('id', filter=models.Q(prep_stage='ready')),
        new=Count('id', filter=models.Q(prep_stage='accepted')),
    )

    payload = {
        'held': round(float(held_agg['held_sum'] or 0), 2),
        'released': round(float(released_agg['released_sum'] or 0), 2),
        'heldCount': held_agg['held_count'] or 0,
        'releasedCount': released_agg['released_count'] or 0,
        'collected': round(float(fees_agg['total_collected'] or 0), 2),
        'fees': round(float(fees_agg['fees_sum'] or 0), 2),
        'weekTotal': week_total,
        'salesByDay': sales_by_day,
        'inProgressCount': stage_counts['in_progress'] or 0,
        'readyCount': stage_counts['ready'] or 0,
        'newCount': stage_counts['new'] or 0,
        'note': "STEW holds each payment until the student confirms collection, then releases it to you. You keep the full menu price; the 5% fee is added to the student's total."
    }

    if is_platform_admin(user):
        today_start = dj_timezone.localtime(dj_timezone.now()).replace(hour=0, minute=0, second=0, microsecond=0)
        payload.update({
            'ordersToday': Order.objects.filter(created_at__gte=today_start).count(),
            'activeVendorsCount': Vendor.objects.filter(active=True).count(),
            'pendingVendorsCount': Vendor.objects.filter(active=False).count(),
            'openDisputesCount': SupportCase.objects.count(),
            'highPriorityDisputesCount': SupportCase.objects.filter(priority='high').count(),
        })

    return Response(payload)


# ============================================================================
# MEETUP & HANDOVER ESCROW CONFIRMATION
# ============================================================================

class EscrowReleaseError(ValidationError):
    """Raised when escrow release is attempted on an unpaid, cancelled, or already-released order."""


def _validate_escrow_releasable(order_obj) -> None:
    if order_obj.cancelled_at or order_obj.payment_status == 'cancelled':
        raise EscrowReleaseError('This order was cancelled.')
    if order_obj.collected_at or order_obj.payment_status == 'released' or order_obj.settlement_status == 'released':
        raise EscrowReleaseError('Escrow for this order has already been released.')
    if order_obj.payment_status != 'paid':
        raise EscrowReleaseError('This order was never paid for.')


def _release_escrow(order, collected_via: str, actor_email: str) -> None:
    """Marks an order as collected and releases its escrow payment to the vendor.

    Raises EscrowReleaseError (ValidationError -> HTTP 400) if the order is
    not in an unreleased, non-cancelled 'paid' state.
    """
    _validate_escrow_releasable(order)
    now = dj_timezone.now()
    now_ms = int(now.timestamp() * 1000)
    with transaction.atomic():
        locked = Order.objects.select_for_update().get(pk=order.pk)
        _validate_escrow_releasable(locked)
        prep_at = dict(locked.prep_at or {})
        prep_at['collected'] = now_ms
        locked.collected_at = now
        locked.collected_via = collected_via
        locked.prep_stage = 'collected'
        locked.prep_at = prep_at
        locked.settlement_status = 'released'
        locked.settlement_released_at = now
        locked.settlement_net = locked.subtotal
        locked.payment_status = 'released'
        locked.handoff_code = ''
        locked.save(update_fields=[
            'collected_at', 'collected_via', 'prep_stage', 'prep_at',
            'settlement_status', 'settlement_released_at', 'settlement_net',
            'payment_status', 'handoff_code',
        ])
        # Keep caller's in-memory instance synchronized for serialization
        order.collected_at = locked.collected_at
        order.collected_via = locked.collected_via
        order.prep_stage = locked.prep_stage
        order.prep_at = locked.prep_at
        order.settlement_status = locked.settlement_status
        order.settlement_released_at = locked.settlement_released_at
        order.settlement_net = locked.settlement_net
        order.payment_status = locked.payment_status
        order.handoff_code = locked.handoff_code
        audit_action = 'collection_confirmed' if collected_via == 'student_confirmed' else 'handoff_code_verified'
        record_audit(actor_email, audit_action, 'order', locked.id, {'collectedVia': collected_via})


@api_view(['POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def propose_meetup_view(request, pk):
    """Proposes a safe meeting spot for order collection."""
    if not check_rate_limit(f"meetup_{request.user.id}", limit=20, window_seconds=60):
        return Response({'message': 'Too many meetup requests. Please wait a moment.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)
    place = escape(str(request.data.get('place', '')).strip()[:200])
    if len(place) < 3:
        return Response({'message': 'Please provide a valid meeting point.'}, status=status.HTTP_400_BAD_REQUEST)
    note = escape(str(request.data.get('note', '')).strip()[:300])

    with transaction.atomic():
        try:
            order = Order.objects.select_for_update().get(id=pk)
        except Order.DoesNotExist:
            return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)

        if not _is_order_participant(request.user, order):
            return Response({'message': 'Permission denied.'}, status=status.HTTP_403_FORBIDDEN)
        if _hidden_from_vendor(request.user, order):
            return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)
        terminal = _terminal_order_response(order)
        if terminal:
            return terminal
        if order.payment_status not in ('paid', 'released'):
            return Response({'message': 'Payment must be confirmed before proposing a meetup.'}, status=status.HTTP_400_BAD_REQUEST)

        # Determine proposedBy from actual user identity — never trust client input for role
        _user = request.user
        proposed_by = 'vendor' if _is_order_vendor(_user, order) else 'student'

        order.meetup = {
            'place': place,
            'note': note,
            'proposedBy': proposed_by,
            'proposedAt': int(dj_timezone.now().timestamp() * 1000),
            'confirmedBy': [proposed_by],
            'agreed': False
        }
        order.save(update_fields=['meetup'])
    return Response(OrderSerializer(order, context={'request': request}).data)


@api_view(['POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def confirm_meetup_view(request, pk):
    """Confirms the proposed meeting point."""
    with transaction.atomic():
        try:
            order = Order.objects.select_for_update().get(id=pk)
        except Order.DoesNotExist:
            return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)

        if not _is_order_participant(request.user, order):
            return Response({'message': 'Permission denied.'}, status=status.HTTP_403_FORBIDDEN)
        if _hidden_from_vendor(request.user, order):
            return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)
        terminal = _terminal_order_response(order)
        if terminal:
            return terminal
        if order.payment_status not in ('paid', 'released'):
            return Response({'message': 'Payment must be confirmed before confirming a meetup.'}, status=status.HTTP_400_BAD_REQUEST)

        if not order.meetup or not order.meetup.get('place'):
            return Response({'message': 'Nobody has proposed a meeting point yet'}, status=status.HTTP_400_BAD_REQUEST)

        who = 'vendor' if _is_order_vendor(request.user, order) else 'student'
        meetup = dict(order.meetup)
        confirmed_by = list(set((meetup.get('confirmedBy') or []) + [who]))
        agreed = 'student' in confirmed_by and 'vendor' in confirmed_by

        meetup['confirmedBy'] = confirmed_by
        meetup['agreed'] = agreed
        meetup['agreedAt'] = int(dj_timezone.now().timestamp() * 1000) if agreed else None
        order.meetup = meetup
        order.save(update_fields=['meetup'])
    return Response(OrderSerializer(order, context={'request': request}).data)


@api_view(['POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def decline_meetup_view(request, pk):
    """Declines current meeting spot so another can be chosen."""
    with transaction.atomic():
        try:
            order = Order.objects.select_for_update().get(id=pk)
        except Order.DoesNotExist:
            return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)

        if not _is_order_participant(request.user, order):
            return Response({'message': 'Permission denied.'}, status=status.HTTP_403_FORBIDDEN)
        if _hidden_from_vendor(request.user, order):
            return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)
        terminal = _terminal_order_response(order)
        if terminal:
            return terminal
        if order.payment_status not in ('paid', 'released'):
            return Response({'message': 'Payment must be confirmed before updating a meetup.'}, status=status.HTTP_400_BAD_REQUEST)

        order.meetup = None
        order.save(update_fields=['meetup'])
    return Response(OrderSerializer(order, context={'request': request}).data)


@api_view(['POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def send_order_message_view(request, pk):
    """Sends a sanitized message between student and chef."""
    if not check_rate_limit(f"order_msg_{request.user.id}", limit=30, window_seconds=60):
        return Response({'message': 'Too many messages sent. Please slow down.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)
    text = escape(str(request.data.get('text', '')).strip()[:500])
    if not text:
        return Response({'message': 'Type a message first'}, status=status.HTTP_400_BAD_REQUEST)

    with transaction.atomic():
        try:
            order = Order.objects.select_for_update().get(id=pk)
        except Order.DoesNotExist:
            return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)

        if not _is_order_participant(request.user, order):
            return Response({'message': 'Permission denied.'}, status=status.HTTP_403_FORBIDDEN)
        if _hidden_from_vendor(request.user, order):
            return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)
        terminal = _terminal_order_response(order)
        if terminal:
            return terminal
        if order.payment_status not in ('paid', 'released'):
            return Response({'message': 'Payment must be confirmed before messaging on an order.'}, status=status.HTTP_400_BAD_REQUEST)

        # Determine sender role from actual authenticated identity — never trust client input
        _sender = request.user
        from_role = 'vendor' if _is_order_vendor(_sender, order) else 'student'

        messages = list(order.messages or [])
        if len(messages) >= 100:
            return Response({'message': 'Message limit reached for this order.'}, status=status.HTTP_400_BAD_REQUEST)
        messages.append({
            'from': from_role,
            'text': text,
            'at': int(dj_timezone.now().timestamp() * 1000)
        })
        order.messages = messages
        order.save(update_fields=['messages'])
    from api.security import mask_phone_numbers
    _, phone_masked = mask_phone_numbers(text)
    payload = OrderSerializer(order, context={'request': request}).data
    payload['phoneMasked'] = phone_masked
    return Response(payload)


@api_view(['POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsVendorUser])
def set_prep_stage_view(request, pk):
    """Chef updates preparation stage for batch cooking."""
    stage = request.data.get('stage')
    # Never allow 'collected' via set_prep_stage — collection requires student confirmation or handover code.
    # Stepping back to an earlier stage in valid_stages is intentional so chefs can correct mistakes; every tap is timestamped in prep_at.
    valid_stages = ['accepted', 'shopping', 'cooking', 'packing', 'ready']
    if stage not in valid_stages:
        return Response({'message': 'Invalid preparation stage'}, status=status.HTTP_400_BAD_REQUEST)

    with transaction.atomic():
        try:
            order = Order.objects.select_for_update().get(id=pk)
        except Order.DoesNotExist:
            return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)

        if not _is_order_vendor_or_admin(request.user, order):
            return Response({'message': 'Permission denied.'}, status=status.HTTP_403_FORBIDDEN)
        if not is_platform_admin(request.user) and not order.is_vendor_visible:
            return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)
        blocked = _inactive_vendor_response(request.user, order.vendor)
        if blocked:
            return blocked
        terminal = _terminal_order_response(order)
        if terminal:
            return terminal
        if order.payment_status not in ('paid', 'released'):
            return Response(
                {'message': 'Cannot advance preparation for an unpaid or refunded order.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        prep_at = dict(order.prep_at or {})
        now_ms = int(dj_timezone.now().timestamp() * 1000)
        prep_at[stage] = now_ms

        order.prep_stage = stage
        order.prep_at = prep_at
        order.save(update_fields=['prep_stage', 'prep_at'])
        if stage == 'ready' and order.customer_id:
            send_push(
                [order.customer_id],
                'Your food is ready',
                f"Order {order.id} from {order.vendor_name} is ready. Meet the chef and show your pickup code.",
                url=f'/app/orders/{order.id}',
                tag=f'order-{order.id}',
            )
    return Response(OrderSerializer(order, context={'request': request}).data)


@api_view(['POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def mark_collected_view(request, pk):
    """
    Student confirms collection of the food.
    This triggers release of escrow payment to the chef.
    Only the customer who placed the order may confirm collection.
    """
    _collector = request.user
    with transaction.atomic():
        try:
            order = Order.objects.select_for_update().get(id=pk)
        except Order.DoesNotExist:
            return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)

        # IDOR protection: only the order's customer (or admin) may confirm collection
        if not _is_order_owner(_collector, order) and not is_platform_admin(_collector):
            return Response({'message': 'Permission denied.'}, status=status.HTTP_403_FORBIDDEN)

        if order.cancelled_at:
            return Response({'message': 'This order was cancelled'}, status=status.HTTP_400_BAD_REQUEST)
        if order.collected_at or order.payment_status == 'released' or order.settlement_status == 'released':
            return Response({'message': 'This order has already been collected and released.'}, status=status.HTTP_400_BAD_REQUEST)
        if order.payment_status != 'paid':
            return Response({'message': 'This order was never paid for'}, status=status.HTTP_400_BAD_REQUEST)

        try:
            _release_escrow(order, 'student_confirmed', _collector.email)
        except EscrowReleaseError as exc:
            msg = str(exc.detail[0] if isinstance(exc.detail, list) else exc.detail)
            return Response({'message': msg}, status=status.HTTP_400_BAD_REQUEST)
    return Response(OrderSerializer(order, context={'request': request}).data)


@api_view(['POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsVendorUser])
def complete_by_code_view(request, pk):
    """
    Chef verifies student's 6-digit handover code at collection.
    Constant-time comparison ensures no timing-attack leakage.
    Releases escrow funds.
    """
    with transaction.atomic():
        try:
            order = Order.objects.select_for_update().get(id=pk)
        except Order.DoesNotExist:
            return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)

        if not _is_order_vendor_or_admin(request.user, order):
            return Response({'message': 'Permission denied.'}, status=status.HTTP_403_FORBIDDEN)
        if not is_platform_admin(request.user) and not order.is_vendor_visible:
            return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)
        blocked = _inactive_vendor_response(request.user, order.vendor)
        if blocked:
            return blocked

        if order.cancelled_at:
            return Response({'message': 'This order was cancelled'}, status=status.HTTP_400_BAD_REQUEST)

        if order.collected_at or order.payment_status == 'released' or order.settlement_status == 'released':
            return Response({'message': 'This order has already been collected and released.'}, status=status.HTTP_400_BAD_REQUEST)

        if order.payment_status != 'paid':
            return Response({'message': 'This order was never paid for'}, status=status.HTTP_400_BAD_REQUEST)

        if order.created_at and (dj_timezone.now() - order.created_at) > timedelta(days=14):
            return Response(
                {'message': 'This handover code has expired. Please contact support to resolve this order.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        if not check_rate_limit(f"handoff_try_{order.id}", limit=5, window_seconds=600):
            old_code = str(order.handoff_code or '').strip()
            new_code = generate_6digit_code()
            while new_code == old_code:
                new_code = generate_6digit_code()
            order.handoff_code = new_code
            order.save(update_fields=['handoff_code'])
            return Response({'message': 'Too many failed handover code attempts. Please wait 10 minutes.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)

        code = str(request.data.get('code', '')).strip()
        if not code or not order.handoff_code or not secrets.compare_digest(code, str(order.handoff_code).strip()):
            return Response({'message': 'That code does not match this order'}, status=status.HTTP_400_BAD_REQUEST)

        try:
            _release_escrow(order, 'handoff_code', request.user.email)
        except EscrowReleaseError as exc:
            msg = str(exc.detail[0] if isinstance(exc.detail, list) else exc.detail)
            return Response({'message': msg}, status=status.HTTP_400_BAD_REQUEST)
    return Response(OrderSerializer(order, context={'request': request}).data)


@api_view(['POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsVendorUser])
def collection_nudge_view(request, pk):
    """Chef nudges student to confirm collection."""
    with transaction.atomic():
        try:
            order = Order.objects.select_for_update().get(id=pk)
        except Order.DoesNotExist:
            return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)

        if not _is_order_vendor_or_admin(request.user, order):
            return Response({'message': 'Permission denied.'}, status=status.HTTP_403_FORBIDDEN)
        if not is_platform_admin(request.user) and not order.is_vendor_visible:
            return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)
        blocked = _inactive_vendor_response(request.user, order.vendor)
        if blocked:
            return blocked
        terminal = _terminal_order_response(order)
        if terminal:
            return terminal
        if order.payment_status not in ('paid', 'released'):
            return Response({'message': 'Cannot nudge collection for an unpaid order.'}, status=status.HTTP_400_BAD_REQUEST)

        order.collection_nudged_at = dj_timezone.now()
        order.save(update_fields=['collection_nudged_at'])
    return Response(OrderSerializer(order, context={'request': request}).data)


# ============================================================================
# REVIEWS & MODERATION
# ============================================================================

def _recompute_vendor_rating(vendor):
    """Recalculates vendor rating and review count from all non-hidden customer reviews."""
    if not vendor:
        return
    with transaction.atomic():
        locked_vendor = Vendor.objects.select_for_update().filter(pk=vendor.pk).first()
        if not locked_vendor:
            return
        agg = Review.objects.filter(vendor=locked_vendor).exclude(moderation_status='hidden').aggregate(
            avg=Avg('rating'), count=Count('id')
        )
        count = agg['count'] or 0
        if count > 0:
            locked_vendor.rating = round(agg['avg'], 1)
            locked_vendor.reviews = count
        else:
            locked_vendor.rating = 0.0
            locked_vendor.reviews = 0
        locked_vendor.save(update_fields=['rating', 'reviews'])
        vendor.rating = locked_vendor.rating
        vendor.reviews = locked_vendor.reviews


@api_view(['GET'])
@permission_classes([AllowAny])
def vendor_reviews_view(request, vendorId):
    """Lists moderated reviews for a vendor."""
    wants_hidden = request.query_params.get('includeHidden') == 'true'
    allow_hidden = False
    if wants_hidden:
        try:
            auth_res = JWTAuthentication().authenticate(request)
            if auth_res and is_platform_admin(auth_res[0]):
                allow_hidden = True
        except Exception:
            allow_hidden = False
    qs = Review.objects.filter(vendor__id=vendorId)
    if not allow_hidden:
        qs = qs.exclude(moderation_status='hidden')
    return _paginated_response(request, qs, ReviewSerializer, context={'show_unmoderated_photos': allow_hidden})


@api_view(['POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def create_review_view(request):
    """Customer submits a review for a completed order."""
    if not check_rate_limit(f"review_{request.user.id}", limit=10, window_seconds=60):
        return Response({'message': 'Too many review submissions. Please wait a moment.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)
    order_id = request.data.get('orderId')
    _reviewer = request.user
    try:
        rating = _safe_int(request.data.get('rating', 5), 1, 5, 'rating', default=5)
    except ValidationError:
        return Response({'errors': {'rating': 'Rating must be a whole number from 1 to 5 stars.'}}, status=status.HTTP_400_BAD_REQUEST)
    raw_tags = request.data.get('tags', [])
    tags = [escape(str(t).strip())[:40] for t in raw_tags[:8] if str(t).strip()] if isinstance(raw_tags, list) else []
    text = escape(str(request.data.get('text', '') or '').strip())[:1000]
    try:
        photo = _sanitize_media_url(request.data.get('photo'), max_len=600000)
    except ValidationError as e:
        return Response({'errors': {'photo': str(e.detail[0] if isinstance(e.detail, list) else e.detail)}}, status=status.HTTP_400_BAD_REQUEST)

    with transaction.atomic():
        try:
            order = Order.objects.select_for_update().get(id=order_id)
        except Order.DoesNotExist:
            return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)

        # Only the customer who placed this order may review it
        if not _is_order_owner(_reviewer, order):
            return Response({'message': 'You can only review your own orders.'}, status=status.HTTP_403_FORBIDDEN)

        # Order must be collected to review
        if not order.collected_at and order.prep_stage != 'collected':
            return Response({'message': 'You can only review an order you have collected'}, status=status.HTTP_400_BAD_REQUEST)

        if Review.objects.filter(order_id=order_id).exists():
            return Response({'message': 'You have already reviewed this order'}, status=status.HTTP_400_BAD_REQUEST)

        if not order.vendor:
            return Response({'message': 'This kitchen is no longer on STEW, so it cannot be reviewed.'}, status=status.HTTP_400_BAD_REQUEST)

        review = Review.objects.create(
            order_id=order_id,
            vendor=order.vendor,
            vendor_name=order.vendor_name,
            customer=_reviewer,
            rating=rating,
            tags=tags,
            text=text,
            photo=photo,
            moderation_status='pending'
        )
        _recompute_vendor_rating(order.vendor)
        record_audit(_reviewer.email, 'review_submitted', 'review', order_id, {'rating': rating})
    return Response(ReviewSerializer(review).data, status=status.HTTP_201_CREATED)


@api_view(['GET'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAdminUser])
def moderation_queue_view(request):
    """Admin endpoint for pending reviews."""
    return _paginated_response(request, Review.objects.filter(moderation_status='pending'), ReviewSerializer,
                               context={'show_unmoderated_photos': True})


@api_view(['POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAdminUser])
def moderate_review_view(request, orderId):
    """Admin approves or hides a review."""
    VALID_DECISIONS = {'visible', 'hidden', 'pending'}
    decision = request.data.get('decision', 'visible')
    if decision not in VALID_DECISIONS:
        return Response(
            {'message': f'Invalid decision. Must be one of: {", ".join(sorted(VALID_DECISIONS))}.'},
            status=status.HTTP_400_BAD_REQUEST
        )
    reason = escape(str(request.data.get('reason', '')).strip()[:500])

    with transaction.atomic():
        try:
            review = Review.objects.select_for_update().get(order_id=orderId)
        except Review.DoesNotExist:
            return Response({'message': 'Review not found'}, status=status.HTTP_404_NOT_FOUND)

        review.moderation_status = decision
        review.moderation_reason = reason
        review.moderated_at = dj_timezone.now()
        review.save()

        _recompute_vendor_rating(review.vendor)

        record_audit(request.user.email, f"review_{decision}", 'review', orderId)
    return Response(ReviewSerializer(review).data)


# ============================================================================
# COMPLIANCE (FDA PERMIT)
# ============================================================================

@api_view(['GET', 'POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsVendorUser])
def vendor_compliance_view(request):
    """Retrieves or uploads vendor food safety compliance permit."""
    user = request.user
    if request.method == 'GET':
        comp = Compliance.objects.filter(vendor_id=user.email).first()
        return Response(ComplianceSerializer(comp).data if comp else None)

    data = request.data
    number = escape(str(data.get('number', '')).strip())
    perm_type = escape(str(data.get('type', 'FDA food hygiene permit')))
    issued_at = escape(str(data.get('issuedAt', '')))
    expires_at = escape(str(data.get('expiresAt', '')))

    comp, _ = Compliance.objects.update_or_create(
        vendor_id=user.email,
        defaults={
            'vendor_name': user.kitchen_name or user.full_name,
            'type': perm_type,
            'number': number,
            'issued_at': issued_at,
            'expires_at': expires_at,
        }
    )
    record_audit(user.email, 'compliance_submitted', 'compliance', comp.vendor_id)
    return Response(ComplianceSerializer(comp).data)


@api_view(['GET'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAdminUser])
def admin_compliance_view(request):
    """Admin inspects all vendor food hygiene permits."""
    return _paginated_response(request, Compliance.objects.all(), ComplianceSerializer)


# ============================================================================
# PAYOUT BATCHES
# ============================================================================

@api_view(['GET', 'POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAdminUser])
def payout_batches_view(request):
    """Admin view for aggregate vendor payout batches."""
    if request.method == 'GET':
        return _paginated_response(request, PayoutBatch.objects.all().order_by('-created_at'), PayoutBatchSerializer)

    # POST: Create a new payout batch under row lock so concurrent calls cannot double-settle
    batch_id = _unique_id(PayoutBatch, 'PAY')
    now = dj_timezone.now()

    with transaction.atomic():
        locked_ids = list(
            Order.vendor_visible(Order.objects.select_for_update())
            .filter(
                settlement_status='released',
                payout_batch_id__isnull=True,
                cancelled_at__isnull=True,
                vendor_id__in=Vendor.objects.filter(active=True).values('id'),
            )
            .order_by('id')
            .values_list('id', flat=True)
        )
        if not locked_ids:
            return Response({'message': 'Nothing to settle yet — no released orders waiting.'}, status=status.HTTP_400_BAD_REQUEST)

        released_orders = Order.objects.filter(id__in=locked_ids)
        agg = released_orders.aggregate(
            total_amount=Sum('subtotal'),
            period_start=Min('collected_at'),
            period_end=Max('collected_at'),
            order_count=Count('id'),
        )
        batch_amount = Decimal(str(agg['total_amount'] or '0.00')).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)
        expected = request.data.get('expectedTotal')
        if expected is not None and expected != '':
            try:
                expected_amount = Decimal(str(expected)).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)
            except Exception:
                return Response({'message': 'expectedTotal must be a number.'}, status=status.HTTP_400_BAD_REQUEST)
            if expected_amount != batch_amount:
                return Response(
                    {'code': 'payout_changed', 'message': f'The amount owed changed to GH\u20b5 {batch_amount:.2f} since you opened the list. Review it again before paying.',
                     'currentTotal': float(batch_amount)},
                    status=status.HTTP_409_CONFLICT,
                )
        batch = PayoutBatch.objects.create(
            id=batch_id,
            amount=batch_amount,
            currency='GHS',
            status='paid',
            order_count=agg['order_count'] or 0,
            period_start=agg['period_start'] or now,
            period_end=agg['period_end'] or now,
            provider='paystack',
            provider_reference=f"TRF-{secrets.token_hex(4).upper()}",
            paid_at=now
        )
        released_orders.update(payout_batch_id=batch.id)
        record_audit(request.user.email, 'payout_batch_created', 'payout_batch', batch.id, {'amount': float(batch.amount)})

    return Response(PayoutBatchSerializer(batch).data, status=status.HTTP_201_CREATED)


@api_view(['GET'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAdminUser])
def admin_payout_preview_view(request):
    """Who is owed what: per-kitchen amounts and payout MoMo numbers for orders released but not yet batched,
    or (?batch=PAY-xxxx) for the orders inside an existing batch. Admin only; every view is audited."""
    batch = str(request.query_params.get('batch') or '').strip()[:64]
    qs = Order.objects.filter(settlement_status='released', cancelled_at__isnull=True)
    if batch:
        qs = qs.filter(payout_batch_id=batch)
    else:
        qs = Order.vendor_visible(qs).filter(
            payout_batch_id__isnull=True, vendor_id__in=Vendor.objects.filter(active=True).values('id'),
        )
    grouped = list(qs.values('vendor_id').annotate(amount=Sum('subtotal'), orders=Count('id')).order_by('vendor_id'))
    vendors = {v.id: v for v in Vendor.objects.select_related('user').filter(id__in=[g['vendor_id'] for g in grouped if g['vendor_id']])}
    rows, total = [], Decimal('0.00')
    for g in grouped:
        v = vendors.get(g['vendor_id'])
        amount = Decimal(str(g['amount'] or '0')).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)
        total += amount
        rows.append({
            'vendorId': g['vendor_id'], 'kitchen': v.name if v else 'Deleted kitchen',
            'payoutNumber': (v.user.payout if v and v.user_id else '') or '', 'orders': g['orders'], 'amount': float(amount),
        })
    record_audit(request.user.email, 'payout_preview_viewed', 'payout_batch', batch or 'unbatched', {'kitchens': len(rows)})
    return Response({'batch': batch or None, 'rows': rows, 'total': float(total)})


# ============================================================================
# SUPPORT CASES
# ============================================================================

@api_view(['GET', 'POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def support_cases_view(request):
    """Customer or Admin support tickets."""
    user = request.user
    if request.method == 'GET':
        cases = SupportCase.objects.all().order_by('-created_at') if is_platform_admin(user) else SupportCase.objects.filter(user=user).order_by('-created_at')
        return _paginated_response(request, cases, SupportCaseSerializer)

    data = request.data
    if not check_rate_limit(f"support_{user.id}", limit=10, window_seconds=3600):
        return Response({'message': 'You have opened several cases recently. Please wait before opening another.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)
    case_code = _unique_id(SupportCase, 'CASE')
    case_type = escape(str(data.get('type', 'missing')))[:32]
    priority = 'high' if case_type == 'safety' else 'normal'
    raw_order_id = str(data.get('order') or data.get('orderId') or '').strip()[:64]
    raw_vendor = str(data.get('vendor') or '').strip()
    if raw_order_id:
        order_obj = Order.objects.select_related('vendor', 'customer').filter(id=raw_order_id).first()
        if not order_obj:
            return Response({'message': 'Order not found.'}, status=status.HTTP_404_NOT_FOUND)
        # A student may only attach orders they are part of — no probing other orders
        if not _is_order_participant(user, order_obj):
            return Response({'message': 'You can only report your own orders.'}, status=status.HTTP_403_FORBIDDEN)
        if _hidden_from_vendor(user, order_obj):
            return Response({'message': 'Order not found.'}, status=status.HTTP_404_NOT_FOUND)
        if order_obj.payment_status in ('refunded', 'refund_pending', 'cancelled'):
            return Response({'message': 'This order has already been refunded or cancelled.'}, status=status.HTTP_400_BAD_REQUEST)
        if SupportCase.objects.filter(user=user, order=escape(raw_order_id)).exists():
            return Response({'message': 'An open support case already exists for this order.'}, status=status.HTTP_400_BAD_REQUEST)
        if not raw_vendor:
            raw_vendor = order_obj.vendor_name
    raw_note = str(data.get('note') or data.get('description') or '').strip()[:1000]

    case = SupportCase.objects.create(
        code=case_code,
        user=user,
        type=case_type,
        order=escape(raw_order_id),
        vendor=escape(raw_vendor[:150]),
        priority=priority,
        note=escape(raw_note)
    )
    return Response(SupportCaseSerializer(case).data, status=status.HTTP_201_CREATED)


@api_view(['POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAdminUser])
def support_case_resolve_view(request, code):
    """Admin endpoint to resolve/close a support case (refund or dismiss)."""
    action = str(request.data.get('action') or 'dismiss').lower()
    if action not in ('refund', 'dismiss'):
        return Response({'message': 'Invalid resolution action.'}, status=status.HTTP_400_BAD_REQUEST)

    with transaction.atomic():
        now = dj_timezone.now()
        try:
            case = SupportCase.objects.select_for_update().get(code=code)
        except SupportCase.DoesNotExist:
            return Response({'message': 'Support case not found.'}, status=status.HTTP_404_NOT_FOUND)

        order = None
        refund_order_id = None
        refund_amount = Decimal('0.00')
        if action == 'refund' and case.order:
            order = Order.objects.select_for_update().filter(id=case.order).first()
            if order and order.payout_batch_id:
                return Response(
                    {'message': 'This order is already in a payout batch and requires manual finance settlement adjustment.'},
                    status=status.HTTP_409_CONFLICT,
                )
            if order and not order.cancelled_at:
                was_uncollected = not order.collected_at and order.prep_stage != 'collected'
                order.cancelled_at = now
                was_paid = order.payment_status in ('paid', 'released')
                if was_paid:
                    if getattr(settings, 'PAYSTACK_SECRET_KEY', '') and order.payment_reference:
                        order.payment_status = 'refund_pending'
                        refund_order_id = order.id
                    elif order.settlement_status == 'released':
                        order.payment_status = 'refund_pending'
                    else:
                        order.payment_status = 'refunded'
                else:
                    order.payment_status = 'cancelled'
                order.save(update_fields=['cancelled_at', 'payment_status'])
                if was_uncollected:
                    _restore_order_stock(order)
                if was_paid:
                    refund_amount = Decimal(str(order.total)).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)
                record_audit(request.user.email, 'case_refund_order_cancelled', 'order', order.id, {'case': case.code})
            elif order and order.payment_status in ('paid', 'released', 'refunded', 'refund_pending'):
                refund_amount = Decimal(str(order.total)).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)
                if order.payment_status in ('paid', 'released', 'refund_pending') and getattr(settings, 'PAYSTACK_SECRET_KEY', '') and order.payment_reference:
                    refund_order_id = order.id
        elif case.order:
            order = Order.objects.filter(id=case.order).only('email', 'vendor_name', 'customer_id').first()

        customer_email = (case.user.email if case.user_id and case.user else (order.email if order else '')) or ''
        customer_id = str(case.user_id) if case.user_id else (str(order.customer_id) if order and order.customer_id else None)
        vendor_name = case.vendor or (order.vendor_name if order else '') or ''
        refund_str = f'{refund_amount:.2f}'
        snapshot = {
            'code': case.code,
            'caseCode': case.code,
            'order': case.order or '',
            'orderId': case.order or '',
            'customer': customer_email,
            'customerId': customer_id,
            'vendor': vendor_name,
            'type': case.type or '',
            'priority': case.priority or '',
            'description': case.note or '',
            'note': case.note or '',
            'decision': action,
            'action': action,
            'refundAmount': refund_str,
            'refund_amount': refund_str,
            'actor': request.user.email,
            'timestamp': now.isoformat(),
        }
        # Persist the full snapshot directly inside the atomic block before deleting the case row.
        AuditEntry.objects.create(
            id=f"AUD-{int(now.timestamp() * 1000)}-{secrets.token_hex(4)}",
            actor=str(request.user.email)[:150],
            action=f'case_{action}'[:100],
            entity_type='support_case',
            entity_id=str(case.code)[:64],
            extra=snapshot,
        )
        case.delete()
    if refund_order_id:
        initiate_refund(refund_order_id, reason='support_case', actor_email=request.user.email)
    return Response({'ok': True, 'code': code, 'action': action})


# ============================================================================
# ADMIN MANAGEMENT ENDPOINTS
# ============================================================================

@api_view(['GET'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAdminUser])
def admin_vendors_view(request):
    """Admin list of all kitchens (both active and inactive)."""
    return _paginated_response(request, Vendor.objects.all().order_by('-created_at'), VendorSerializer)


@api_view(['PATCH'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAdminUser])
def admin_vendor_detail_view(request, pk):
    """Admin toggle of a vendor's active or open status."""
    try:
        vendor = Vendor.objects.get(pk=pk)
    except Vendor.DoesNotExist:
        return Response({'message': 'Vendor not found.'}, status=status.HTTP_404_NOT_FOUND)

    data = request.data
    if _has_forbidden_id_field(data) or _has_forbidden_id_field(getattr(request, 'FILES', {})):
        return Response(
            {'message': 'STEW does not collect or accept student IDs or identity documents.'},
            status=status.HTTP_400_BAD_REQUEST,
        )
    was_inactive = not vendor.active
    new_active = bool(data['active']) if 'active' in data else vendor.active
    audit_extra = {}
    if was_inactive and new_active:
        method = str(data.get('verificationMethod') or '').strip()
        if method not in _VALID_VERIFICATION_METHODS:
            return Response(
                {'message': 'verificationMethod must be one of: in_person, video_call, vouched.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        audit_extra['verificationMethod'] = method
        note = str(data.get('verificationNote') or '').strip()[:500]
        if note:
            audit_extra['verificationNote'] = note
    if 'active' in data:
        vendor.active = new_active
    if 'open' in data:
        vendor.open = bool(data['open'])
    elif was_inactive and vendor.active:
        vendor.open = True
    vendor.save()
    record_audit(request.user.email, 'admin_vendor_updated', 'vendor', vendor.id, {'active': vendor.active, 'open': vendor.open, **audit_extra})
    return Response(VendorSerializer(vendor).data)


@api_view(['GET'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAdminUser])
def admin_users_view(request):
    """Admin list of all student accounts."""
    return _paginated_response(request, User.objects.all().order_by('-created_at'), AdminUserSerializer)


@api_view(['PATCH'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAdminUser])
def admin_user_detail_view(request, pk):
    """Admin toggle of a user's active status."""
    try:
        target = User.objects.get(pk=pk)
    except User.DoesNotExist:
        return Response({'message': 'User not found.'}, status=status.HTTP_404_NOT_FOUND)

    if is_platform_admin(target):
        return Response({'message': 'Admin accounts cannot be suspended from the dashboard.'}, status=status.HTTP_400_BAD_REQUEST)

    if 'active' in request.data:
        target.is_active = bool(request.data['active'])
        update_fields = ['is_active']
        if not target.is_active:
            target.verification_code_hash = ''
            target.verification_code_expires = None
            target.login_code_hash = ''
            target.login_code_expires = None
            target.reset_code_hash = ''
            target.reset_code_expires = None
            update_fields.extend([
                'verification_code_hash', 'verification_code_expires',
                'login_code_hash', 'login_code_expires',
                'reset_code_hash', 'reset_code_expires',
            ])
        target.save(update_fields=update_fields)
        if not target.is_active:
            Vendor.objects.filter(user=target).update(open=False)  # students must not order from a suspended chef
        record_audit(request.user.email, 'admin_user_status', 'user', target.id, {'active': target.is_active})

    return Response(AdminUserSerializer(target).data)


@api_view(['GET'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAdminUser])
def admin_audit_view(request):
    """Admin read-only audit log feed."""
    return _paginated_response(request, AuditEntry.objects.all().order_by('-at'), AuditEntrySerializer)


# ============================================================================
# PUSH NOTIFICATIONS & ANALYTICS
# ============================================================================

@api_view(['POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def subscribe_push_view(request):
    """Subscribes student device to push notifications without allowing cross-user endpoint hijacking."""
    if not check_rate_limit(f"push_sub_{request.user.id}", limit=15, window_seconds=60):
        return Response({'message': 'Too many subscription requests. Please wait.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)
    endpoint = str(request.data.get('endpoint') or '').strip()[:500]
    if not endpoint or not endpoint.startswith('https://'):
        return Response({'message': 'Push subscription endpoint must use https://'}, status=status.HTTP_400_BAD_REQUEST)
    if not is_allowed_push_endpoint(endpoint):
        return Response({'message': 'This browser push service is not supported.'}, status=status.HTTP_400_BAD_REQUEST)
    keys = request.data.get('keys', {})
    if not isinstance(keys, dict):
        return Response({'message': 'Push subscription keys must be an object.'}, status=status.HTTP_400_BAD_REQUEST)
    with transaction.atomic():
        existing = PushSubscription.objects.select_for_update().filter(endpoint=endpoint).first()
        if not existing and PushSubscription.objects.filter(user=request.user).count() >= 5:
            return Response({'message': 'Too many devices. Turn notifications off on one before adding another.'}, status=status.HTTP_400_BAD_REQUEST)
        if existing and str(existing.user_id) != str(request.user.id):
            return Response(
                {'message': 'Push endpoint is already registered to another account.'},
                status=status.HTTP_409_CONFLICT,
            )
        if existing:
            existing.keys = keys
            existing.save(update_fields=['keys'])
        else:
            PushSubscription.objects.create(endpoint=endpoint, user=request.user, keys=keys)
    return Response({'ok': True}, status=status.HTTP_201_CREATED)


@api_view(['POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def unsubscribe_push_view(request):
    """Unsubscribes student device from push notifications."""
    endpoint = str(request.data.get('endpoint') or '').strip()[:500]
    if endpoint:
        PushSubscription.objects.filter(endpoint=endpoint, user=request.user).delete()
    return Response({'ok': True})


@api_view(['GET', 'POST', 'DELETE'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsStudentUser])
def dish_alert_view(request):
    """GET: is this student waiting for a 'food is up' alert. POST: ask for one. DELETE: cancel it."""
    if request.method == 'POST':
        if not check_rate_limit(f"dish_alert_{request.user.id}", limit=10, window_seconds=60):
            return Response({'message': 'Too many requests. Please wait.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)
        DishAlert.objects.get_or_create(user=request.user)
    elif request.method == 'DELETE':
        DishAlert.objects.filter(user=request.user).delete()
    return Response({'waiting': DishAlert.objects.filter(user=request.user).exists()})


@api_view(['GET'])
@permission_classes([AllowAny])
def push_config_view(request):
    """Public VAPID key for browser subscriptions; enabled is false until the server keys are set."""
    enabled = push_enabled()
    return Response({'enabled': enabled, 'publicKey': settings.VAPID_PUBLIC_KEY if enabled else ''})


@api_view(['POST'])
@permission_classes([AllowAny])
def analytics_event_view(request):
    """Anonymous event tracking endpoint."""
    # Rate-limit by IP to prevent DB flooding from this unauthenticated endpoint
    _ip = get_client_ip(request)
    if not check_rate_limit(f"analytics_{_ip}", limit=120, window_seconds=60):
        return Response({'ok': True})  # Silent drop — don't reveal rate-limit to callers
    event = escape(str(request.data.get('event', 'unknown'))[:100])
    # Store a sanitized subset of the payload — never store raw arbitrary JSON
    safe_payload = {
        'event': event,
        'page': escape(str(request.data.get('page') or request.data.get('path') or '')[:200]),
    }
    AnalyticsEvent.objects.create(event=event, payload=safe_payload)
    return Response({'ok': True})


_CONVERSATION_VIEW_REASONS = {'safety', 'fraud', 'dispute', 'security', 'other'}


@api_view(['GET'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAdminUser])
def admin_conversations_view(request):
    """Admin-only paginated list of orders that have chat messages."""
    qs = Order.objects.exclude(messages=[]).exclude(messages__isnull=True).order_by('-created_at')
    q = str(request.query_params.get('q') or '').strip()[:100]
    if q:
        qs = qs.filter(
            models.Q(id__icontains=q)
            | models.Q(customer_name__icontains=q)
            | models.Q(vendor_name__icontains=q)
        )
    try:
        limit = min(max(int(request.query_params.get('limit', 25)), 1), 100)
    except (TypeError, ValueError):
        limit = 25
    try:
        offset = max(int(request.query_params.get('offset', 0)), 0)
    except (TypeError, ValueError):
        offset = 0

    total = qs.count()
    rows = qs[offset:offset + limit]
    results = []
    for o in rows:
        msgs = o.messages or []
        last_at = msgs[-1].get('at') if msgs and isinstance(msgs[-1], dict) else None
        results.append({
            'orderId': o.id,
            'customerName': o.customer_name,
            'vendorName': o.vendor_name,
            'paymentStatus': o.payment_status,
            'prepStage': o.prep_stage,
            'messageCount': len(msgs),
            'lastMessageAt': last_at,
            'createdAt': int(o.created_at.timestamp() * 1000) if o.created_at else None,
        })
    return Response({
        'results': results,
        'count': total,
        'hasMore': (offset + len(results)) < total,
        'nextOffset': (offset + len(results)) if (offset + len(results)) < total else None,
    })


@api_view(['GET'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAdminUser])
def admin_conversation_messages_view(request, pk):
    """Admin-only audited view of unmasked chat messages for a single order."""
    if not check_rate_limit(f"admin_conv_view_{request.user.id}", limit=60, window_seconds=60):
        return Response({'message': 'Too many conversation lookups. Please slow down.'}, status=status.HTTP_429_TOO_MANY_REQUESTS)

    reason = str(request.query_params.get('reason') or '').strip().lower()
    if reason not in _CONVERSATION_VIEW_REASONS:
        return Response(
            {'message': 'A valid reason is required (safety, fraud, dispute, security, or other).'},
            status=status.HTTP_400_BAD_REQUEST,
        )

    try:
        order = Order.objects.get(id=pk)
    except Order.DoesNotExist:
        return Response({'message': 'Order not found'}, status=status.HTTP_404_NOT_FOUND)

    record_audit(
        request.user.email,
        'admin_conversation_viewed',
        'order',
        order.id,
        {'reason': reason},
    )
    return Response({
        'orderId': order.id,
        'customerName': order.customer_name,
        'vendorName': order.vendor_name,
        'reason': reason,
        'messages': list(order.messages or []),
    })


@api_view(['GET'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAdminUser])
def admin_failed_logins_view(request):
    """Admin-only failed login event log with filters, 24h summary, and pagination."""
    qs = FailedLoginEvent.objects.all().order_by('-created_at')
    email_q = str(request.query_params.get('email') or '').strip()[:100]
    ip_q = str(request.query_params.get('ip') or '').strip()[:64]
    reason_q = str(request.query_params.get('reason') or '').strip()[:64]
    since_hours = request.query_params.get('sinceHours')

    if email_q:
        qs = qs.filter(email_attempted__icontains=email_q)
    if ip_q:
        qs = qs.filter(ip_address__icontains=ip_q)
    if reason_q:
        qs = qs.filter(reason=reason_q)
    if since_hours is not None and str(since_hours).strip() != '':
        try:
            hrs = max(1, int(since_hours))
            qs = qs.filter(created_at__gte=dj_timezone.now() - timedelta(hours=hrs))
        except (TypeError, ValueError):
            pass

    since_24h = dj_timezone.now() - timedelta(hours=24)
    recent_24h = FailedLoginEvent.objects.filter(created_at__gte=since_24h)
    total_24h = recent_24h.count()
    unique_ips_24h = recent_24h.exclude(ip_address__isnull=True).values('ip_address').distinct().count()
    top_emails = list(
        recent_24h.exclude(email_attempted='')
        .values('email_attempted')
        .annotate(count=Count('id'))
        .order_by('-count')[:5]
    )

    try:
        limit = min(max(int(request.query_params.get('limit', 50)), 1), 100)
    except (TypeError, ValueError):
        limit = 50
    try:
        offset = max(int(request.query_params.get('offset', 0)), 0)
    except (TypeError, ValueError):
        offset = 0

    total = qs.count()
    rows = qs[offset:offset + limit]
    results = [
        {
            'id': e.id,
            'emailAttempted': e.email_attempted,
            'ipAddress': e.ip_address,
            'userAgent': e.user_agent,
            'reason': e.reason,
            'endpoint': e.endpoint,
            'createdAt': int(e.created_at.timestamp() * 1000) if e.created_at else None,
        }
        for e in rows
    ]
    return Response({
        'summary': {
            'total24h': total_24h,
            'uniqueIps24h': unique_ips_24h,
            'topTargetedEmails': [
                {'email': item['email_attempted'], 'count': item['count']}
                for item in top_emails
            ],
        },
        'results': results,
        'count': total,
        'hasMore': (offset + len(results)) < total,
        'nextOffset': (offset + len(results)) if (offset + len(results)) < total else None,
    })


@api_view(['GET'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAdminUser])
def admin_refunds_attention_view(request):
    """Admin-only list of orders with pending/failed refunds needing attention."""
    qs = Order.objects.filter(payment_status='refund_pending').order_by('-created_at')
    results = []
    for o in qs[:200]:
        meta = (o.prep_at or {}).get('_refund') or {}
        if meta.get('needsAttention') or meta.get('status') in ('failed', 'needs_attention', None, ''):
            results.append({
                'orderId': o.id,
                'customerName': o.customer_name,
                'vendorName': o.vendor_name,
                'total': float(o.total),
                'paymentStatus': o.payment_status,
                'refundStatus': meta.get('status') or 'pending',
                'needsAttention': bool(meta.get('needsAttention')),
                'lastError': meta.get('lastError') or '',
                'updatedAt': meta.get('updatedAt'),
                'cancelledAt': int(o.cancelled_at.timestamp() * 1000) if o.cancelled_at else None,
            })
    return Response({'results': results, 'count': len(results)})


@api_view(['GET'])
@permission_classes([AllowAny])
@throttle_classes([])
def health_view(request):
    """Unauthenticated liveness probe for Render; performs zero DB queries and is throttle-exempt."""
    return Response({'status': 'ok'})


# TEMPORARY DIAGNOSTIC ENDPOINT — REMOVE BEFORE REAL LAUNCH.
@api_view(['GET'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAdminUser])
def admin_client_ip_diagnostics_view(request):
    """
    TEMPORARY DIAGNOSTIC ENDPOINT — REMOVE BEFORE REAL LAUNCH.
    Returns only the X-Forwarded-For entry count and computed client IP (no raw header values)
    so operators can verify TRUSTED_PROXY_COUNT behind Render's reverse proxy.
    """
    raw_xff = str((getattr(request, 'META', None) or {}).get('HTTP_X_FORWARDED_FOR') or '').strip()
    xff_count = len([p for p in raw_xff.split(',') if p.strip()]) if raw_xff else 0
    return Response({
        'xffCount': xff_count,
        'clientIp': get_client_ip(request),
    })


# TEMPORARY DIAGNOSTIC ENDPOINT — REMOVE BEFORE REAL LAUNCH.
@api_view(['GET'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAdminUser])
def admin_email_diagnostics_view(request):
    """
    TEMPORARY DIAGNOSTIC ENDPOINT — REMOVE BEFORE REAL LAUNCH.
    Staging-only: returns non-secret email configuration metadata (never the API key).
    """
    if getattr(settings, 'APP_ENV', 'production') != 'staging':
        return Response({'message': 'Email diagnostics are available in staging only.'}, status=status.HTTP_403_FORBIDDEN)
    backend = str(getattr(settings, 'EMAIL_BACKEND', '') or '')
    provider = 'brevo' if 'brevo' in backend.lower() else ('smtp' if 'smtp' in backend.lower() else 'other')
    anymail_cfg = getattr(settings, 'ANYMAIL', {}) or {}
    key_set = bool(str(anymail_cfg.get('BREVO_API_KEY') or getattr(settings, 'BREVO_API_KEY', '') or '').strip())
    return Response({
        'backendClass': backend,
        'defaultFromEmail': str(getattr(settings, 'DEFAULT_FROM_EMAIL', '') or ''),
        'timeoutSeconds': int(getattr(settings, 'EMAIL_TIMEOUT', 10)),
        'apiKeyConfigured': key_set,
        'provider': provider,
    })


# TEMPORARY DIAGNOSTIC ENDPOINT — REMOVE BEFORE REAL LAUNCH.
@api_view(['POST'])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAdminUser])
def admin_email_diagnostics_test_view(request):
    """
    TEMPORARY DIAGNOSTIC ENDPOINT — REMOVE BEFORE REAL LAUNCH.
    Staging-only: sends one test email only to the calling admin's email or an exact
    BETA_EMAIL_ALLOWLIST address, rate-limited to 3/hour per admin.
    """
    if getattr(settings, 'APP_ENV', 'production') != 'staging':
        return Response({'message': 'Email diagnostics are available in staging only.'}, status=status.HTTP_403_FORBIDDEN)

    target = str((request.data or {}).get('to') or request.user.email).strip().lower()
    allowed_targets = {str(request.user.email).strip().lower()} | {
        str(e).strip().lower() for e in (getattr(settings, 'BETA_EMAIL_ALLOWLIST', ()) or ())
    }
    if not target or target not in allowed_targets:
        return Response(
            {'message': 'Diagnostic test emails may only be sent to your admin email or an allowlisted beta address.'},
            status=status.HTTP_400_BAD_REQUEST,
        )

    if not check_rate_limit(f"admin_email_diag_{request.user.id}", limit=3, window_seconds=3600):
        return Response({'message': 'Diagnostic email rate limit reached (3/hour).'}, status=status.HTTP_429_TOO_MANY_REQUESTS)

    from_email = str(getattr(settings, 'DEFAULT_FROM_EMAIL', '') or '')
    reply_to_addr = str(getattr(settings, 'DEFAULT_REPLY_TO_EMAIL', '') or '').strip() or from_email
    msg = EmailMessage(
        subject='STEW Staging Email Diagnostic Test',
        body='This is a staging diagnostic test email from STEW.',
        from_email=from_email,
        to=[target],
        reply_to=[reply_to_addr],
    )
    provider_status = None
    message_id = None
    error_class = None
    ok = False
    try:
        msg.send(fail_silently=False)
        ok = True
        st = getattr(msg, 'anymail_status', None)
        if st is not None:
            provider_status = getattr(st, 'status', None)
            message_id = getattr(st, 'message_id', None)
    except Exception as exc:
        error_class = type(exc).__name__
        provider_status = getattr(exc, 'status_code', None)
        logger.error("Admin diagnostic email failed: exc=%s status=%s", error_class, provider_status)

    record_audit(
        request.user.email,
        'admin_email_diagnostic_test',
        'email',
        target,
        {'ok': ok, 'providerStatus': provider_status, 'messageId': message_id, 'errorClass': error_class},
    )
    return Response({
        'ok': ok,
        'providerStatus': provider_status,
        'messageId': message_id,
        'errorClass': error_class,
    }, status=status.HTTP_200_OK if ok else status.HTTP_502_BAD_GATEWAY)
