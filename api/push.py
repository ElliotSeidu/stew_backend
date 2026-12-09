"""Web Push delivery (VAPID). Disabled until VAPID_PUBLIC_KEY and VAPID_PRIVATE_KEY are set.

Payloads never carry customer emails, phone numbers, handoff codes or payment references: they show on
lock screens. Delivery runs after the surrounding transaction commits, and a failure is logged, never raised.
"""
import json
import logging

from django.conf import settings
from django.db import transaction

from api.models import PushSubscription

logger = logging.getLogger(__name__)


def push_enabled() -> bool:
    return bool(getattr(settings, 'VAPID_PUBLIC_KEY', '') and getattr(settings, 'VAPID_PRIVATE_KEY', ''))


def _deliver(user_ids, payload) -> int:
    from pywebpush import WebPushException, webpush  # imported lazily so tests and dev work without keys

    sent = 0
    subs = list(PushSubscription.objects.filter(user_id__in=[u for u in user_ids if u]))
    for sub in subs:
        keys = sub.keys or {}
        if not (keys.get('p256dh') and keys.get('auth')):
            continue
        try:
            webpush(
                subscription_info={'endpoint': sub.endpoint, 'keys': {'p256dh': keys['p256dh'], 'auth': keys['auth']}},
                data=json.dumps(payload),
                vapid_private_key=settings.VAPID_PRIVATE_KEY,
                vapid_claims={'sub': settings.VAPID_SUBJECT},
                ttl=3600,
                timeout=5,
            )
            sent += 1
        except WebPushException as exc:
            code = getattr(getattr(exc, 'response', None), 'status_code', None)
            if code in (404, 410):
                # The browser threw this subscription away; stop sending to it.
                PushSubscription.objects.filter(pk=sub.pk).delete()
            else:
                logger.warning('Web push failed (status %s) for subscription %s', code, sub.pk)
        except Exception as exc:  # network errors must never break the request
            logger.warning('Web push error for subscription %s: %s', sub.pk, type(exc).__name__)
    return sent


def send_push(user_ids, title, body, url='/app', tag='stew') -> None:
    """Queue a notification to every device of the given users, after the current transaction commits."""
    if not push_enabled():
        return
    payload = {'title': str(title)[:80], 'body': str(body)[:180], 'url': url, 'tag': tag}
    ids = list(user_ids)
    transaction.on_commit(lambda: _deliver(ids, payload))
