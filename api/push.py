"""Web Push delivery (VAPID). Disabled until VAPID_PUBLIC_KEY and VAPID_PRIVATE_KEY are set.

Payloads never carry customer emails, phone numbers, handoff codes or payment references: they show on
lock screens. Delivery runs after the surrounding transaction commits, and a failure is logged, never raised.
"""
import json
import logging
import threading
from concurrent.futures import ThreadPoolExecutor

from django.conf import settings
from django.db import transaction

from api.models import PushSubscription

logger = logging.getLogger(__name__)


# Browsers hand out subscription URLs on their vendor's push service. The server POSTs to whatever URL is
# stored, so only these hosts are accepted (stops a student from aiming the server at an internal address).
_PUSH_HOST_SUFFIXES = (
    'fcm.googleapis.com',               # Chrome, Edge, Samsung Internet, Opera, Brave
    'push.services.mozilla.com',        # Firefox (updates.push.services.mozilla.com and regional hosts)
    'push.apple.com',                   # Safari / iOS web push (web.push.apple.com)
    'notify.windows.com',               # legacy Edge (wns2-*.notify.windows.com)
)


_SAFE_HOST_RE = __import__('re').compile(r'^[a-z0-9.-]+$')


_EXECUTOR = []


def _executor():
    # A small bounded pool: a burst of orders never opens dozens of database connections at once.
    if not _EXECUTOR:
        _EXECUTOR.append(ThreadPoolExecutor(max_workers=4, thread_name_prefix='stew-push'))
    return _EXECUTOR[0]


def is_allowed_push_endpoint(url) -> bool:
    from urllib.parse import urlparse
    text = str(url)
    # Parsers disagree about backslashes, whitespace and control characters; refuse them outright so the host
    # checked here is the host requests will contact.
    if any(ch in text for ch in '\\ \t\r\n\x00') or any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        return False
    try:
        u = urlparse(str(url))
        host = (u.hostname or '').lower()
        port = u.port
        from urllib3.util import parse_url
        if (parse_url(text).host or '').lower() != host:
            return False
    except Exception:
        return False
    if not _SAFE_HOST_RE.match(host):
        return False
    if u.scheme != 'https' or u.username or u.password or port not in (None, 443):
        return False
    return any(host == s or host.endswith('.' + s) for s in _PUSH_HOST_SUFFIXES)


def push_enabled() -> bool:
    return bool(getattr(settings, 'VAPID_PUBLIC_KEY', '') and getattr(settings, 'VAPID_PRIVATE_KEY', ''))


def _deliver(user_ids, payload) -> int:
    from pywebpush import WebPushException, webpush  # imported lazily so tests and dev work without keys

    import requests
    sent = 0
    session = requests.Session()
    session.max_redirects = 0  # a push endpoint must answer directly; redirects could point at internal hosts
    subs = list(PushSubscription.objects.filter(user_id__in=[u for u in user_ids if u]))
    for sub in subs:
        if not is_allowed_push_endpoint(sub.endpoint):
            continue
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
                requests_session=session,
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

    def run():
        if getattr(settings, 'PUSH_ASYNC', False):
            # Deliver off the request thread so a slow push service never blocks a student or chef.
            def work():
                from django.db import connection
                try:
                    _deliver(ids, payload)
                except Exception as exc:
                    logger.warning('Background push delivery failed: %s', type(exc).__name__)
                finally:
                    connection.close()
            _executor().submit(work)
        else:
            _deliver(ids, payload)

    transaction.on_commit(run)
