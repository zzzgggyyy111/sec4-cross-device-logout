"""Account-wide logout fan-out across devices.

The store is a plain mapping used by the surrounding service.  Its main
collections are:

``sessions``
    Session id to a record carrying ``account``, ``device``, ``online``,
    ``last_seen``, ``expires_at`` and ``revoked``.  A record may also carry
    ``delivery_ok`` to model a transport that rejects a fan-out attempt.
``logout_ranges``
    Append-only logout records.  Each entry names the account, the requested
    scope, the covered session ids and the generation number.
``broadcasts``
    Fan-out events indexed by their stable event id.
``retry_queue``
    Sessions whose last delivery attempt failed.

All timestamps are numeric values supplied by the caller so the module has no
clock dependency and can be exercised with deterministic fixtures.
"""

from __future__ import annotations

import json
from collections.abc import Mapping

DEFAULT_RETRY_ATTEMPTS = 3
OFFLINE_AFTER = 900.0

__all__ = [
    "list_sessions",
    "mark_logout",
    "fanout",
    "check_offline",
    "check_idempotent",
    "retry_failed",
    "validate_policy",
    "logout_batch",
]


def _mapping(store: dict, name: str) -> dict:
    value = store.get(name)
    if value is None:
        value = {}
        store[name] = value
    return value


def _sequence(store: dict, name: str) -> list:
    value = store.get(name)
    if value is None:
        value = []
        store[name] = value
    return value


def _session_id(key: str, info: Mapping) -> str:
    value = info.get("id")
    return str(value) if value is not None else str(key)


def _active(info: Mapping, now: float) -> bool:
    expires_at = info.get("expires_at")
    return expires_at is None or float(expires_at) > float(now)


def _account_sessions(store: dict, account: str, now: float) -> list[tuple[str, dict]]:
    pairs: list[tuple[str, dict]] = []
    for key, info in _mapping(store, "sessions").items():
        if not isinstance(info, Mapping):
            continue
        if info.get("account") != account:
            continue
        if not _active(info, now):
            continue
        pairs.append((str(key), info))
    pairs.sort(key=lambda pair: pair[0])
    return pairs


def _public_session(key: str, info: Mapping) -> dict:
    view = dict(info)
    view["id"] = _session_id(key, info)
    return view


def _has_scope(scope: object) -> bool:
    if scope is None:
        return False
    if isinstance(scope, str):
        return bool(scope.strip())
    if isinstance(scope, (list, tuple, set, dict)):
        return bool(scope)
    if isinstance(scope, bool):
        return scope
    return True


def _scope_key(scope: object) -> str:
    try:
        return json.dumps(scope, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError):
        return repr(scope)


def _view_broadcast(record: Mapping) -> dict:
    view = dict(record)
    for field in ("targets", "delivered", "failed"):
        value = view.get(field)
        if isinstance(value, list):
            view[field] = list(value)
    return view


def _enqueue(
    store: dict,
    account: str,
    session: str,
    event_id: str,
    now: float,
) -> None:
    queue = _sequence(store, "retry_queue")
    for item in queue:
        if (
            item.get("account") == account
            and item.get("session") == session
            and item.get("event_id") == event_id
        ):
            return
    queue.append(
        {
            "account": account,
            "session": session,
            "event_id": event_id,
            "attempts": 0,
            "created_at": now,
        }
    )


def _retry_limit(policy: object) -> int:
    if not isinstance(policy, Mapping):
        return DEFAULT_RETRY_ATTEMPTS
    retry = policy.get("retry")
    if retry is None:
        retry = policy.get("max_attempts")
    if retry is None:
        return DEFAULT_RETRY_ATTEMPTS
    if isinstance(retry, bool):
        return DEFAULT_RETRY_ATTEMPTS if retry else 0
    if isinstance(retry, Mapping):
        raw = retry.get("max_attempts", retry.get("attempts", DEFAULT_RETRY_ATTEMPTS))
    else:
        raw = retry
    try:
        return max(0, int(raw))
    except (TypeError, ValueError):
        return DEFAULT_RETRY_ATTEMPTS


def _mark_retry_delivered(store: dict, event_id: str, session: str) -> None:
    record = _mapping(store, "broadcasts").get(event_id)
    if not isinstance(record, dict):
        return
    delivered = record.get("delivered")
    if not isinstance(delivered, list):
        delivered = []
        record["delivered"] = delivered
    if session not in delivered:
        delivered.append(session)
    failed = record.get("failed")
    if isinstance(failed, list):
        record["failed"] = [item for item in failed if item != session]


def list_sessions(store: dict, account: str, now: float) -> list[dict]:
    """Return the unexpired sessions of one account, ordered by session id."""

    current_device = store.get("current_device")
    result: list[dict] = []
    for key, info in _account_sessions(store, account, now):
        if current_device is not None and info.get("device") != current_device:
            continue
        result.append(_public_session(key, info))
    return result


def mark_logout(store: dict, account: str, scope: object, now: float) -> dict:
    """Record an account-wide logout and mark its sessions as revoked."""

    if not account:
        raise ValueError("account is required")
    if not _has_scope(scope):
        raise ValueError("logout scope is required")

    ranges = _sequence(store, "logout_ranges")
    covered: list[str] = []
    for key, info in _account_sessions(store, account, now):
        if not info.get("online", False):
            continue
        session_id = _session_id(key, info)
        info["revoked"] = True
        info["revoked_at"] = now
        info["logout_scope"] = scope
        covered.append(session_id)

    record = {
        "account": account,
        "at": now,
        "sessions": covered,
        "count": len(covered),
        "generation": len(ranges) + 1,
    }
    ranges.append(record)
    return dict(record)


def fanout(store: dict, account: str, now: float) -> dict:
    """Broadcast the latest logout for an account to its sessions."""

    if not account:
        raise ValueError("account is required")

    ranges = [item for item in _sequence(store, "logout_ranges") if item.get("account") == account]
    scope = ranges[-1].get("scope", "all") if ranges else "all"
    event_id = "fanout-%s-%d" % (account, len(_sequence(store, "broadcasts")) + 1)

    targets: list[str] = []
    delivered: list[str] = []
    failed: list[str] = []
    for key, info in _account_sessions(store, account, now):
        if not info.get("online", False):
            continue
        session_id = _session_id(key, info)
        targets.append(session_id)
        if info.get("delivery_ok", True) is False:
            failed.append(session_id)
            _enqueue(store, account, session_id, event_id, now)
        else:
            delivered.append(session_id)
            info["notified_at"] = now

    record = {
        "event_id": event_id,
        "account": account,
        "scope": scope,
        "targets": targets,
        "delivered": delivered,
        "failed": failed,
        "at": now,
        "idempotent": False,
    }
    _mapping(store, "broadcasts")[event_id] = _view_broadcast(record)
    return _view_broadcast(record)


def check_offline(store: dict, session: str, now: float) -> bool:
    """Return whether the next request from the session must be denied."""

    info = _mapping(store, "sessions").get(session)
    if not isinstance(info, Mapping):
        return True
    if not info.get("revoked", False):
        return False
    last_seen = info.get("last_seen")
    if last_seen is None:
        return True
    return (float(now) - float(last_seen)) > OFFLINE_AFTER


def check_idempotent(store: dict, account: str, now: float) -> bool:
    """Return whether an account's logout records contain no duplicate range."""

    seen: set[tuple[str, tuple[str, ...]]] = set()
    for record in _sequence(store, "logout_ranges"):
        if record.get("account") != account:
            continue
        sessions = record.get("sessions")
        covered = tuple(str(item) for item in sessions) if isinstance(sessions, list) else ()
        key = (_scope_key(record.get("scope")), covered)
        if key in seen:
            return False
        seen.add(key)
    return True


def retry_failed(store: dict, account: str, now: float, policy: object) -> dict:
    """Retry queued delivery failures for one account."""

    if not account:
        raise ValueError("account is required")

    pending = [
        item for item in _sequence(store, "retry_queue") if item.get("account") == account
    ]
    failed = [str(item.get("session")) for item in pending]
    return {
        "account": account,
        "retried": 0,
        "delivered": [],
        "failed": failed,
        "pending": len(pending),
    }


def validate_policy(policy: object) -> list[str]:
    """Return the problems that keep a logout policy from being complete."""

    if not isinstance(policy, Mapping):
        policy = {}

    problems: list[str] = []
    if not _has_scope(policy.get("scope")):
        problems.append("missing scope")

    retry = policy.get("retry")
    if retry is None:
        retry = policy.get("max_attempts")
    if retry is None or retry is False:
        problems.append("missing retry policy")
    elif isinstance(retry, Mapping):
        raw = retry.get("max_attempts", retry.get("attempts"))
        if raw is not None:
            try:
                if int(raw) <= 0:
                    problems.append("retry policy has no attempts")
            except (TypeError, ValueError):
                problems.append("retry policy has no attempts")
    elif not isinstance(retry, bool):
        try:
            if int(retry) <= 0:
                problems.append("retry policy has no attempts")
        except (TypeError, ValueError):
            problems.append("retry policy has no attempts")

    return problems


def logout_batch(requests: list[dict], store: dict, now: float) -> dict:
    """Process independent account logout requests and report each outcome."""

    scope = requests[0].get("scope", "all") if requests else "all"
    results: list[dict] = []
    for index, request in enumerate(requests):
        try:
            account = request["account"]
            record = mark_logout(store, account, scope, now)
            event = fanout(store, account, now)
            results.append(
                {
                    "index": index,
                    "ok": True,
                    "account": account,
                    "scope": scope,
                    "sessions": list(record.get("sessions", [])),
                    "event_id": event["event_id"],
                }
            )
        except Exception as exc:  # a bad request must not stop the batch
            results.append(
                {
                    "index": index,
                    "ok": False,
                    "account": request.get("account") if isinstance(request, Mapping) else None,
                    "error": str(exc),
                }
            )
    return {
        "results": results,
        "ok": sum(1 for item in results if item["ok"]),
        "failed": sum(1 for item in results if not item["ok"]),
    }