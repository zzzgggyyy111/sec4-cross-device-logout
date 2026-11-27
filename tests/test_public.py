"""Public acceptance tests for cross-device account logout."""

from __future__ import annotations

from xlogout import (
    check_offline,
    fanout,
    list_sessions,
    logout_batch,
    mark_logout,
)

NOW = 1_700_000_000.0


def _session(
    session_id: str,
    account: str,
    device: str,
    *,
    online: bool,
    last_seen: float,
    expires_at: float,
) -> dict:
    return {
        "id": session_id,
        "account": account,
        "device": device,
        "online": online,
        "last_seen": last_seen,
        "expires_at": expires_at,
        "revoked": False,
    }


def _store(*sessions: dict, current_device: str | None = None) -> dict:
    store = {
        "sessions": {session["id"]: dict(session) for session in sessions},
        "logout_ranges": [],
        "broadcasts": {},
        "retry_queue": [],
    }
    if current_device is not None:
        store["current_device"] = current_device
    return store


def test_list_sessions_returns_every_active_device() -> None:
    store = _store(
        _session(
            "s-phone",
            "acct-a",
            "phone",
            online=True,
            last_seen=NOW - 20,
            expires_at=NOW + 3_600,
        ),
        _session(
            "s-laptop",
            "acct-a",
            "laptop",
            online=False,
            last_seen=NOW - 9_000,
            expires_at=NOW + 3_600,
        ),
        _session(
            "s-expired",
            "acct-a",
            "tablet",
            online=True,
            last_seen=NOW - 20,
            expires_at=NOW - 1,
        ),
        current_device="phone",
    )

    sessions = list_sessions(store, "acct-a", NOW)

    assert {item["id"] for item in sessions} == {"s-phone", "s-laptop"}


def test_mark_logout_records_the_requested_scope() -> None:
    store = _store()

    record = mark_logout(store, "acct-a", "all", NOW)

    assert record["account"] == "acct-a"
    assert record["scope"] == "all"
    assert record["sessions"] == []
    assert store["logout_ranges"][0]["scope"] == "all"


def test_fanout_reaches_offline_devices_too() -> None:
    store = _store(
        _session(
            "s-phone",
            "acct-a",
            "phone",
            online=True,
            last_seen=NOW - 20,
            expires_at=NOW + 3_600,
        ),
        _session(
            "s-laptop",
            "acct-a",
            "laptop",
            online=False,
            last_seen=NOW - 9_000,
            expires_at=NOW + 3_600,
        ),
    )
    mark_logout(store, "acct-a", "all", NOW)

    result = fanout(store, "acct-a", NOW)

    assert set(result["targets"]) == {"s-phone", "s-laptop"}
    assert set(result["delivered"]) == {"s-phone", "s-laptop"}


def test_offline_session_is_rejected_on_its_next_request() -> None:
    store = _store(
        _session(
            "s-tablet",
            "acct-a",
            "tablet",
            online=False,
            last_seen=NOW - 86_400,
            expires_at=NOW + 3_600,
        )
    )
    mark_logout(store, "acct-a", "all", NOW)

    assert check_offline(store, "s-tablet", NOW) is True


def test_logout_batch_keeps_accounts_independent() -> None:
    store = _store(
        _session(
            "s-a",
            "acct-a",
            "phone",
            online=True,
            last_seen=NOW - 20,
            expires_at=NOW + 3_600,
        ),
        _session(
            "s-b",
            "acct-b",
            "phone",
            online=True,
            last_seen=NOW - 20,
            expires_at=NOW + 3_600,
        ),
    )
    requests = [
        {"account": "acct-a", "scope": "scope-a"},
        {"account": "acct-b", "scope": "scope-b"},
    ]

    result = logout_batch(requests, store, NOW)

    assert result["ok"] == 2
    assert result["failed"] == 0
    assert [item["scope"] for item in result["results"]] == ["scope-a", "scope-b"]
    records = {item["account"]: item for item in store["logout_ranges"]}
    assert records["acct-a"]["scope"] == "scope-a"
    assert records["acct-b"]["scope"] == "scope-b"