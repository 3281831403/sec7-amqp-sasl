"""Spec coverage for the ordered SASL state machine and per-connection budget."""

from __future__ import annotations

import pytest

from amqpsasl import (
    authenticate,
    encode_plain,
    parse_mechanism_field,
    parse_plain_response,
    parse_protocol_header,
    select_mechanism,
    verify_plain,
)

HEADER = b"AMQP\x00\x00\x09\x01"


def config(**overrides):
    value = {
        "users": {"alice": "s3cr3t", "bob": "hunter2"},
        "authzid_allowed": {"service": ["alice"]},
        "external": {"CN=client-1": "alice"},
        "max_failures": 3,
        "peer": None,
    }
    value.update(overrides)
    return value


def frame(response=None, mechanisms=b"PLAIN", header=HEADER, peer=None):
    return {
        "header": header,
        "mechanisms": mechanisms,
        "response": response,
        "peer": peer,
    }


# ---- protocol header: every one of the eight bytes is compared --------------

@pytest.mark.parametrize(
    "header",
    [
        b"XXXX\x00\x00\x09\x01",
        b"AMQP\x01\x00\x09\x01",
        b"AMQP\x00\x01\x09\x01",
        b"AMQP\x00\x00\x09\x00",
        b"AMQP\x00\x00\x09\x02",
        b"AMQP\x00\x00\x09\x01\x00",
        b"AMQP",
    ],
)
def test_protocol_header_rejects_any_byte_mismatch(header):
    with pytest.raises(ValueError):
        parse_protocol_header(header)


def test_protocol_header_accepts_only_the_exact_eight_bytes():
    assert parse_protocol_header(HEADER) == {
        "protocol": "AMQP",
        "major": 0,
        "minor": 9,
        "revision": 1,
    }


# ---- mechanism field: split, drop empties, uppercase, keep peer order -------

def test_mechanism_field_normalises_and_keeps_order():
    assert parse_mechanism_field(b" plain  external plain ") == [
        "PLAIN",
        "EXTERNAL",
        "PLAIN",
    ]
    assert parse_mechanism_field(b"PLAIN") == ["PLAIN"]
    assert parse_mechanism_field(b"   ") == []


def test_mechanism_field_rejects_empty_and_non_ascii():
    with pytest.raises(ValueError):
        parse_mechanism_field(b"")
    with pytest.raises(ValueError):
        parse_mechanism_field(b"PL\xc3\x84IN")


# ---- mechanism selection: policy order wins, mutual support required --------

def test_selection_follows_policy_order_not_peer_order():
    assert (
        select_mechanism(
            ["PLAIN", "EXTERNAL"],
            {"order": ("EXTERNAL", "PLAIN"), "peer": "CN=client-1"},
        )
        == "EXTERNAL"
    )
    assert (
        select_mechanism(
            ["PLAIN", "EXTERNAL"],
            {"order": ("PLAIN", "EXTERNAL"), "peer": "CN=client-1"},
        )
        == "PLAIN"
    )


def test_selection_requires_both_sides_to_support_the_mechanism():
    assert (
        select_mechanism(["PLAIN"], {"order": ("EXTERNAL", "PLAIN"), "peer": "CN=x"})
        == "PLAIN"
    )
    assert select_mechanism(["ANON"], {"order": ("EXTERNAL", "PLAIN")}) is None


def test_external_is_skipped_without_a_peer_certificate():
    assert (
        select_mechanism(["EXTERNAL", "PLAIN"], {"order": ("EXTERNAL", "PLAIN")})
        == "PLAIN"
    )
    assert select_mechanism(["EXTERNAL"], {"order": ("EXTERNAL", "PLAIN")}) is None


# ---- PLAIN payload: exactly three NUL separated fields ----------------------

@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"\x00alice",
        b"alice\x00s3cr3t",
        b"\x00alice\x00s3cr3t\x00extra",
        b"\x00alice\x00",
    ],
)
def test_plain_payload_with_wrong_field_count_is_rejected(payload):
    if payload == b"\x00alice\x00":
        # Three fields, but the password segment is empty: framing is fine,
        # the credential check is what rejects it.
        parsed = parse_plain_response(payload)
        assert parsed == {"authzid": "", "authcid": "alice", "password": ""}
        assert verify_plain(parsed, config())["reason"] == "password"
        return
    with pytest.raises(ValueError):
        parse_plain_response(payload)


def test_plain_payload_is_never_truncated():
    with pytest.raises(ValueError):
        parse_plain_response(b"\x00alice\x00s3cr3t\x00trailing")


# ---- credentials -------------------------------------------------------------

def test_empty_authzid_defaults_to_authcid():
    parsed = parse_plain_response(encode_plain("alice", "s3cr3t"))
    result = verify_plain(parsed, config())
    assert result == {"ok": True, "reason": None, "user": "alice"}


def test_unknown_user_fails():
    parsed = parse_plain_response(encode_plain("mallory", "s3cr3t"))
    assert verify_plain(parsed, config())["reason"] == "user"


def test_wrong_password_fails():
    parsed = parse_plain_response(encode_plain("alice", "wrong"))
    assert verify_plain(parsed, config())["reason"] == "password"


def test_empty_password_fails_before_comparison():
    parsed = parse_plain_response(b"\x00alice\x00")
    assert verify_plain(parsed, config())["reason"] == "password"


# ---- authorisation identity -------------------------------------------------

def test_authzid_equal_to_authcid_is_accepted():
    parsed = parse_plain_response(encode_plain("alice", "s3cr3t", authzid="alice"))
    assert verify_plain(parsed, config())["user"] == "alice"


def test_delegated_authzid_requires_an_explicit_entry():
    allowed = parse_plain_response(encode_plain("alice", "s3cr3t", authzid="service"))
    assert verify_plain(allowed, config())["user"] == "service"

    denied = parse_plain_response(encode_plain("bob", "hunter2", authzid="service"))
    assert verify_plain(denied, config())["reason"] == "authzid"

    unknown = parse_plain_response(encode_plain("alice", "s3cr3t", authzid="ghost"))
    assert verify_plain(unknown, config())["reason"] == "authzid"


# ---- pipeline order and failure budget --------------------------------------

def failing_frame(reason):
    return {
        "payload": frame(response=b"only-two"),
        "user": frame(response=encode_plain("mallory", "pw")),
        "password": frame(response=encode_plain("alice", "wrong")),
        "authzid": frame(response=encode_plain("alice", "s3cr3t", authzid="ghost")),
    }[reason]


@pytest.mark.parametrize("reason", ["payload", "user", "password", "authzid"])
def test_every_failure_kind_counts_and_then_locks(reason):
    state = {}
    for attempt in range(1, 4):
        result = authenticate(failing_frame(reason), config(), state)
        assert result["ok"] is False
        assert result["reason"] == reason
        assert state["failures"] == attempt

    locked = authenticate(frame(response=b"garbage"), config(), state)
    assert locked["reason"] == "locked"
    assert state["failures"] == 3


def test_lockout_precedes_payload_parsing():
    state = {"failures": 3}
    result = authenticate(
        frame(response=encode_plain("alice", "s3cr3t")), config(), state
    )
    assert result["ok"] is False
    assert result["reason"] == "locked"


def test_early_stage_failures_do_not_count():
    state = {}
    assert (
        authenticate(frame(header=b"AMQP\x00\x00\x09\x00"), config(), state)["reason"]
        == "header"
    )
    assert (
        authenticate(frame(mechanisms=b""), config(), state)["reason"] == "mechanisms"
    )
    assert (
        authenticate(frame(mechanisms=b"ANON"), config(), state)["reason"]
        == "mechanism"
    )
    assert state == {}


def test_success_resets_the_failure_count():
    state = {"failures": 2}
    result = authenticate(
        frame(response=encode_plain("alice", "s3cr3t")), config(), state
    )
    assert result == {"ok": True, "reason": None, "user": "alice", "mechanism": "PLAIN"}
    assert state["failures"] == 0


def test_external_success_returns_negotiated_mechanism():
    state = {}
    result = authenticate(
        frame(mechanisms=b"EXTERNAL", peer="CN=client-1"), config(), state
    )
    assert result["ok"] is True
    assert result["mechanism"] == "EXTERNAL"
    assert result["user"] == "alice"
