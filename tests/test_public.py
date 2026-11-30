"""Public smoke tests for AMQP SASL negotiation."""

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


def test_protocol_header_version_is_exact():
    assert parse_protocol_header(HEADER)["revision"] == 1
    with pytest.raises(ValueError):
        parse_protocol_header(b"AMQP\x00\x00\x09\x00")
    with pytest.raises(ValueError):
        parse_protocol_header(b"AMQP")


def test_mechanism_field_is_normalised_and_split():
    assert parse_mechanism_field(b" plain  external ") == ["PLAIN", "EXTERNAL"]
    assert parse_mechanism_field(b"PLAIN") == ["PLAIN"]


def test_policy_order_wins_over_peer_order():
    chosen = select_mechanism(
        ["PLAIN", "EXTERNAL"], {"order": ("EXTERNAL", "PLAIN"), "peer": "CN=client-1"}
    )

    assert chosen == "EXTERNAL"


def test_external_needs_a_peer_certificate():
    assert select_mechanism(["EXTERNAL"], {"order": ("EXTERNAL", "PLAIN")}) is None
    assert (
        select_mechanism(["EXTERNAL"], {"order": ("EXTERNAL",), "peer": "CN=client-1"})
        == "EXTERNAL"
    )


def test_plain_roundtrip_without_authorisation_identity():
    parsed = parse_plain_response(encode_plain("alice", "s3cr3t"))
    result = verify_plain(parsed, config())

    assert parsed == {"authzid": "", "authcid": "alice", "password": "s3cr3t"}
    assert result["ok"] is True
    assert result["user"] == "alice"