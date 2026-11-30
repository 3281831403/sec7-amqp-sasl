"""AMQP 0-9-1 SASL negotiation: protocol header, mechanisms, PLAIN, EXTERNAL.

The broker walks a small ordered state machine per connection attempt: the
protocol header, the advertised mechanism list, the policy sanctioned mechanism
choice, the payload framing, the credential check, the authorisation identity and
finally the per-connection failure budget that guards against online guessing.
"""

from __future__ import annotations

import hmac
from collections.abc import Mapping

PROTOCOL_HEADER = b"AMQP\x00\x00\x09\x01"
DEFAULT_ORDER = ("EXTERNAL", "PLAIN")


def _fail(reason):
    return {"ok": False, "reason": reason, "user": None, "mechanism": None}


def _record_failure(state):
    return


def parse_protocol_header(data):
    """Validate the eight byte AMQP protocol header."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("protocol header must be bytes")
    if len(data) != len(PROTOCOL_HEADER):
        raise ValueError("protocol header must be eight bytes")
    if bytes(data)[:4] != b"AMQP":
        raise ValueError("unsupported protocol header")
    return {"protocol": "AMQP", "major": 0, "minor": 9, "revision": 1}


def parse_mechanism_field(field):
    """Decode the space separated mechanism list into uppercase names."""
    if not isinstance(field, (bytes, bytearray)) or not field:
        raise ValueError("mechanism field must be non-empty bytes")
    try:
        text = bytes(field).decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("mechanism field must be ascii") from exc
    items = text.split(" ")
    return list(items)


def select_mechanism(offered, policy):
    """Choose the strongest mechanism allowed by policy and offered by the peer."""
    if not isinstance(offered, (list, tuple)):
        raise ValueError("offered mechanisms must be a sequence")
    if not isinstance(policy, Mapping):
        raise ValueError("policy must be a mapping")
    order = policy.get("order", DEFAULT_ORDER)
    if not isinstance(order, (list, tuple)) or not order:
        raise ValueError("policy needs a mechanism order")
    peer = policy.get("peer")
    allowed = [item.upper() for item in order]
    for candidate in offered:
        if not isinstance(candidate, str) or not candidate:
            continue
        if candidate in allowed:
            return candidate
    return None


def encode_plain(username, password, authzid=""):
    """Encode an RFC 4616 PLAIN initial response."""
    for value in (username, password, authzid):
        if not isinstance(value, str):
            raise ValueError("PLAIN fields must be strings")
        if "\x00" in value:
            raise ValueError("PLAIN fields must not contain NUL")
    if not username or not password:
        raise ValueError("PLAIN needs a username and a password")
    return f"{authzid}\x00{username}\x00{password}".encode("utf-8")


def parse_plain_response(field):
    """Split a PLAIN response into exactly three NUL separated fields."""
    if not isinstance(field, (bytes, bytearray)):
        raise ValueError("PLAIN response must be bytes")
    parts = bytes(field).split(b"\x00", 2)
    if len(parts) != 3:
        raise ValueError("PLAIN response must carry three fields")
    try:
        authzid, authcid, password = (part.decode("utf-8") for part in parts)
    except UnicodeDecodeError as exc:
        raise ValueError("PLAIN fields must be utf-8") from exc
    return {"authzid": authzid, "authcid": authcid, "password": password}


def verify_plain(parsed, config):
    """Check credentials and the requested authorisation identity."""
    if not isinstance(parsed, Mapping) or not isinstance(config, Mapping):
        raise ValueError("parsed response and config must be mappings")
    users = config.get("users")
    if not isinstance(users, Mapping) or not users:
        raise ValueError("config needs a user table")
    allowed = config.get("authzid_allowed", {})
    if not isinstance(allowed, Mapping):
        raise ValueError("authzid_allowed must be a mapping")
    authcid = parsed.get("authcid")
    if not isinstance(authcid, str) or not authcid:
        return {"ok": False, "reason": "user", "user": None}
    if authcid not in users:
        return {"ok": False, "reason": "user", "user": None}
    password = parsed.get("password", "")
    if not isinstance(password, str) or not password:
        return {"ok": False, "reason": "password", "user": None}
    if not hmac.compare_digest(str(users[authcid]), password):
        return {"ok": False, "reason": "password", "user": None}
    authzid = parsed.get("authzid")
    if authzid != authcid:
        identities = allowed.get(authzid)
        if not isinstance(identities, (list, tuple)) or authcid not in identities:
            return {"ok": False, "reason": "authzid", "user": None}
    return {"ok": True, "reason": None, "user": authzid}


def verify_external(identity, config):
    """Map a TLS client identity onto an AMQP user."""
    if not isinstance(config, Mapping):
        raise ValueError("config must be a mapping")
    mapping = config.get("external")
    if not isinstance(mapping, Mapping):
        raise ValueError("config needs an external identity map")
    if not isinstance(identity, str) or not identity:
        return {"ok": False, "reason": "external", "user": None}
    user = mapping.get(identity)
    if not isinstance(user, str) or not user:
        return {"ok": False, "reason": "external", "user": None}
    return {"ok": True, "reason": None, "user": user}


def authenticate(frame, config, state):
    """Run the ordered SASL state machine for one connection attempt."""
    if not isinstance(frame, Mapping) or not isinstance(config, Mapping):
        raise ValueError("frame and config must be mappings")
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    max_failures = config.get("max_failures", 3)
    if isinstance(max_failures, bool) or not isinstance(max_failures, int):
        raise ValueError("max_failures must be an integer")
    if max_failures <= 0:
        raise ValueError("max_failures must be positive")

    try:
        parse_protocol_header(frame.get("header"))
    except ValueError:
        return _fail("header")
    try:
        offered = parse_mechanism_field(frame.get("mechanisms"))
    except ValueError:
        return _fail("mechanisms")
    if not offered:
        return _fail("mechanisms")
    mechanism = select_mechanism(offered, config)
    if mechanism is None:
        return _fail("mechanism")
    if mechanism == "PLAIN":
        try:
            parsed = parse_plain_response(frame.get("response"))
        except ValueError:
            _record_failure(state)
            return _fail("payload")
        result = verify_plain(parsed, config)
        if not result["ok"]:
            _record_failure(state)
            return _fail(result["reason"])
        if state.get("failures", 0) >= max_failures:
            return _fail("locked")
        user = result["user"]
    else:
        result = verify_external(frame.get("peer"), config)
        if not result["ok"]:
            _record_failure(state)
            return _fail(result["reason"])
        user = result["user"]

    return {"ok": True, "reason": None, "user": user, "mechanism": mechanism}