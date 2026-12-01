"""AMQP 0-9-1 SASL negotiation: protocol header, mechanisms, PLAIN, EXTERNAL.

The broker walks a small ordered state machine per connection attempt: the
protocol header, the advertised mechanism list, the policy sanctioned mechanism
choice, the per-connection failure budget (lockout check), the payload framing,
the credential check and finally the authorisation identity.
"""

from __future__ import annotations

import hmac
from collections.abc import Mapping

PROTOCOL_HEADER = b"AMQP\x00\x00\x09\x01"
DEFAULT_ORDER = ("EXTERNAL", "PLAIN")


def _fail(reason):
    return {"ok": False, "reason": reason, "user": None, "mechanism": None}


def _record_failure(state):
    """Charge one failed credential-stage attempt against the connection."""
    state["failures"] = state.get("failures", 0) + 1


def parse_protocol_header(data):
    """Validate the eight byte AMQP protocol header, byte for byte."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("protocol header must be bytes")
    if len(data) != len(PROTOCOL_HEADER):
        raise ValueError("protocol header must be eight bytes")
    # The protocol name, major/minor version and revision must all match;
    # checking only the leading "AMQP" would validate nothing at all.
    if bytes(data) != PROTOCOL_HEADER:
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
    # Split on single spaces, drop the empty segments produced by leading,
    # trailing or repeated spaces, uppercase each name, keep the peer's order.
    return [item.upper() for item in text.split(" ") if item]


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
    offered_names = {
        item.upper() for item in offered if isinstance(item, str) and item
    }
    # Strength is defined by the policy order, not by the order in which the
    # peer advertised its mechanisms: walk the policy list and take the first
    # candidate that both sides support and that the policy permits.
    for candidate in order:
        if not isinstance(candidate, str) or not candidate:
            continue
        name = candidate.upper()
        if name not in offered_names:
            continue
        # EXTERNAL is only usable when this very connection presented a peer
        # certificate identity; otherwise skip it and keep looking.
        if name == "EXTERNAL" and not (isinstance(peer, str) and peer):
            continue
        return name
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
    # No maxsplit: any extra NUL makes the payload malformed. Truncating the
    # remainder and carrying on would silently accept a frame the spec rejects.
    parts = bytes(field).split(b"\x00")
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
    # Only once the credentials hold do we consider the authorisation identity:
    # empty means "same as the authentication identity"; otherwise it must be
    # that identity itself, or one the authzid table lets it act for.
    authzid = parsed.get("authzid")
    if not isinstance(authzid, str):
        return {"ok": False, "reason": "authzid", "user": None}
    if authzid == "" or authzid == authcid:
        effective = authcid
    else:
        identities = allowed.get(authzid)
        if not isinstance(identities, (list, tuple)) or authcid not in identities:
            return {"ok": False, "reason": "authzid", "user": None}
        effective = authzid
    return {"ok": True, "reason": None, "user": effective}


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

    # 1. Protocol header: all eight bytes must match.
    try:
        parse_protocol_header(frame.get("header"))
    except ValueError:
        return _fail("header")

    # 2. Advertised mechanism list.
    try:
        offered = parse_mechanism_field(frame.get("mechanisms"))
    except ValueError:
        return _fail("mechanisms")
    if not offered:
        return _fail("mechanisms")

    # 3. Mechanism choice, policy order first. The certificate identity is a
    # property of this connection, so the frame's peer overrides the config's.
    policy = dict(config)
    frame_peer = frame.get("peer")
    if isinstance(frame_peer, str) and frame_peer:
        policy["peer"] = frame_peer
    mechanism = select_mechanism(offered, policy)
    if mechanism is None:
        return _fail("mechanism")

    # 4. Lockout check, ahead of payload parsing: a locked connection receives
    # the lockout verdict whatever it submits, and the count is left untouched.
    if state.get("failures", 0) >= max_failures:
        return _fail("locked")

    if mechanism == "PLAIN":
        # 5. Payload framing: exactly three NUL separated fields.
        try:
            parsed = parse_plain_response(frame.get("response"))
        except ValueError:
            _record_failure(state)
            return _fail("payload")
        # 6. Credential check and 7. authorisation identity.
        result = verify_plain(parsed, config)
        if not result["ok"]:
            _record_failure(state)
            return _fail(result["reason"])
        user = result["user"]
    else:
        result = verify_external(frame.get("peer"), config)
        if not result["ok"]:
            _record_failure(state)
            return _fail(result["reason"])
        user = result["user"]

    # A successful authentication resets the per-connection failure budget.
    state["failures"] = 0
    return {"ok": True, "reason": None, "user": user, "mechanism": mechanism}
