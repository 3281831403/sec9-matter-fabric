"""Matter fabric records, ACL privileges and commissioning decisions.

A fabric record names two 64 bit identifiers, a vendor string and an access
control list.  Authorisation is ordered by privilege, the fabric state machine
is one way, and commissioning derives a key that binds both identifiers.
"""

from __future__ import annotations

import hashlib

FABRIC_FIELDS = ("fabric", "node", "vendor", "acl")
PRIVILEGES = ("view", "manage", "operate", "admin")
STATES = ("pending", "commissioned", "active", "removed")
EVENTS = ("commission", "activate", "remove")
TERMINAL_STATES = ("removed",)
_RANK = {"view": 1, "manage": 2, "operate": 3, "admin": 4}
_TRANSITIONS = {
    ("pending", "commission"): "commissioned",
    ("commissioned", "activate"): "active",
    ("commissioned", "remove"): "removed",
    ("active", "remove"): "removed",
}
_HEX = set("0123456789abcdef")
_DIGITS = set("0123456789")
_VENDOR_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-")
_ERROR = "invalid matter fabric input"

#: Targets are decimal values of at most five digits and at most 65535.
_TARGET_MAX = 65535
#: Passcodes are 1..8 digits without a leading zero, in [1, 99999998].
_PASSCODE_MAX = 99_999_998


def check_hex_id(value, width):
    """Return the canonical lower case identifier of exactly width digits."""
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    text = value.strip()
    if len(text) != width:
        raise ValueError(_ERROR)
    canonical = text.lower()
    if not set(canonical) <= _HEX:
        raise ValueError(_ERROR)
    return canonical


def parse_fabric(text):
    """Parse the fabric record; the ACL stays textual for the next stage."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    for segment in text.split(";"):
        part = segment.strip()
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        # A missing '=' separator, an empty key or an empty value (including an
        # empty segment such as a trailing or doubled semicolon) is illegal.
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key not in FABRIC_FIELDS:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
    for name in FABRIC_FIELDS:
        if name not in fields:
            raise ValueError(_ERROR)
    vendor = fields["vendor"].lower()
    if not 1 <= len(vendor) <= 32 or not set(vendor) <= _VENDOR_CHARS:
        raise ValueError(_ERROR)
    return {
        "fabric": check_hex_id(fields["fabric"], 16),
        "node": check_hex_id(fields["node"], 16),
        "vendor": vendor,
        "acl": fields["acl"],
    }


def parse_acl(text):
    """Parse comma separated privilege and target pairs, one per privilege."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    entries = []
    seen = set()
    for segment in text.split(","):
        part = segment.strip()
        if not part:
            raise ValueError(_ERROR)
        privilege, separator, target = part.partition(":")
        privilege = privilege.strip().lower()
        target = target.strip()
        if not separator or not privilege or not target:
            raise ValueError(_ERROR)
        if privilege not in PRIVILEGES:
            raise ValueError(_ERROR)
        if not target.isascii() or not target.isdigit() or not set(target) <= _DIGITS:
            raise ValueError(_ERROR)
        if len(target) > 5:
            raise ValueError(_ERROR)
        number = int(target)
        if not 0 <= number <= _TARGET_MAX:
            raise ValueError(_ERROR)
        if privilege in seen:
            raise ValueError(_ERROR)
        seen.add(privilege)
        entries.append((privilege, number))
    if not entries:
        raise ValueError(_ERROR)
    # Privilege high to low, then target ascending (each privilege is unique).
    return tuple(sorted(entries, key=lambda item: (-_RANK[item[0]], item[1])))


def authorize(have, required):
    """Return whether the held privilege covers the required privilege."""
    if have not in PRIVILEGES or required not in PRIVILEGES:
        raise ValueError(_ERROR)
    # Higher rank covers every lower rank; equal ranks pass as well.
    return _RANK[have] >= _RANK[required]


def fabric_state(state, event):
    """Return the next fabric state; removed is terminal."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL_STATES:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def _passcode(value):
    """Validate a commissioning passcode and return its integer value."""
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    if not value.isascii() or not value.isdigit() or not set(value) <= _DIGITS:
        raise ValueError(_ERROR)
    if len(value) > 8:
        raise ValueError(_ERROR)
    if len(value) > 1 and value[0] == "0":
        raise ValueError(_ERROR)
    number = int(value)
    if not 1 <= number <= _PASSCODE_MAX:
        raise ValueError(_ERROR)
    return number


def commission_key(fabric, node, passcode):
    """Derive the commissioning key from both identifiers and the passcode."""
    fabric_id = check_hex_id(fabric, 16)
    node_id = check_hex_id(node, 16)
    _passcode(passcode)
    # The separator cannot occur in any component (hex digits / decimal), so
    # every difference in any of the three inputs changes the digest.
    payload = "|".join((fabric_id, node_id, passcode))
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def evaluate(text, ctx):
    """Walk parse, acl, authorise, state, key and settle in fixed order.

    The stages run in the mandated order ``parse -> acl -> auth -> state ->
    key -> settle``; a failure stops the pipeline.  Key material and the
    successor state are only committed at settle, so an authorisation or state
    failure can never leak a key or a later state.  The result is a pure
    function of its inputs, so repeated acceptance is identical.
    """
    result = {
        "verdict": "none",
        "stage": "parse",
        "reason": "malformed",
        "key": None,
        "state": None,
        "entry": None,
    }
    if not isinstance(ctx, dict):
        return result

    # Stage 1: parse and validate the four record fields.
    try:
        fabric = parse_fabric(text)
    except (ValueError, TypeError):
        return result

    current_state = ctx.get("state")
    event = ctx.get("event")
    # Held results echo the incoming state; the settled state replaces it only
    # once the pipeline reaches settle.
    result["state"] = current_state

    # Stage 2: parse and validate the access control table.
    result["stage"] = "acl"
    result["reason"] = "bad_acl"
    try:
        acl = parse_acl(fabric["acl"])
    except (ValueError, TypeError):
        return result

    # Stage 3: find the ACL entry naming the target and authorise it.
    result["stage"] = "auth"
    result["reason"] = "no_entry"
    try:
        target = ctx["target"]
        required = ctx["required"]
    except (KeyError, TypeError):
        return result

    entry = None
    for privilege, number in acl:
        if number == target:
            entry = privilege
    if entry is None:
        return result

    result["entry"] = entry
    result["reason"] = "denied"
    # An unknown privilege raises ValueError, as specified.
    if not authorize(entry, required):
        return result

    # Stage 4: advance the state machine before any key is derived.
    result["stage"] = "state"
    result["reason"] = "bad_transition"
    try:
        settled = fabric_state(current_state, event)
    except ValueError:
        return result

    # Stage 5: derive the debugging/commissioning key.
    result["stage"] = "key"
    result["reason"] = "bad_key"
    try:
        key = commission_key(fabric["fabric"], fabric["node"], ctx["passcode"])
    except (ValueError, KeyError, TypeError):
        return result

    # Stage 6: settle and commit the outputs.
    result["key"] = key
    result["state"] = settled
    result["verdict"] = "allow"
    result["stage"] = "settle"
    result["reason"] = ""
    return result
