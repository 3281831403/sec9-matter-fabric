"""Public smoke tests for Matter fabric handling."""

from __future__ import annotations

import hashlib

import pytest

from matter_fabric import (
    authorize,
    check_hex_id,
    commission_key,
    evaluate,
    fabric_state,
    parse_acl,
    parse_fabric,
)

FABRIC = "aabbccddeeff0011"
NODE = "0011223344556677"
FAB = "fabric=AABBCCDDEEFF0011; node=0011223344556677; vendor=Acme; acl=admin:3,view:4"
PASSCODE = "12345678"


def held(stage, reason, state=None, key=None, entry=None):
    return {
        "verdict": "none",
        "stage": stage,
        "reason": reason,
        "key": key,
        "state": state,
        "entry": entry,
    }


def ctx(**overrides):
    base = {"target": 3, "required": "view", "state": "pending",
            "event": "commission", "passcode": PASSCODE}
    base.update(overrides)
    return base


def test_fabric_record_is_strict() -> None:
    parsed = parse_fabric(FAB)
    assert parsed["fabric"] == FABRIC
    assert parsed["node"] == NODE
    assert parsed["vendor"] == "acme"
    assert parsed["acl"] == "admin:3,view:4"
    with pytest.raises(ValueError):
        parse_fabric(FAB + "; vendor=Other")
    with pytest.raises(ValueError):
        parse_fabric(FAB + "; role=admin")
    with pytest.raises(ValueError):
        check_hex_id("aabbccddeeff001", 16)
    with pytest.raises(ValueError):
        check_hex_id("z" * 16, 16)


def test_acl_entries_are_unique_and_sorted() -> None:
    assert parse_acl("view:4,admin:3") == (("admin", 3), ("view", 4))
    assert parse_acl("admin:3") == (("admin", 3),)
    with pytest.raises(ValueError):
        parse_acl("view:1,view:2")
    with pytest.raises(ValueError):
        parse_acl("owner:1")
    with pytest.raises(ValueError):
        parse_acl("view:70000")
    with pytest.raises(ValueError):
        parse_acl("")


def test_authorisation_is_ordered() -> None:
    assert authorize("admin", "view") is True
    assert authorize("admin", "admin") is True
    assert authorize("operate", "admin") is False
    assert authorize("view", "manage") is False
    with pytest.raises(ValueError):
        authorize("root", "view")


def test_state_machine_and_commission_key() -> None:
    assert fabric_state("pending", "commission") == "commissioned"
    assert fabric_state("commissioned", "activate") == "active"
    assert fabric_state("active", "remove") == "removed"
    with pytest.raises(ValueError):
        fabric_state("removed", "commission")
    with pytest.raises(ValueError):
        fabric_state("pending", "activate")
    expected = hashlib.sha256(
        "|".join((FABRIC, NODE, PASSCODE)).encode("ascii")).hexdigest()
    assert commission_key(FABRIC, NODE, PASSCODE) == expected
    assert commission_key("ffffffffffffffff", NODE, PASSCODE) != expected
    with pytest.raises(ValueError):
        commission_key(FABRIC, NODE, "0")
    with pytest.raises(ValueError):
        commission_key(FABRIC, NODE, "0123")


def test_pipeline_allow_deny_and_atomicity() -> None:
    expected_key = hashlib.sha256(
        "|".join((FABRIC, NODE, PASSCODE)).encode("ascii")).hexdigest()
    assert evaluate(FAB, ctx()) == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "key": expected_key,
        "state": "commissioned",
        "entry": "admin",
    }
    assert evaluate(FAB, ctx(target=9)) == held("auth", "no_entry", "pending")
    assert evaluate(FAB, ctx(target=4, required="operate")) == held(
        "auth", "denied", "pending", entry="view")
    assert evaluate(FAB, ctx(event="activate")) == held(
        "state", "bad_transition", "pending", entry="admin")
    assert evaluate(FAB, ctx(passcode="0001")) == held(
        "key", "bad_key", "pending", entry="admin")