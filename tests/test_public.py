"""Public smoke tests for LDAP transactions."""

from __future__ import annotations

import pytest

from ldaptxn import (
    STAGES,
    TXN_END,
    TXN_START,
    apply_operation,
    check_controls,
    parse_controls,
    run_transaction,
)

START = {"oid": TXN_START, "criticality": True, "value": ""}
STOP = {"oid": TXN_END, "criticality": False, "value": ""}
ABORT = {"oid": TXN_END, "criticality": False, "value": "abort"}
BASE = {"cn=ann,dc=example": {"cn": ["Ann"], "mail": ["ann@example.org"]}}


def operation(kind, dn, attributes=None, mid=1, controls=None):
    item = {"message_id": mid, "op": kind, "dn": dn}
    if attributes is not None:
        item["attributes"] = attributes
    if controls is not None:
        item["controls"] = controls
    return item


def transaction(middle=None, end=None, first=None):
    first = first or START
    end = end or STOP
    items = [operation("add", "cn=bob,dc=example", {"cn": ["Bob"]}, 1, [first])]
    for item in middle or []:
        items.append(item)
    items.append(operation("modify", "cn=ann,dc=example", {"mail": ["a@x"]},
                           len(items) + 1, [end]))
    return items


def test_controls_parse_and_match_exactly() -> None:
    parsed = parse_controls([START])
    assert parsed == [{"oid": TXN_START, "criticality": True, "value": ""}]
    assert check_controls(transaction(first={"oid": TXN_START + "0", "criticality": True,
                                             "value": ""}))["reason"] == "start_control_required"
    with pytest.raises(ValueError):
        parse_controls([{"oid": "1.3", "criticality": True, "value": ""}])
    with pytest.raises(ValueError):
        parse_controls([{"oid": TXN_START, "criticality": "yes", "value": ""}])


def test_controls_are_placed_and_ordered() -> None:
    assert check_controls(transaction())["state"] == "ok"
    assert check_controls(transaction(first={"oid": TXN_START, "criticality": False, "value": ""}))[
        "reason"] == "start_control_not_critical"
    middle = operation("modify", "cn=ann,dc=example", {"mail": ["b@x"]}, 2, [START])
    assert check_controls(transaction(middle=[middle]))["reason"] == "start_control_misplaced"
    assert check_controls(transaction(end=ABORT))["state"] == "ok"


def test_entry_and_attribute_normalisation() -> None:
    store = {}
    apply_operation(store, operation("add", " CN=Bob,DC=Example ", {"CN": ["Bob"]}))
    assert list(store) == ["cn=bob,dc=example"]
    assert store["cn=bob,dc=example"] == {"cn": ["Bob"]}
    with pytest.raises(ValueError):
        apply_operation(store, operation("add", "cn=bob,dc=example", {"cn": ["Bob"]}))
    with pytest.raises(ValueError):
        apply_operation(store, operation("modify", "cn=missing,dc=example", {"cn": ["X"]}))
    with pytest.raises(ValueError):
        apply_operation(store, operation("add", "cn=dup,dc=example", {"cn": ["a", "a"]}))
    with pytest.raises(ValueError):
        apply_operation(store, operation("add", "bad dn", {"cn": ["a"]}))


def test_operations_roll_back_on_failure() -> None:
    items = [operation("add", "cn=bob,dc=example", {"cn": ["Bob"]}, 1, [START]),
             operation("add", "cn=ann,dc=example", {"cn": ["Clash"]}, 2, [STOP])]
    result = run_transaction(BASE, items)
    assert result["state"] == "rejected"
    assert result["stage"] == "apply"
    assert result["reason"] == "operation_failed"
    assert result["stages"] == ["parse", "controls", "order", "apply"]
    assert result["store"] == {}
    assert result["changed"] == 0


def test_transaction_commits_or_aborts() -> None:
    done = run_transaction(BASE, transaction())
    assert done["state"] == "committed"
    assert done["stage"] == "commit"
    assert done["stages"] == list(STAGES)
    assert done["changed"] == 2
    assert sorted(done["store"]) == ["cn=ann,dc=example", "cn=bob,dc=example"]
    assert done["store"]["cn=ann,dc=example"]["mail"] == ["a@x"]
    assert BASE["cn=ann,dc=example"]["mail"] == ["ann@example.org"]
    aborted = run_transaction(BASE, transaction(end=ABORT))
    assert aborted["state"] == "aborted"
    assert aborted["changed"] == 0
    assert aborted["store"] == BASE
    broken = run_transaction(BASE, transaction(first={"oid": TXN_START, "criticality": False,
                                                     "value": ""}))
    assert broken["stage"] == "controls"
    assert broken["stages"] == ["parse", "controls"]
    assert broken["store"] == {}
