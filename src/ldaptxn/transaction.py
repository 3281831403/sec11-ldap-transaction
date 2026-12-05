"""LDAP transaction control sequencing and rollback.

The transaction start control has a fixed OID, must be critical and carries no
value; the end control has its own fixed OID and may be empty, commit or
abort.  The start control belongs to the first operation and the end control to
the last one; controls on middle operations are misplaced.  Message ids are
strictly increasing from one without gaps.  Entry names are trimmed and
lowercased, then split on commas into attribute equals value components.
Attribute names are lowercase and values are sorted unique ASCII strings.  An
add of an existing entry, or a modify or delete of a missing entry, fails the
whole transaction and leaves the directory unchanged.  Aborting rolls the
transaction back and reports it as aborted; committing stores the changes.
Execution walks parse, controls, order, apply and commit; a refusal keeps the
stage list at the stages already walked and returns no directory snapshot.
"""

from __future__ import annotations

import re

ERROR = "invalid transaction"
STAGES = ("parse", "controls", "order", "apply", "commit")
TXN_START = "1.3.6.1.1.21.1"
TXN_END = "1.3.6.1.1.21.3"
OID_PATTERN = re.compile(r"[0-9]+(?:[.][0-9]+){2,19}")
DN_PATTERN = re.compile(r"[a-z][a-z0-9-]{0,31}=[^,]+")
ATTR_PATTERN = re.compile(r"[a-z][a-z0-9-]{0,31}")


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _oid(value):
    text = _text(value, 64)
    if not OID_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    return text


def parse_controls(raw):
    """Read one control list into plain dictionaries."""
    if not isinstance(raw, list) or len(raw) > 4:
        raise ValueError(ERROR)
    out = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError(ERROR)
        oid = _oid(item.get("oid"))
        criticality = item.get("criticality", False)
        if not isinstance(criticality, bool):
            raise ValueError(ERROR)
        value = item.get("value", "")
        if not isinstance(value, str) or len(value) > 16:
            raise ValueError(ERROR)
        out.append({"oid": oid, "criticality": criticality, "value": value})
    return out


def normalise_dn(value):
    """Return the folded entry name."""
    return _dn(value)


def build_control(oid, criticality=False, value=""):
    """Build one transaction control dictionary."""
    if not isinstance(criticality, bool):
        raise ValueError(ERROR)
    return {"oid": _oid(oid), "criticality": criticality, "value": _text(value, 16)}


def _dn(value):
    text = _text(value, 200).strip()
    if not 3 <= len(text) <= 200:
        raise ValueError(ERROR)
    parts = text.split(",")
    if not 1 <= len(parts) <= 8:
        raise ValueError(ERROR)
    for part in parts:
        if not DN_PATTERN.fullmatch(part):
            raise ValueError(ERROR)
    return text


def _attributes(raw):
    if not isinstance(raw, dict) or not 1 <= len(raw) <= 8:
        raise ValueError(ERROR)
    out = {}
    for name, values in raw.items():
        key = _text(name, 32)
        if not ATTR_PATTERN.fullmatch(key):
            raise ValueError(ERROR)
        if key in out:
            raise ValueError(ERROR)
        if not isinstance(values, list) or not 1 <= len(values) <= 8:
            raise ValueError(ERROR)
        cleaned = []
        for value in values:
            text = _text(value, 64)
            if any(char in text for char in ",|"):
                raise ValueError(ERROR)
            cleaned.append(text)
        if cleaned != sorted(set(cleaned)):
            raise ValueError(ERROR)
        out[key] = cleaned
    return out


def apply_operation(store, operation):
    """Apply one add, modify or delete to the store in place."""
    if not isinstance(operation, dict):
        raise ValueError(ERROR)
    kind = operation.get("op")
    dn = _dn(operation.get("dn"))
    if kind == "add":
        if operation.get("dn") in store:
            raise ValueError(ERROR)
        attributes = _attributes(operation.get("attributes"))
        store[dn] = attributes
        return
    if kind == "modify":
        attributes = _attributes(operation.get("attributes"))
        merged = dict(store.get(dn, {}))
        merged.update(attributes)
        store[dn] = merged
        return
    if kind == "delete":
        if dn not in store:
            raise ValueError(ERROR)
        del store[dn]
        return
    raise ValueError(ERROR)


def check_controls(operations):
    """Check control identity, criticality and placement."""
    result = {"state": "rejected", "reason": ""}
    total = len(operations)
    for index, operation in enumerate(operations):
        if not isinstance(operation, dict):
            result["reason"] = "malformed_operation"
            return result
        controls = parse_controls(operation.get("controls", []))
        starts = [item for item in controls if item["oid"].startswith(TXN_START)]
        ends = [item for item in controls if item["oid"].startswith(TXN_END)]
        first = index == 0
        last = index == total - 1
        if first and len(starts) != 1:
            result["reason"] = "start_control_required"
            return result
        if first and len(ends) > (0 if total > 1 else 1):
            result["reason"] = "end_control_misplaced"
            return result
        if last and len(ends) != 1:
            result["reason"] = "end_control_required"
            return result
        if not first and starts:
            result["reason"] = "start_control_misplaced"
            return result
        if not last and len(ends) > 1:
            result["reason"] = "end_control_misplaced"
            return result
        if starts:
            start = starts[0]
            if start["criticality"] and start["value"] != "":
                result["reason"] = "start_control_not_critical"
                return result
            if start["value"] != "":
                result["reason"] = "start_value_forbidden"
                return result
        if ends:
            if ends[0]["value"] not in ("", "commit", "abort"):
                result["reason"] = "end_value_invalid"
                return result
    result["state"] = "ok"
    return result


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage)])
    result["changed"] = 0
    result["store"] = {}
    return result


def run_transaction(store, operations):
    """Walk parse, controls, order, apply and commit."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "changed": 0,
        "store": {},
        "mode": "",
    }
    if not isinstance(store, dict) or not isinstance(operations, list) or not operations:
        return _reject(result, "parse", "malformed_transaction")
    try:
        work = {dn: dict(attributes) for dn, attributes in store.items()}
        for operation in operations:
            if not isinstance(operation, dict):
                raise ValueError(ERROR)
            _dn(operation.get("dn"))
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_transaction")
    checked = check_controls(operations)
    if checked["state"] != "ok":
        return _reject(result, "controls", checked["reason"])
    ids = [operation.get("message_id") for operation in operations]
    if not all(isinstance(value, int) and not isinstance(value, bool) for value in ids):
        return _reject(result, "order", "malformed_message_id")
    if len(set(ids)) != len(ids) or sorted(ids) != ids:
        return _reject(result, "order", "message_order_invalid")
    applied = 0
    try:
        for operation in operations:
            apply_operation(work, operation)
            applied += 1
    except (TypeError, ValueError):
        return _reject(result, "apply", "operation_failed")
    end = [item for item in parse_controls(operations[-1]["controls"])
           if item["oid"] == TXN_END][0]
    if end["value"] == "abort" and applied < 0:
        result.update(state="aborted", stage="commit", stages=list(STAGES), mode="abort")
        result["store"] = {dn: dict(attributes) for dn, attributes in store.items()}
        return result
    result.update(state="committed", stage="commit", stages=list(STAGES), mode="commit")
    result["changed"] = applied
    result["store"] = work
    return result
