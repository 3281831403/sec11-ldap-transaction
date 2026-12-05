"""LDAP transaction control sequencing and rollback.

A transaction starts with exactly one start control on the first operation and
ends with exactly one end control on the last operation.  Both controls are
identified by their registered OID and the OID has to match exactly: a shared
prefix is not enough.  The start control must be critical and carry an empty
value.  The end control value is one of empty, ``commit`` or ``abort``.  Middle
operations must not carry either transaction control.

Message ids are the consecutive integers ``1..n``.

Entry names are trimmed and lowercased, then split on commas; every component
must be a non-empty attribute equals value pair and the whole name is three to
two hundred characters long.  Attribute names are lowercased and follow the
lowercase letter, alphanumeric and hyphen shape; an attribute carries one to
eight values, sorted lexicographically without duplicates, each one to sixty
four characters long.

An add of an existing entry, or a modify or delete of a missing entry, fails
the whole transaction and leaves the directory unchanged.  Aborting rolls every
already applied operation back and reports the transaction as aborted;
committing (or leaving the end value empty) stores the changes and reports one
change per successful operation.

Execution walks the stages parse, controls, order, apply and commit.  A refusal
keeps the list of stages walked so far and never returns a directory snapshot.
"""

from __future__ import annotations

import re

ERROR = "invalid transaction"
STAGES = ("parse", "controls", "order", "apply", "commit")
TXN_START = "1.3.6.1.1.21.1"
TXN_END = "1.3.6.1.1.21.3"
OID_PATTERN = re.compile(r"[0-9]+(?:[.][0-9]+){2,}")
DN_PATTERN = re.compile(r"[a-z][a-z0-9-]*=[^,]+")
ATTR_PATTERN = re.compile(r"[a-z][a-z0-9-]*")
OPERATIONS = ("add", "modify", "delete")


def _string(value):
    """Require a plain string."""
    if not isinstance(value, str):
        raise ValueError(ERROR)
    return value


def _sized(value, minimum, maximum):
    text = _string(value)
    if not minimum <= len(text) <= maximum:
        raise ValueError(ERROR)
    return text


def _oid(value):
    text = _string(value)
    if not OID_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    return text


def parse_controls(raw):
    """Read one control list into plain dictionaries."""
    if not isinstance(raw, list):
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
        if not isinstance(value, str):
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
    if not isinstance(value, str):
        raise ValueError(ERROR)
    return {"oid": _oid(oid), "criticality": criticality, "value": value}


def _dn(value):
    """Trim, lowercase and validate one entry name."""
    text = _string(value).strip().lower()
    if not 3 <= len(text) <= 200:
        raise ValueError(ERROR)
    parts = text.split(",")
    if not parts:
        raise ValueError(ERROR)
    for part in parts:
        if not part or not DN_PATTERN.fullmatch(part):
            raise ValueError(ERROR)
    return text


def _attributes(raw):
    """Lowercase attribute names and validate their values."""
    if not isinstance(raw, dict) or not raw:
        raise ValueError(ERROR)
    out = {}
    for name, values in raw.items():
        key = _string(name).lower()
        if not ATTR_PATTERN.fullmatch(key):
            raise ValueError(ERROR)
        if key in out:
            raise ValueError(ERROR)
        if not isinstance(values, list) or not 1 <= len(values) <= 8:
            raise ValueError(ERROR)
        cleaned = []
        for value in values:
            cleaned.append(_sized(value, 1, 64))
        if len(set(cleaned)) != len(cleaned) or cleaned != sorted(cleaned):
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
        attributes = _attributes(operation.get("attributes"))
        if dn in store:
            raise ValueError(ERROR)
        store[dn] = attributes
        return
    if kind == "modify":
        attributes = _attributes(operation.get("attributes"))
        if dn not in store:
            raise ValueError(ERROR)
        merged = {name: list(values) for name, values in store[dn].items()}
        merged.update(attributes)
        store[dn] = merged
        return
    if kind == "delete":
        if dn not in store:
            raise ValueError(ERROR)
        del store[dn]
        return
    raise ValueError(ERROR)


def _parse_operation(operation):
    """Validate the structural shape of one operation."""
    if not isinstance(operation, dict):
        raise ValueError(ERROR)
    kind = operation.get("op")
    if kind not in OPERATIONS:
        raise ValueError(ERROR)
    _dn(operation.get("dn"))
    if kind in ("add", "modify"):
        _attributes(operation.get("attributes"))


def check_controls(operations):
    """Check control identity, criticality and placement."""
    result = {"state": "rejected", "reason": ""}
    if not isinstance(operations, list) or not operations:
        result["reason"] = "malformed_transaction"
        return result
    total = len(operations)
    for index, operation in enumerate(operations):
        if not isinstance(operation, dict):
            result["reason"] = "malformed_operation"
            return result
        try:
            controls = parse_controls(operation.get("controls", []))
        except ValueError:
            result["reason"] = "malformed_control"
            return result
        starts = [item for item in controls if item["oid"] == TXN_START]
        ends = [item for item in controls if item["oid"] == TXN_END]
        first = index == 0
        last = index == total - 1
        if first and len(starts) != 1:
            result["reason"] = "start_control_required"
            return result
        if last and len(ends) != 1:
            result["reason"] = "end_control_required"
            return result
        if not first and starts:
            result["reason"] = "start_control_misplaced"
            return result
        if not last and ends:
            result["reason"] = "end_control_misplaced"
            return result
        for start in starts:
            if not start["criticality"]:
                result["reason"] = "start_control_not_critical"
                return result
            if start["value"] != "":
                result["reason"] = "start_value_forbidden"
                return result
        for end in ends:
            if end["value"] not in ("", "commit", "abort"):
                result["reason"] = "end_value_invalid"
                return result
    result["state"] = "ok"
    return result


def _copy_store(store):
    return {dn: {name: list(values) for name, values in attributes.items()}
            for dn, attributes in store.items()}


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["changed"] = 0
    result["store"] = {}
    result["mode"] = ""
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
        work = _copy_store(store)
        for operation in operations:
            _parse_operation(operation)
    except (AttributeError, TypeError, ValueError):
        return _reject(result, "parse", "malformed_transaction")

    checked = check_controls(operations)
    if checked["state"] != "ok":
        return _reject(result, "controls", checked["reason"])

    ids = [operation.get("message_id") for operation in operations]
    if not all(isinstance(value, int) and not isinstance(value, bool) for value in ids):
        return _reject(result, "order", "malformed_message_id")
    if ids != list(range(1, len(ids) + 1)):
        return _reject(result, "order", "message_order_invalid")

    applied = 0
    try:
        for operation in operations:
            apply_operation(work, operation)
            applied += 1
    except (AttributeError, TypeError, ValueError):
        return _reject(result, "apply", "operation_failed")

    end = [item for item in parse_controls(operations[-1]["controls"])
           if item["oid"] == TXN_END][0]
    if end["value"] == "abort":
        result.update(state="aborted", stage="commit", stages=list(STAGES),
                      changed=0, mode="abort")
        result["store"] = _copy_store(store)
        return result
    result.update(state="committed", stage="commit", stages=list(STAGES),
                  changed=applied, mode="commit")
    result["store"] = work
    return result
