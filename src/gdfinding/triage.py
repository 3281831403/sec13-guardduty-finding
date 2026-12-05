"""GuardDuty finding triage: dedupe, suppression rules, severity bands and ranking."""

from __future__ import annotations

import re

ERROR = "invalid guardduty finding request"
STAGES = ("findings", "dedupe", "suppress", "score", "order", "verdict")
BANDS = ("low", "medium", "high", "critical")
FIELDS = ("type", "account", "resource")
OPS = ("equals", "contains", "prefix")
MAX_FINDINGS = 8
MAX_RULES = 4
MAX_CRITERIA = 4
MAX_TEXT = 128
MAX_TIME = 10**10


def _text(value, limit=MAX_TEXT):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _like(pattern, value):
    out = []
    for char in pattern:
        out.append(".*" if char == "*" else re.escape(char))
    return re.search("".join(out), value, re.IGNORECASE | re.DOTALL) is not None


def _field_value(finding, field):
    return finding[field]


def _criterion_true(criterion, finding):
    field = criterion["field"]
    op = criterion["op"]
    expected = criterion["value"]
    actual = _field_value(finding, field)
    if op == "equals":
        return actual.lower() == expected.lower()
    if op == "contains":
        if "*" in expected:
            return _like(expected, actual)
        return expected.lower() in actual.lower()
    if op == "prefix":
        return actual.lower().startswith(expected.lower())
    raise ValueError(ERROR)


def profile():
    """Report the vocabulary, the budgets and the stage order."""
    return {
        "stages": list(STAGES),
        "bands": list(BANDS),
        "fields": list(FIELDS),
        "ops": list(OPS),
        "max_findings": MAX_FINDINGS,
        "max_rules": MAX_RULES,
        "max_criteria": MAX_CRITERIA,
    }


def parse_findings(findings):
    """Validate the finding list."""
    if not isinstance(findings, (list, tuple)) or not 1 <= len(findings) <= MAX_FINDINGS:
        raise ValueError(ERROR)
    parsed = []
    for item in findings:
        if not isinstance(item, dict):
            raise ValueError(ERROR)
        allowed = {"id", "type", "severity", "account", "resource", "updated", "archived"}
        if set(item) != allowed:
            raise ValueError(ERROR)
        ident = _text(item["id"], 16)
        if not re.fullmatch(r"fd-[0-9]{1,6}", ident):
            raise ValueError(ERROR)
        version = item["severity"]
        if isinstance(version, bool) or not isinstance(version, (int, float)):
            raise ValueError(ERROR)
        if not 0.1 <= float(version) <= 10.0:
            raise ValueError(ERROR)
        account = _text(item["account"], 12)
        if len(account) != 12 or not account.isdigit():
            raise ValueError(ERROR)
        archived = item["archived"]
        if not isinstance(archived, bool):
            raise ValueError(ERROR)
        parsed.append(
            {
                "id": ident,
                "type": _text(item["type"], MAX_TEXT),
                "severity": float(version),
                "account": account,
                "resource": _text(item["resource"], MAX_TEXT),
                "updated": _count(item["updated"], 0, MAX_TIME),
                "archived": archived,
            }
        )
    return {
        "state": "findings",
        "stage": "findings",
        "stages": list(STAGES[:1]),
        "findings": parsed,
    }


def dedupe_findings(state):
    """Keep the freshest record per identifier and type."""
    if not isinstance(state, dict) or state.get("state") != "findings":
        return state
    groups = {}
    for item in state["findings"]:
        marker = (item["id"], item["type"])
        current = groups.get(marker)
        if current is None:
            groups[marker] = item
        elif item["updated"] > current["updated"]:
            groups[marker] = item
        elif item["updated"] == current["updated"] and item["severity"] > current["severity"]:
            groups[marker] = item
    kept = sorted(groups.values(), key=lambda item: (item["id"], item["type"]))
    out = dict(state)
    out["kept"] = kept
    out["state"] = "dedupe"
    out["stage"] = "dedupe"
    out["stages"] = list(STAGES[:2])
    return out


def apply_suppressions(state, rules, now):
    """Mark the findings that a live suppression rule covers."""
    if not isinstance(state, dict) or state.get("state") != "dedupe":
        return state
    _count(now, 0, MAX_TIME)
    if not isinstance(rules, (list, tuple)) or len(rules) > MAX_RULES:
        raise ValueError(ERROR)
    checked = []
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) - {"id", "criteria", "expires"} or "id" not in rule or "criteria" not in rule:
            raise ValueError(ERROR)
        ident = _text(rule["id"], 16)
        if not re.fullmatch(r"sup-[0-9]{1,6}", ident):
            raise ValueError(ERROR)
        raw = rule["criteria"]
        if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_CRITERIA:
            raise ValueError(ERROR)
        criteria = []
        for criterion in raw:
            if not isinstance(criterion, dict) or set(criterion) != {"field", "op", "value"}:
                raise ValueError(ERROR)
            field = criterion["field"]
            op = criterion["op"]
            if field not in FIELDS or op not in OPS:
                raise ValueError(ERROR)
            criteria.append({"field": field, "op": op, "value": _text(criterion["value"], MAX_TEXT)})
        expires = rule.get("expires")
        if expires is not None:
            expires = _count(expires, 0, MAX_TIME)
        checked.append({"id": ident, "criteria": criteria, "expires": expires})
    marked = []
    for item in state["kept"]:
        suppressed = False
        for rule in checked:
            if rule["expires"] is not None and rule["expires"] <= now:
                continue
            if all(_criterion_true(criterion, item) for criterion in rule["criteria"]):
                suppressed = True
                break
        entry = dict(item)
        entry["suppressed"] = suppressed
        marked.append(entry)
    out = dict(state)
    out["rules"] = checked
    out["marked"] = marked
    out["state"] = "suppress"
    out["stage"] = "suppress"
    out["stages"] = list(STAGES[:3])
    return out


def classify_severity(state):
    """Place every finding in a severity band."""
    if not isinstance(state, dict) or state.get("state") != "suppress":
        return state
    scored = []
    for item in state["marked"]:
        value = item["severity"]
        if value >= 9.0:
            band = "critical"
        elif value >= 7.0:
            band = "high"
        elif value >= 4.0:
            band = "medium"
        else:
            band = "low"
        entry = dict(item)
        entry["band"] = band
        scored.append(entry)
    out = dict(state)
    out["scored"] = scored
    out["state"] = "score"
    out["stage"] = "score"
    out["stages"] = list(STAGES[:4])
    return out


def rank_findings(state):
    """Rank the active findings by severity, recency and identifier."""
    if not isinstance(state, dict) or state.get("state") != "score":
        return state
    active = [
        item
        for item in state["scored"]
        if not item["suppressed"] and not item["archived"]
    ]
    active.sort(key=lambda item: (-item["severity"], -item["updated"], item["id"], item["type"]))
    out = dict(state)
    out["active"] = active
    out["state"] = "order"
    out["stage"] = "order"
    out["stages"] = list(STAGES[:5])
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "active": [],
        "suppressed": [],
        "counts": {},
        "total": 0,
    }


def triage(findings, rules=(), now=0):
    """Walk findings, dedupe, suppress, score, order and verdict."""
    try:
        parsed = parse_findings(findings)
    except ValueError:
        return _reject("findings", "findings_malformed")
    try:
        deduped = dedupe_findings(parsed)
    except ValueError:
        return _reject("dedupe", "dedupe_refused")
    try:
        marked = apply_suppressions(deduped, rules, now)
    except ValueError:
        return _reject("suppress", "rules_malformed")
    try:
        scored = classify_severity(marked)
    except ValueError:
        return _reject("score", "score_refused")
    try:
        ranked = rank_findings(scored)
    except ValueError:
        return _reject("order", "order_refused")
    active = ranked["active"]
    counts = {band: 0 for band in BANDS}
    for item in active:
        counts[item["band"]] += 1
    return {
        "state": "triaged",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "active": [
            {
                "id": item["id"],
                "type": item["type"],
                "severity": item["severity"],
                "band": item["band"],
            }
            for item in active
        ],
        "suppressed": sorted(item["id"] for item in ranked["scored"] if item["suppressed"]),
        "counts": counts,
        "total": len(active),
    }