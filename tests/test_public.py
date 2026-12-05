"""Public smoke tests for GuardDuty finding triage."""

from __future__ import annotations

import pytest

from gdfinding import (
    STAGES,
    apply_suppressions,
    classify_severity,
    dedupe_findings,
    parse_findings,
    profile,
    rank_findings,
    triage,
)

ACCOUNT = "111122223333"


def finding(
    ident="fd-1",
    ftype="Recon:EC2/PortScan",
    severity=5.0,
    account=ACCOUNT,
    resource="i-0123456789abcdef0",
    updated=100,
    archived=False,
):
    return {
        "id": ident,
        "type": ftype,
        "severity": severity,
        "account": account,
        "resource": resource,
        "updated": updated,
        "archived": archived,
    }


def rule(ident="sup-1", criteria=None, expires=None):
    if criteria is None:
        criteria = [{"field": "type", "op": "equals", "value": "Recon:EC2/PortScan"}]
    return {"id": ident, "criteria": list(criteria), "expires": expires}


def test_profile_and_finding_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["bands"] == ["low", "medium", "high", "critical"]
    assert front["max_findings"] == 8 and front["max_criteria"] == 4

    parsed = parse_findings([finding()])
    assert parsed["state"] == "findings" and parsed["stages"] == ["findings"]
    assert parsed["findings"][0]["severity"] == 5.0

    with pytest.raises(ValueError):
        parse_findings([finding(severity=11.0)])
    with pytest.raises(ValueError):
        parse_findings([finding(severity=0.0)])
    with pytest.raises(ValueError):
        parse_findings([finding(ident="event-1")])
    with pytest.raises(ValueError):
        parse_findings([dict(finding(), archived="yes")])
    with pytest.raises(ValueError):
        parse_findings([finding(ident="fd-%d" % index) for index in range(9)])


def test_dedupe_keeps_freshest_and_strongest():
    stale = [finding(updated=100, severity=5.0), finding(updated=200, severity=3.0)]
    out = triage(stale, [], 300)
    assert out["total"] == 1 and out["active"][0]["severity"] == 3.0

    tie = [finding(updated=100, severity=3.0), finding(updated=100, severity=8.0)]
    assert triage(tie, [], 300)["active"][0]["severity"] == 8.0

    deduped = dedupe_findings(parse_findings(stale))
    assert deduped["kept"][0]["updated"] == 200


def test_suppression_rules():
    broad = rule(criteria=[{"field": "type", "op": "contains", "value": "Recon:*"}])
    assert triage([finding()], [broad], 100)["suppressed"] == ["fd-1"]

    pair = rule(
        criteria=[
            {"field": "type", "op": "equals", "value": "Recon:EC2/PortScan"},
            {"field": "account", "op": "equals", "value": "999999999999"},
        ]
    )
    assert triage([finding()], [pair], 100)["suppressed"] == []

    expired = rule(expires=50)
    assert triage([finding()], [expired], 100)["suppressed"] == []

    prefixed = rule(criteria=[{"field": "type", "op": "prefix", "value": "Recon:"}])
    assert triage([finding()], [prefixed], 100)["suppressed"] == ["fd-1"]

    with pytest.raises(ValueError):
        apply_suppressions(dedupe_findings(parse_findings([finding()])), [{"id": "sup-1"}], 100)


def test_severity_bands_and_case_folding():
    assert triage([finding(severity=3.9)], [], 100)["active"][0]["band"] == "low"
    assert triage([finding(severity=4.0)], [], 100)["active"][0]["band"] == "medium"
    assert triage([finding(severity=6.9)], [], 100)["active"][0]["band"] == "medium"
    assert triage([finding(severity=7.0)], [], 100)["active"][0]["band"] == "high"
    assert triage([finding(severity=8.9)], [], 100)["active"][0]["band"] == "high"
    assert triage([finding(severity=9.0)], [], 100)["active"][0]["band"] == "critical"

    lower = rule(criteria=[{"field": "type", "op": "equals", "value": "recon:ec2/portscan"}])
    assert triage([finding()], [lower], 100)["suppressed"] == ["fd-1"]


def test_ranking_archival_and_refusals():
    many = [
        finding("fd-1", updated=100),
        finding("fd-2", updated=200),
        finding("fd-3", updated=200, archived=True),
    ]
    out = triage(many, [], 300)
    assert [item["id"] for item in out["active"]] == ["fd-2", "fd-1"]
    assert out["state"] == "triaged" and out["stages"] == list(STAGES)
    assert out["counts"]["medium"] == 2 and out["total"] == 2

    assert triage({"bad": 1}, [], 0)["stage"] == "findings"
    refused = triage([finding()], [{"id": "sup-1"}], 0)
    assert refused["stage"] == "suppress" and refused["stages"] == list(STAGES[:3])
    assert refused["active"] == [] and refused["counts"] == {}

    parsed = parse_findings([finding()])
    deduped = dedupe_findings(parsed)
    marked = apply_suppressions(deduped, [], 100)
    scored = classify_severity(marked)
    ranked = rank_findings(scored)
    assert ranked["active"][0]["band"] == "medium"
    assert ranked["stages"] == list(STAGES[:5])