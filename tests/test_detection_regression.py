import json
from pathlib import Path
import subprocess
import sys

import pytest

from incidents import build_incidents
from main import read_fixture
from normalization import (
    normalize_entra_admin_password_reset,
    normalize_entra_signin,
    normalize_m365_forwarding_rule,
)
from risk_scoring import group_events_by_identity, load_rules, score_identities


ROOT = Path(__file__).resolve().parents[1]
ALEX = "b0000000-0000-4000-8000-000000000001"
ADMIN = "b0000000-0000-4000-8000-000000000002"


@pytest.fixture
def rules():
    return load_rules(ROOT / "rules.yaml")


@pytest.fixture
def scenario():
    directory = read_fixture("synthetic_identity_directory.json")
    return {
        "reset": normalize_entra_admin_password_reset(
            read_fixture("synthetic_entra_admin_password_reset.json")
        ),
        "sign_in": normalize_entra_signin(read_fixture("synthetic_entra_signin_success.json")),
        "forwarding": normalize_m365_forwarding_rule(
            read_fixture("synthetic_m365_inbox_forwarding_rule.json"), directory
        ),
    }


def score_batch(events, rules):
    return score_identities(group_events_by_identity(events), rules)


def test_correlated_activity_creates_one_incident_with_evidence(scenario, rules):
    incident, = build_incidents(score_batch(scenario.values(), rules))

    assert incident["affected_identity"] == ALEX
    assert incident["triggered_at"] == "2025-01-15T14:35:00Z"
    assert incident["risk_score"] == incident["risk_threshold"] == 45
    assert [
        (item["rule_id"], item["event_id"], item["risk_points"])
        for item in incident["contributions"]
    ] == [
        ("ENTRA-001", scenario["reset"]["event_id"], 10),
        ("EXCHANGE-001", scenario["forwarding"]["event_id"], 35),
    ]
    reset, sign_in, forwarding = incident["timeline"]
    assert reset["actor_id"] == ADMIN
    assert reset["target_id"] == sign_in["actor_id"] == forwarding["target_id"] == ALEX
    assert forwarding["forward_to"] == "archive@example.net"


def test_routine_reset_sign_in_and_internal_forwarding_do_not_alert(scenario, rules):
    internal = dict(scenario["forwarding"], forward_to="archive@STARKINDUSTRIES.COM")
    scores = score_batch([scenario["reset"], scenario["sign_in"], internal], rules)

    assert scores[ALEX]["risk_score"] == 10
    assert build_incidents(scores) == []


def test_activities_for_different_accounts_do_not_combine(scenario, rules):
    other_account = dict(scenario["forwarding"], actor_id=ADMIN, target_id=ADMIN)
    scores = score_batch([scenario["reset"], scenario["sign_in"], other_account], rules)

    assert scores[ALEX]["risk_score"] == 10
    assert scores[ADMIN]["risk_score"] == 35
    assert build_incidents(scores) == []


def test_interleaved_accounts_keep_incident_evidence_separate(scenario, rules):
    morgan = "b0000000-0000-4000-8000-000000000003"
    casey = "b0000000-0000-4000-8000-000000000004"
    alex_reset = scenario["reset"]
    alex_sign_in = scenario["sign_in"]
    alex_forwarding = scenario["forwarding"]
    morgan_reset = dict(
        alex_reset, event_id="morgan-reset", timestamp="2025-01-15T14:26:00Z", target_id=morgan
    )
    morgan_sign_in = dict(
        alex_sign_in, event_id="morgan-sign-in", timestamp="2025-01-15T14:32:00Z", actor_id=morgan
    )
    # Exchange can issue the same ID that Entra used for Alex's reset.
    morgan_forwarding = dict(
        alex_forwarding,
        event_id=alex_reset["event_id"],
        timestamp="2025-01-15T14:36:00Z",
        actor_id=ALEX,
        target_id=morgan,
    )
    casey_reset = dict(
        alex_reset, event_id="casey-reset", timestamp="2025-01-15T14:27:00Z", target_id=casey
    )
    casey_forwarding = dict(
        alex_forwarding,
        event_id="casey-forwarding",
        timestamp="2025-01-15T14:34:00Z",
        actor_id=casey,
        target_id=casey,
        forward_to="archive@starkindustries.com",
    )
    batch = [
        morgan_forwarding,
        casey_reset,
        alex_sign_in,
        alex_forwarding,
        morgan_reset,
        casey_forwarding,
        dict(alex_forwarding),
        morgan_sign_in,
        alex_reset,
    ]
    scores = score_batch(batch, rules)
    incidents = build_incidents(scores)

    assert {identity: report["risk_score"] for identity, report in scores.items()} == {
        ALEX: 45,
        morgan: 45,
        casey: 10,
    }
    assert len(incidents) == 2
    alex_incident, morgan_incident = incidents
    for incident, identity, timeline in (
        (alex_incident, ALEX, [alex_reset, alex_sign_in, alex_forwarding]),
        (morgan_incident, morgan, [morgan_reset, morgan_sign_in, morgan_forwarding]),
    ):
        reset, _, forwarding = timeline
        assert incident["affected_identity"] == identity
        assert incident["risk_score"] == 45
        assert incident["timeline"] == timeline
        assert [
            (item["source"], item["event_id"], item["risk_points"])
            for item in incident["contributions"]
        ] == [
            (reset["source"], reset["event_id"], 10),
            (forwarding["source"], forwarding["event_id"], 35),
        ]


@pytest.mark.parametrize(
    ("forwarded_at", "expected_score", "incident_count"),
    [
        ("2025-01-15T15:25:00Z", 45, 1),
        ("2025-01-15T15:25:00.000001Z", 35, 0),
    ],
    ids=["exactly-sixty-minutes", "just-outside-window"],
)
def test_rolling_window_boundary(scenario, rules, forwarded_at, expected_score, incident_count):
    forwarding = dict(scenario["forwarding"], timestamp=forwarded_at)
    scores = score_batch([scenario["reset"], scenario["sign_in"], forwarding], rules)

    assert scores[ALEX]["risk_score"] == expected_score
    assert len(build_incidents(scores)) == incident_count


def test_out_of_order_events_preserve_score_and_incident_identity(scenario, rules):
    ordered = list(scenario.values())
    reordered = score_batch(reversed(ordered), rules)
    original = score_batch(ordered, rules)

    assert reordered == original
    assert build_incidents(reordered) == build_incidents(original)


def test_duplicate_forwarding_cannot_reach_threshold(scenario, rules):
    forwarding = scenario["forwarding"]
    scores = score_batch([forwarding, dict(forwarding)], rules)

    assert scores[ALEX]["risk_score"] == 35
    assert len(scores[ALEX]["contributions"]) == 1
    assert build_incidents(scores) == []


def test_conflicting_duplicate_is_rejected(scenario):
    forwarding = scenario["forwarding"]
    conflicting = dict(forwarding, target_id=ADMIN)

    with pytest.raises(ValueError, match="Conflicting records for event m365_exchange/"):
        group_events_by_identity([forwarding, conflicting])


def test_first_crossing_survives_later_score_expiry(scenario, rules):
    events = list(scenario.values())
    original = build_incidents(score_batch(events, rules))
    late_sign_in = dict(
        scenario["sign_in"], event_id="later-sign-in", timestamp="2025-01-15T15:26:00Z"
    )
    later_scores = score_batch([late_sign_in, *events], rules)

    assert later_scores[ALEX]["risk_score"] == 35
    assert later_scores[ALEX]["threshold_met"] is False
    assert build_incidents(later_scores) == original


def test_sign_in_missing_user_id_is_rejected():
    event = read_fixture("synthetic_entra_signin_success.json")
    del event["userId"]

    with pytest.raises(KeyError, match="userId"):
        normalize_entra_signin(event)


def test_sign_in_with_text_status_is_rejected():
    event = read_fixture("synthetic_entra_signin_success.json")
    event["status"]["errorCode"] = "0"

    with pytest.raises(ValueError, match="errorCode must be an integer"):
        normalize_entra_signin(event)


def test_mailbox_with_unknown_owner_is_rejected():
    directory = read_fixture("synthetic_identity_directory.json")
    event = read_fixture("synthetic_m365_inbox_forwarding_rule.json")
    event["MailboxOwnerUPN"] = "unknown@starkindustries.com"

    with pytest.raises(ValueError, match="Unknown user principal name"):
        normalize_m365_forwarding_rule(event, directory)


def test_timestamp_without_timezone_is_rejected(scenario):
    event = dict(scenario["reset"], timestamp="2025-01-15T14:25:00")

    with pytest.raises(ValueError, match="Timestamp needs a time zone"):
        group_events_by_identity([event])


def test_incident_cli_emits_one_report_from_another_directory(tmp_path):
    result = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "--incidents"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    )

    incident, = json.loads(result.stdout)
    assert incident["affected_identity"] == ALEX
    assert incident["risk_score"] == 45


def test_incident_cli_can_render_an_analyst_summary(tmp_path):
    result = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "--incidents", "--format", "text"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    )

    lines = result.stdout.splitlines()
    assert lines[0] == "alex.chen@starkindustries.com | 45/45 points"
    assert f"Affected account ID: {ALEX}" in lines
    for expected in (
        "10  Password reset by helpdesk.admin@starkindustries.com",
        "0  Sign in",
        "35  Mailbox forwarding rule created to archive@example.net",
        "entra_id/a0000000-0000-4000-8000-000000000002 [ENTRA-001]",
        "m365_exchange/a0000000-0000-4000-8000-000000000003 [EXCHANGE-001]",
    ):
        assert any(expected in line for line in lines)
