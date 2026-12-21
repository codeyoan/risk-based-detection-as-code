"""Turn first threshold crossings into incidents with their original evidence."""

import json
from datetime import UTC, timedelta
from uuid import NAMESPACE_URL, uuid5

from risk_scoring import event_key, event_time


def build_incidents(scores):
    """Emit one incident per identity that reached its threshold in this batch."""
    incidents = []
    for identity, report in sorted(scores.items()):
        crossing = report["first_threshold_crossing"]
        if crossing is None:
            continue

        trigger = crossing["trigger_event"]
        window_start = event_time(crossing) - timedelta(minutes=report["window_minutes"])
        timeline = []
        for event in report["timeline"]:
            if event_time(event) >= window_start:
                timeline.append(event)
            if event_key(event) == event_key(trigger):
                break

        incident_key = json.dumps(["risk-based-detection-as-code", identity, *event_key(trigger)])
        incidents.append(
            {
                "incident_id": str(uuid5(NAMESPACE_URL, incident_key)),
                "affected_identity": identity,
                "triggered_at": crossing["timestamp"],
                "trigger_event": trigger,
                "risk_score": crossing["risk_score"],
                "risk_threshold": report["risk_threshold"],
                "window_minutes": report["window_minutes"],
                "contributions": crossing["contributions"],
                "timeline": timeline,
                "explanation": (
                    f"Risk reached {crossing['risk_score']} points against a threshold of "
                    f"{report['risk_threshold']} within {report['window_minutes']} minutes."
                ),
            }
        )
    return incidents


def format_incident_summary(incidents, identity_by_upn):
    """Render the incident records as text for an analyst."""
    if not incidents:
        return "No incidents."

    upn_by_identity = {identity: upn for upn, identity in identity_by_upn.items()}
    summaries = []
    for incident in incidents:
        identity = incident["affected_identity"]
        account = upn_by_identity.get(identity, identity)
        lines = [
            f"{account} | {incident['risk_score']}/{incident['risk_threshold']} points",
            f"Affected account ID: {identity}",
            f"Incident ID: {incident['incident_id']}",
            f"Triggered: {incident['triggered_at']} | Window: {incident['window_minutes']} minutes",
            "",
            f"{'Time (UTC)':<17} {'Points':>6}  Activity and evidence",
        ]

        contributions_by_event = {}
        for contribution in incident["contributions"]:
            contributions_by_event.setdefault(event_key(contribution), []).append(contribution)

        for event in incident["timeline"]:
            source, event_id = event_key(event)
            contributions = contributions_by_event.get((source, event_id), [])
            points = sum(item["risk_points"] for item in contributions)
            rules = ", ".join(item["rule_id"] for item in contributions)
            time = event_time(event).astimezone(UTC).time().isoformat()
            activity = event["event_type"].replace("_", " ").capitalize()
            if event.get("forward_to"):
                activity += f" to {event['forward_to']}"
            if event["actor_id"] != identity:
                actor = upn_by_identity.get(event["actor_id"], event["actor_id"])
                activity += f" by {actor}"

            evidence = f"{source}/{event_id}"
            if rules:
                evidence += f" [{rules}]"
            lines.append(f"{time:<17} {points:>6}  {activity}")
            lines.append(f"                          {evidence}")

        summaries.append("\n".join(lines))

    return "\n\n".join(summaries)
