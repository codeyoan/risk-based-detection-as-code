"""Turn first threshold crossings into incidents with their original evidence."""

import json
from datetime import timedelta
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
