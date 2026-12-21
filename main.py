import argparse
import json
from datetime import datetime
from pathlib import Path

from normalization import (
    normalize_entra_admin_password_reset,
    normalize_entra_signin,
    normalize_m365_forwarding_rule,
)
from risk_scoring import load_rules, score_identities


FIXTURES = Path(__file__).resolve().parent / "fixtures"
RULES = Path(__file__).resolve().with_name("rules.yaml")


def read_fixture(filename):
    return json.loads((FIXTURES / filename).read_text(encoding="utf-8"))


def main():
    parser = argparse.ArgumentParser(description="Run the synthetic detection demo.")
    parser.add_argument("--score", action="store_true", help="Apply the YAML risk rules.")
    args = parser.parse_args()

    directory = read_fixture("synthetic_identity_directory.json")
    events = [
        normalize_entra_admin_password_reset(
            read_fixture("synthetic_entra_admin_password_reset.json")
        ),
        normalize_entra_signin(read_fixture("synthetic_entra_signin_success.json")),
        normalize_m365_forwarding_rule(
            read_fixture("synthetic_m365_inbox_forwarding_rule.json"), directory
        ),
    ]
    events.sort(key=lambda event: datetime.fromisoformat(event["timestamp"]))

    events_by_identity = {}
    for event in events:
        affected_identity = event.get("target_id", event["actor_id"])
        events_by_identity.setdefault(affected_identity, []).append(event)

    output = events_by_identity
    if args.score:
        output = score_identities(events_by_identity, load_rules(RULES))

    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
