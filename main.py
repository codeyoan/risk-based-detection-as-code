import argparse
import json
from pathlib import Path

from incidents import build_incidents, format_incident_summary
from normalization import (
    normalize_entra_admin_password_reset,
    normalize_entra_signin,
    normalize_m365_forwarding_rule,
)
from risk_scoring import group_events_by_identity, load_rules, score_identities


FIXTURES = Path(__file__).resolve().parent / "fixtures"
RULES = Path(__file__).resolve().with_name("rules.yaml")


def read_fixture(filename):
    return json.loads((FIXTURES / filename).read_text(encoding="utf-8"))


def main():
    parser = argparse.ArgumentParser(description="Run the synthetic detection demo.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--score", action="store_true", help="Apply the YAML risk rules.")
    mode.add_argument("--incidents", action="store_true", help="Show threshold incidents.")
    parser.add_argument(
        "--format",
        choices=("json", "text"),
        default="json",
        help="Output format. Text is available with --incidents.",
    )
    args = parser.parse_args()
    if args.format == "text" and not args.incidents:
        parser.error("--format text requires --incidents")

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
    events_by_identity = group_events_by_identity(events)
    if args.score or args.incidents:
        scores = score_identities(events_by_identity, load_rules(RULES))
        output = build_incidents(scores) if args.incidents else scores
    else:
        output = events_by_identity

    if args.format == "text":
        print(format_incident_summary(output, directory))
    else:
        print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
