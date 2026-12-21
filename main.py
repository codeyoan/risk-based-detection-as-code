import json
from datetime import datetime
from pathlib import Path

from normalization import (
    normalize_entra_admin_password_reset,
    normalize_entra_signin,
    normalize_m365_forwarding_rule,
)


FIXTURES = Path(__file__).resolve().parent / "fixtures"


def read_fixture(filename):
    return json.loads((FIXTURES / filename).read_text(encoding="utf-8"))


def main():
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

    print(json.dumps(events_by_identity, indent=2))


if __name__ == "__main__":
    main()
