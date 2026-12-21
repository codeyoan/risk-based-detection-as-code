"""Load detection rules and explain risk scores for a batch of events."""

from collections import deque
from datetime import datetime, timedelta


def load_rules(path):
    import yaml

    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(config, dict):
        raise ValueError("Expected a YAML mapping for the risk configuration")

    threshold = config.get("risk_threshold")
    if type(threshold) is not int or threshold <= 0:
        raise ValueError("risk_threshold must be a positive integer")

    window_minutes = config.get("window_minutes")
    if type(window_minutes) is not int or window_minutes <= 0:
        raise ValueError("window_minutes must be a positive integer")

    domains = config.get("internal_domains")
    if not isinstance(domains, list) or not domains or not all(
        isinstance(domain, str) and domain.strip() for domain in domains
    ):
        raise ValueError("internal_domains must list at least one domain")

    rules = config.get("rules")
    if not isinstance(rules, list) or not rules:
        raise ValueError("rules must contain at least one detection rule")

    rule_ids = set()
    required_fields = {"source", "event_type", "outcome"}
    supported_fields = required_fields | {"external_recipient"}
    for rule in rules:
        if not isinstance(rule, dict):
            raise ValueError("Each rule must be a mapping")
        rule_id = rule.get("id")
        if not isinstance(rule_id, str) or not rule_id.strip() or rule_id in rule_ids:
            raise ValueError("Each rule must have a unique, non-empty id")
        rule_ids.add(rule_id)

        title = rule.get("title")
        if not isinstance(title, str) or not title.strip():
            raise ValueError(f"{rule_id}: title must be non-empty text")

        points = rule.get("risk_points")
        if type(points) is not int or points <= 0:
            raise ValueError(f"{rule_id}: risk_points must be a positive integer")

        match = rule.get("match")
        if not isinstance(match, dict) or not (
            required_fields <= match.keys() <= supported_fields
        ):
            raise ValueError(f"{rule_id}: missing or unsupported match fields")
        if not all(
            isinstance(match[field], str) and match[field].strip()
            for field in required_fields
        ):
            raise ValueError(f"{rule_id}: source, event_type, and outcome must be text")
        if "external_recipient" in match and type(match["external_recipient"]) is not bool:
            raise ValueError(f"{rule_id}: external_recipient must be true or false")

    return config


def is_external_recipient(destination, internal_domains):
    """Compare a single address to internal domains, or return None if unavailable."""
    if not isinstance(destination, str):
        return None
    address = destination.strip()
    local_part, separator, domain = address.partition("@")
    if not (separator and local_part and domain) or "@" in domain or any(
        character.isspace() for character in address
    ):
        return None
    return domain.casefold() not in internal_domains


def event_time(event):
    """Parse event time and require an explicit time zone for comparisons."""
    try:
        timestamp = datetime.fromisoformat(event["timestamp"])
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError(f"Invalid timestamp for event {event.get('event_id')}") from error
    if timestamp.utcoffset() is None:
        raise ValueError(f"Timestamp needs a time zone for event {event.get('event_id')}")
    return timestamp


def event_key(event):
    """Identify an event within the telemetry source that issued its ID."""
    return event["source"], event["event_id"]


def group_events_by_identity(events):
    """Drop identical deliveries and group unique events by affected account."""
    unique = {}
    for event in events:
        key = event_key(event)
        previous = unique.setdefault(key, event)
        if previous != event:
            raise ValueError(f"Conflicting records for event {key[0]}/{key[1]}")

    events_by_identity = {}
    for event in sorted(unique.values(), key=lambda item: (event_time(item), event_key(item))):
        affected_identity = event.get("target_id", event["actor_id"])
        events_by_identity.setdefault(affected_identity, []).append(event)
    return events_by_identity


def score_identities(events_by_identity, config):
    """Score each identity as of its latest event and retain its first crossing."""
    internal_domains = {domain.strip().casefold() for domain in config["internal_domains"]}
    threshold = config["risk_threshold"]
    window_minutes = config["window_minutes"]
    window = timedelta(minutes=window_minutes)
    scores = {}

    for identity, events in events_by_identity.items():
        ordered_events = sorted(
            ((event_time(event), event) for event in events),
            key=lambda item: (item[0], event_key(item[1])),
        )
        active = deque()
        score = 0
        first_threshold_crossing = None
        as_of = None

        for timestamp, event in ordered_events:
            as_of = event["timestamp"]
            cutoff = timestamp - window
            while active and active[0][0] < cutoff:
                _, expired = active.popleft()
                score -= expired["risk_points"]

            facts = dict(event)
            facts["external_recipient"] = is_external_recipient(
                event.get("forward_to"), internal_domains
            )
            for rule in config["rules"]:
                if all(facts.get(field) == value for field, value in rule["match"].items()):
                    contribution = {
                        "rule_id": rule["id"],
                        "title": rule["title"],
                            "source": event["source"],
                        "event_id": event["event_id"],
                        "risk_points": rule["risk_points"],
                    }
                    active.append((timestamp, contribution))
                    score += contribution["risk_points"]

            if first_threshold_crossing is None and score >= threshold:
                first_threshold_crossing = {
                    "timestamp": as_of,
                    "risk_score": score,
                    "trigger_event": {"source": event["source"], "event_id": event["event_id"]},
                    "contributions": [contribution for _, contribution in active],
                }

        scores[identity] = {
            "risk_score": score,
            "risk_threshold": threshold,
            "window_minutes": window_minutes,
            "as_of": as_of,
            "threshold_met": score >= threshold,
            "contributions": [contribution for _, contribution in active],
            "first_threshold_crossing": first_threshold_crossing,
            "timeline": [event for _, event in ordered_events],
        }

    return scores
