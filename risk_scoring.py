"""Load detection rules and explain risk scores for a batch of events."""


def load_rules(path):
    import yaml

    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(config, dict):
        raise ValueError("Expected a YAML mapping for the risk configuration")

    threshold = config.get("risk_threshold")
    if type(threshold) is not int or threshold <= 0:
        raise ValueError("risk_threshold must be a positive integer")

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


def score_identities(events_by_identity, config):
    """Sum matching rule weights for each identity and retain the evidence."""
    internal_domains = {domain.strip().casefold() for domain in config["internal_domains"]}
    threshold = config["risk_threshold"]
    scores = {}

    for identity, events in events_by_identity.items():
        contributions = []
        for event in events:
            facts = dict(event)
            facts["external_recipient"] = is_external_recipient(
                event.get("forward_to"), internal_domains
            )
            for rule in config["rules"]:
                if all(facts.get(field) == value for field, value in rule["match"].items()):
                    contributions.append(
                        {
                            "rule_id": rule["id"],
                            "title": rule["title"],
                            "event_id": event["event_id"],
                            "risk_points": rule["risk_points"],
                        }
                    )

        score = sum(contribution["risk_points"] for contribution in contributions)
        scores[identity] = {
            "risk_score": score,
            "risk_threshold": threshold,
            "threshold_met": score >= threshold,
            "contributions": contributions,
            "timeline": events,
        }

    return scores
