def normalize_entra_signin(event):
    error_code = event["status"]["errorCode"]
    if type(error_code) is not int:
        raise ValueError("Entra sign-in status.errorCode must be an integer")

    outcome = "success" if error_code == 0 else "non_success"

    return {
        "event_id": event["id"],
        "timestamp": event["createdDateTime"],
        "source": "entra_id",
        "event_type": "sign_in",
        "actor_id": event["userId"],
        "source_ip": event["ipAddress"],
        "outcome": outcome,
    }


def normalize_entra_admin_password_reset(event):
    if event["activityDisplayName"] != "Reset password (by admin)":
        raise ValueError("Expected an Entra admin password reset")

    actor = event["initiatedBy"]["user"]
    targets = event["targetResources"]
    if len(targets) != 1 or targets[0]["type"] != "User":
        raise ValueError("Expected exactly one user target for the password reset")

    target = targets[0]
    result = event["result"]
    if result not in ("success", "failure"):
        raise ValueError("Expected a password reset result of success or failure")

    return {
        "event_id": event["id"],
        "timestamp": event["activityDateTime"],
        "source": "entra_id",
        "event_type": "password_reset",
        "actor_id": actor["id"],
        "target_id": target["id"],
        "source_ip": actor["ipAddress"],
        "outcome": "success" if result == "success" else "non_success",
    }


def resolve_user_id(upn, identity_by_upn):
    if not isinstance(upn, str) or not upn.strip():
        raise ValueError("Expected a non-empty user principal name")

    key = upn.strip().lower()
    user_id = identity_by_upn.get(key)
    if user_id is None:
        raise ValueError(f"Unknown user principal name: {upn}")

    return user_id


def normalize_m365_forwarding_rule(event, identity_by_upn):
    if event["Workload"] != "Exchange" or event["Operation"] != "New-InboxRule":
        raise ValueError("Expected an Exchange inbox rule creation")

    destinations = [
        parameter["Value"]
        for parameter in event["Parameters"]
        if parameter["Name"] == "ForwardTo"
    ]
    if len(destinations) != 1:
        raise ValueError("Expected exactly one ForwardTo parameter")

    destination = destinations[0]
    if not isinstance(destination, str) or not destination.strip():
        raise ValueError("Expected a non-empty forwarding destination")

    result = event["ResultStatus"]
    if result not in ("Success", "Failed"):
        raise ValueError("Unsupported Exchange inbox rule result")

    return {
        "event_id": event["Id"],
        "timestamp": event["CreationTime"],
        "source": "m365_exchange",
        "event_type": "mailbox_forwarding_rule_created",
        "actor_id": resolve_user_id(event["UserId"], identity_by_upn),
        "target_id": resolve_user_id(event["MailboxOwnerUPN"], identity_by_upn),
        "source_ip": event.get("ClientIP"),
        "outcome": "success" if result == "Success" else "non_success",
        "forward_to": destination,
    }