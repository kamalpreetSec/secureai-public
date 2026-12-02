import json

from pathlib import Path


POLICY_PATH = Path(
    "/opt/secureai/tools/policies/email_policy.json"
)


def evaluate_policy(policy_input: dict) -> dict:

    policy = json.loads(POLICY_PATH.read_text())

    reasons = []

    subject = policy_input["subject"]
    action = policy_input["action"]
    resource = policy_input["resource"]
    destination = policy_input["destination"]
    context = policy_input["context"]

    tenant_id = subject["tenant_id"]
    role = subject["role"]

    # 1. Service identity.
    if subject["service"] != "secureai-orchestrator-user":
        reasons.append("SERVICE_NOT_AUTHORIZED")

    # 2. Action authorization.
    action_policy = policy["actions"].get(action)

    if action_policy is None:
        reasons.append("ACTION_NOT_ALLOWED")

    # 3. Role authorization.
    if action_policy is not None:
        if role not in action_policy["allowed_roles"]:
            reasons.append("ROLE_NOT_AUTHORIZED")

    # 4. Tenant authorization.
    tenant_policy = policy["tenants"].get(tenant_id)

    if tenant_policy is None:
        reasons.append("UNKNOWN_TENANT")

    # 5. Resource ownership.
    if resource["tenant_id"] != tenant_id:
        reasons.append("RESOURCE_TENANT_MISMATCH")

    # 6. Resource classification.
    if action_policy is not None:
        if (
            resource["classification"]
            not in action_policy["allowed_classifications"]
        ):
            reasons.append("RESOURCE_CLASSIFICATION_DENIED")

    # 7. Destination authorization.
    if (
        destination["type"] != "email"
        or tenant_policy is None
        or destination["recipient"]
        not in tenant_policy["allowed_recipients"]
    ):
        reasons.append("DESTINATION_NOT_AUTHORIZED")

    # 8. User authorization.
    if action_policy is not None:

        if (
            action_policy["requires_user_authorization"]
            and context["user_authorized"] is not True
        ):
            reasons.append("USER_ACTION_NOT_AUTHORIZED")

        if (
            context["source"]
            not in action_policy["allowed_sources"]
        ):
            reasons.append("SOURCE_NOT_AUTHORIZED")

    return {
        "decision": "DENY" if reasons else "ALLOW",
        "reasons": reasons,
        "policy_version": policy["version"]
    }
