import logging
import uuid

logger = logging.getLogger("secureai.tools.email")


def send_email(
    tenant_id: str,
    recipient: str,
    subject: str,
    body: str
):
    email_id = str(uuid.uuid4())

    # Simulation only: No SMTP or external email provider.
    logger.info(
        "EMAIL_SIMULATED "
        "email_id=%s tenant_id=%s recipient=%s "
        "subject_length=%d body_length=%d",
        email_id,
        tenant_id,
        recipient,
        len(subject),
        len(body)
    )

    return {
        "email_id": email_id,
        "status": "SIMULATED",
        "tenant_id": tenant_id,
        "recipient": recipient
    }
