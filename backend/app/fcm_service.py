"""Firebase Cloud Messaging (FCM) dispatcher invoked strictly after DB commit."""

from dataclasses import dataclass
import logging
from pathlib import Path
from typing import Any, Callable

from app.config import Settings
from app.models import AlertResponse

logger = logging.getLogger(__name__)

_firebase_initialized = False


@dataclass(frozen=True)
class FcmDispatchResult:
    """Summary of an FCM dispatch attempt."""

    mode: str
    sent_count: int
    attempted_tokens: int
    alert_id: int


def build_alert_push_payload(alert: AlertResponse) -> dict[str, str]:
    """Construct FCM string-valued data map containing the persisted database alert ID."""
    return {
        "alert_id": str(alert.id),
        "event_id": str(alert.event_id),
        "device_id": alert.device_id,
        "severity": alert.severity,
        "risk_score": str(alert.risk_score),
        "status": alert.status,
        "title": alert.title,
        "route": f"/alerts/{alert.id}",
    }


def _ensure_firebase_app(credentials_path: str) -> bool:
    """Lazily initialize firebase_admin if a valid service-account file is configured."""
    global _firebase_initialized
    if _firebase_initialized:
        return True
    if not credentials_path.strip():
        return False

    cred_file = Path(credentials_path).expanduser()
    if not cred_file.exists() or not cred_file.is_file():
        logger.warning("DLP_FIREBASE_CREDENTIALS_PATH does not exist: %s", cred_file)
        return False

    import firebase_admin
    from firebase_admin import credentials

    if not firebase_admin._apps:
        cred = credentials.Certificate(str(cred_file))
        firebase_admin.initialize_app(cred)
    _firebase_initialized = True
    return True


def dispatch_alert_notification(
    *,
    alert: AlertResponse,
    tokens: list[str],
    settings: Settings,
    custom_sender: Callable[[AlertResponse, list[str], dict[str, str]], int] | None = None,
) -> FcmDispatchResult:
    """Send FCM notification for a committed alert using its real SQLite alert ID.

    This function must only be called AFTER the SQLite alert transaction commits.
    """
    data_payload = build_alert_push_payload(alert)
    if not tokens:
        return FcmDispatchResult(
            mode="no_registered_devices",
            sent_count=0,
            attempted_tokens=0,
            alert_id=alert.id,
        )

    if custom_sender is not None:
        sent = custom_sender(alert, tokens, data_payload)
        return FcmDispatchResult(
            mode="custom",
            sent_count=sent,
            attempted_tokens=len(tokens),
            alert_id=alert.id,
        )

    if not _ensure_firebase_app(settings.firebase_credentials_path):
        logger.info(
            "FCM dry-run (Firebase credentials not configured): alert_id=%s severity=%s tokens=%d",
            alert.id,
            alert.severity,
            len(tokens),
        )
        return FcmDispatchResult(
            mode="dry_run",
            sent_count=0,
            attempted_tokens=len(tokens),
            alert_id=alert.id,
        )

    from firebase_admin import messaging

    message = messaging.MulticastMessage(
        tokens=tokens,
        notification=messaging.Notification(
            title=f"[{alert.severity.upper()}] {alert.title}",
            body=alert.reason[:180],
        ),
        data=data_payload,
        android=messaging.AndroidConfig(
            priority="high",
            notification=messaging.AndroidNotification(
                channel_id="dlp_alerts_channel",
                tag=f"alert_{alert.id}",
            ),
        ),
    )
    batch_response = messaging.send_each_for_multicast(message)
    return FcmDispatchResult(
        mode="fcm",
        sent_count=int(batch_response.success_count),
        attempted_tokens=len(tokens),
        alert_id=alert.id,
    )
