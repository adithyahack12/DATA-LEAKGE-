"""Non-blocking Windows 11 desktop toast notifications for high-risk DLP alerts."""

import logging
import subprocess
import sys
import threading

logger = logging.getLogger(__name__)


def _escape_xml(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def show_windows_toast(title: str, body: str) -> None:
    """Display a Windows desktop toast notification without blocking the agent worker."""
    if sys.platform != "win32":
        return

    safe_title = _escape_xml(title[:90])
    safe_body = _escape_xml(body[:160])

    ps_script = f"""
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml('<toast><visual><binding template="ToastGeneric"><text>{safe_title}</text><text>{safe_body}</text></binding></visual></toast>')
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('SentinelDLP').Show($toast)
"""

    def _dispatch() -> None:
        try:
            subprocess.run(
                ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_script],
                capture_output=True,
                timeout=6,
                check=False,
            )
        except Exception as exc:
            logger.debug("Windows toast skipped: %s", exc)

    threading.Thread(target=_dispatch, name="dlp-win-toast", daemon=True).start()
