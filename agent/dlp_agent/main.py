"""CLI entrypoint for the Windows AI-DLP Phase 1 endpoint monitoring agent."""

import argparse
import logging
from pathlib import Path
import sys
import time

from dlp_agent.client import BackendClient
from dlp_agent.config import AgentSettings, get_agent_settings
from dlp_agent.usb_monitor import UsbDriveMonitor
from dlp_agent.watcher import DemoFolderWatcher, EventProcessingWorker

_ML_ENGINE_DIR = Path(__file__).resolve().parents[2] / "ml_engine"
if _ML_ENGINE_DIR.exists() and str(_ML_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(_ML_ENGINE_DIR))

from dlp_ml.loader import get_content_classifier, get_pii_detector  # noqa: E402

logger = logging.getLogger("dlp_agent")


class EndpointAgent:
    """Coordinates demo folder monitoring, USB drive monitoring, and backend reporting."""

    def __init__(self, settings: AgentSettings) -> None:
        self.settings = settings
        self.monitored_dir: Path = settings.resolve_monitored_dir()
        self.client = BackendClient(
            backend_url=settings.backend_url,
            api_key=settings.agent_api_key,
            timeout_seconds=settings.request_timeout_seconds,
        )
        self.worker = EventProcessingWorker(
            device_id=settings.device_id,
            username=settings.username,
            send_fn=self.client.send_event,
            stabilize_timeout_seconds=settings.write_stabilize_timeout_seconds,
            enable_desktop_toast=settings.enable_desktop_toast,
        )
        self.demo_watcher = DemoFolderWatcher(
            monitored_dir=self.monitored_dir,
            worker=self.worker,
            debounce_seconds=settings.debounce_seconds,
        )
        self.usb_monitor = UsbDriveMonitor(
            device_id=settings.device_id,
            username=settings.username,
            worker=self.worker,
            send_fn=self.client.send_event,
            poll_seconds=settings.usb_poll_seconds,
            debounce_seconds=settings.debounce_seconds,
        )

    def start(self) -> None:
        """Warm ML detectors, start worker, demo folder watcher, and USB monitor."""
        health = self.client.health_check()
        logger.info("Connected to backend (%s): %s", self.settings.backend_url, health)
        # Pre-load Presidio/spaCy and TF-IDF artifacts so the first file event meets <5s latency.
        get_pii_detector()
        get_content_classifier()
        self.worker.start()
        self.demo_watcher.start()
        self.usb_monitor.start()
        logger.info("Monitoring demo folder: %s", self.monitored_dir)

    def stop(self) -> None:
        """Stop watchers, drain worker queue, and close HTTP client."""
        self.usb_monitor.stop()
        self.demo_watcher.stop()
        self.worker.join()
        self.worker.stop()
        self.client.close()
        logger.info("Endpoint agent stopped cleanly.")

    def run_forever(self) -> None:
        """Run until KeyboardInterrupt."""
        self.start()
        try:
            while True:
                time.sleep(0.5)
        except KeyboardInterrupt:
            logger.info("Shutdown requested via KeyboardInterrupt.")
        finally:
            self.stop()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="AI-DLP Phase 1 Windows Endpoint Agent")
    parser.add_argument("--monitored-dir", help="Override monitored demo directory")
    parser.add_argument("--backend-url", help="Override FastAPI backend URL")
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging verbosity",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    settings = get_agent_settings()
    updates: dict[str, object] = {}
    if args.monitored_dir:
        updates["monitored_dir"] = args.monitored_dir
    if args.backend_url:
        updates["backend_url"] = args.backend_url
    if updates:
        settings = settings.model_copy(update=updates)

    agent = EndpointAgent(settings)
    agent.run_forever()


if __name__ == "__main__":
    main()
