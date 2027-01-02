"""``security-worker`` command: drain the scan queue."""

from __future__ import annotations

import argparse
import asyncio
import logging
import signal
from wsgiref.simple_server import WSGIServer

from ..service.config import ServiceSettings
from ..service.metrics import start_worker_metrics_server
from .runner import ScanWorker


async def _run(settings: ServiceSettings, *, once: bool, worker_id: str | None) -> None:
    worker = ScanWorker(settings, worker_id=worker_id)
    metrics_server: WSGIServer | None = None
    try:
        if once:
            processed = await worker.run_once()
            print(f"processed={str(processed).lower()} worker={worker.worker_id}")
            return

        if settings.metrics_enabled:
            metrics_server = start_worker_metrics_server(
                address=settings.worker_metrics_address,
                port=settings.worker_metrics_port,
                metrics=worker.metrics,
            )
            logging.getLogger(__name__).info(
                "Worker metrics on http://%s:%d/metrics",
                settings.worker_metrics_address,
                settings.worker_metrics_port,
            )

        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for candidate in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(candidate, stop.set)
            except (NotImplementedError, RuntimeError):
                # Windows does not support signal handlers on the event loop.
                pass
        await worker.run_forever(stop)
    finally:
        if metrics_server is not None:
            metrics_server.shutdown()
            metrics_server.server_close()
        await worker.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the SentinelChain scan worker")
    parser.add_argument("--once", action="store_true", help="Process at most one job")
    parser.add_argument("--worker-id", default=None)
    parser.add_argument("--log-level", default="INFO")
    args = parser.parse_args()

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    settings = ServiceSettings.from_env()
    asyncio.run(_run(settings, once=args.once, worker_id=args.worker_id))


if __name__ == "__main__":
    main()
