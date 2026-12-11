"""CLI entrypoint (`python -m wfcs`) running WFCS exclusively over local STDIO MCP."""

from __future__ import annotations

import argparse
import signal
import sys
from typing import Sequence

from wfcs import __version__
from wfcs.server import create_server


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="wfcs",
        description="WFCS — Windows Focused Computer-Use Server (STDIO MCP)",
    )
    parser.add_argument(
        "--data-dir",
        dest="data_dir",
        default=None,
        help="Persistent WFCS runtime data directory (overrides WFCS_DATA_DIR/PLUGIN_DATA).",
    )
    parser.add_argument(
        "--config",
        dest="config_path",
        default=None,
        help="Explicit JSON policy file path (overrides WFCS_CONFIG_PATH).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"wfcs {__version__}",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    mcp, runtime = create_server(
        cli_data_dir=args.data_dir,
        cli_config_path=args.config_path,
    )

    def _handle_signal(_signum: int, _frame: object) -> None:
        raise SystemExit(0)

    for sig_name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_signal)
            except Exception:
                pass

    try:
        mcp.run(transport="stdio")
    finally:
        runtime.session.shutdown()
        runtime.telemetry.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
