"""Start the dashboard and API with ``python -m triagelattice``."""

from __future__ import annotations

import argparse
import logging
import sys

import uvicorn

from triagelattice.config import load_settings
from triagelattice.console import install as _install_console

# The startup banner uses box-drawing characters; a stock Windows console
# (cp1252) cannot encode them and would crash the process at print time.
_install_console()


def build_parser() -> argparse.ArgumentParser:
    """Build the server's command-line parser.

        Returns:
            The parser, with host, port, config-path and replay flags."""
    parser = argparse.ArgumentParser(
        prog="triagelattice",
        description="TriageLattice alert triage and replay server",
    )
    parser.add_argument("--config", help="path to a YAML config overlay")
    parser.add_argument("--host", default=None, help="bind address (default: config api.host / 0.0.0.0)")
    parser.add_argument("--port", type=int, default=None, help="bind port (default: config api.port / 8000)")
    parser.add_argument(
        "--profile",
        choices=["auto", "CONSTRAINED", "STANDARD", "FULL", "HIGH_END"],
        default=None,
        help="force a hardware profile instead of auto-detecting",
    )
    parser.add_argument(
        "--provider",
        choices=["offline", "bedrock", "groq", "ollama", "openai"],
        default=None,
        help="LLM provider (offline = deterministic, no API key required)",
    )
    parser.add_argument(
        "--source",
        choices=["auto", "replay", "file", "live"],
        default=None,
        help="telemetry source: auto (hardware profile) | replay | file (tail eve.json) | live (Suricata socket)",
    )
    parser.add_argument("--eve", default=None, help="path to the eve.json to follow when --source file")
    parser.add_argument(
        "--no-demo",
        action="store_true",
        help="disable the demonstration surface: replays and scenarios are refused",
    )
    parser.add_argument("--scenario", default=None, help="start a replay scenario immediately")
    parser.add_argument("--speed", type=float, default=None, help="replay speed multiplier")
    parser.add_argument("--autostart", action="store_true", help="start the default scenario on boot")
    parser.add_argument("--log-level", default="info", help="uvicorn log level")
    parser.add_argument("--reload", action="store_true", help="development auto-reload")
    return parser


def _port_is_free(host: str, port: int) -> bool:
    """True when we can bind ``host:port`` right now.

    A cheap pre-flight: it cannot be race-free (something may take the port
    between this check and uvicorn's bind), but it turns the common "I already
    have a server running" case from a confusing late error into one clear line
    before anything else is printed.
    """
    import socket

    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    probe = socket.socket(family, socket.SOCK_STREAM)
    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        probe.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        probe.close()


def main(argv: list[str] | None = None) -> int:
    """Start the API server and the pipeline behind it.

        Args:
            argv: Arguments to parse; ``sys.argv[1:]`` when omitted.

        Returns:
            The process exit code: 0 on a clean shutdown, 2 when the port is taken."""
    args = build_parser().parse_args(argv)

    overrides: dict = {}
    if args.profile:
        overrides.setdefault("profile", {})["override"] = args.profile
    if args.provider:
        overrides.setdefault("llm", {})["provider"] = args.provider
    if args.scenario:
        overrides.setdefault("demo", {})["default_scenario"] = args.scenario
    if args.speed is not None:
        overrides.setdefault("demo", {})["default_speed"] = args.speed
    if args.autostart or args.scenario:
        overrides.setdefault("demo", {})["autostart"] = True
        # The same flag starts a non-replay source at boot, which is what a
        # monitored host wants: `--no-demo --source file --eve … --autostart`.
        overrides.setdefault("telemetry", {})["autostart"] = True
    if args.source:
        overrides.setdefault("telemetry", {})["mode"] = args.source
    if args.eve:
        overrides.setdefault("telemetry", {})["file_path"] = args.eve
    if args.no_demo:
        overrides.setdefault("demo", {})["enabled"] = False

    settings = load_settings(config_path=args.config, overrides=overrides)
    host = args.host or str(settings.get("api.host", "0.0.0.0"))
    port = args.port or int(settings.get("api.port", 8000))

    logging.basicConfig(
        level=getattr(logging, str(args.log_level).upper(), logging.INFO),
        format="%(asctime)s  %(levelname)-7s %(name)-18s %(message)s",
        datefmt="%H:%M:%S",
    )

    replay_wanted = bool(args.scenario) or args.source == "replay"
    if bool(settings.get("demo.enabled", True)) is False and replay_wanted:
        asked = "--scenario" if args.scenario else "--source replay"
        print(
            f"  {asked} asks for a replay, but demo mode is disabled "
            "(demo.enabled=false / --no-demo / ENABLE_DEMO_MODE=false).\n"
            "  Either drop --no-demo, or watch a real host with "
            "--source file --eve <path> (or --source live).",
            file=sys.stderr,
        )
        return 2

    # An explicit `file` mode with no path cannot work: the source is chosen at
    # boot, nothing is started until it is asked for, and the failure would
    # otherwise arrive an hour later as "why is the dashboard empty".
    if str(settings.get("telemetry.mode", "auto")).strip().lower() == "file" and not str(
        settings.get("telemetry.file_path", "") or ""
    ).strip():
        print(
            "  telemetry.mode is 'file' but telemetry.file_path is empty.\n"
            "  Point it at the JSON log your collector writes, for example\n"
            "    --eve C:\\ProgramData\\suricata\\eve.json      (Windows)\n"
            "    --eve /var/log/suricata/eve.json              (Linux)\n"
            "  or set SF_EVE_PATH. Leave telemetry.mode on 'auto' to replay instead.",
            file=sys.stderr,
        )
        return 2

    logging.getLogger("sf.server").info(
        "telemetry source: mode=%s demo=%s",
        settings.get("telemetry.mode", "auto"),
        "on" if settings.get("demo.enabled", True) else "off",
    )

    if not _port_is_free(host, port):
        # Failing *before* the banner matters: uvicorn binds late, so without
        # this check the process prints a complete, confident startup summary
        # and only then dies with "[Errno 98] address already in use" — which
        # reads like a configuration or authentication failure.
        print(
            f"\n   TriageLattice cannot start: {host}:{port} is already in use.\n"
            f"   Another instance is probably still running. Either stop it or\n"
            f"   choose another port:\n\n"
            f"       python3 -m triagelattice --port {port + 10}\n\n"
            f"   On Linux/macOS:  ss -ltnp | grep :{port}\n"
            f"   On Windows:      netstat -ano | findstr :{port}\n",
            file=sys.stderr,
        )
        return 3

    from triagelattice.app import create_app

    app = create_app(settings)

    banner = f"""
   TriageLattice {settings.version} — policy-governed autonomous micro-SOC
   ─────────────────────────────────────────────────────────────────────
   dashboard   http://{'localhost' if host in ('0.0.0.0', '::') else host}:{port}
   api docs    http://{'localhost' if host in ('0.0.0.0', '::') else host}:{port}/docs
   provider    {settings.get('llm.provider', 'offline')}   profile {settings.get('profile.override', 'auto')}
   policy      fail-closed, {settings.get('policy.max_blast_radius', 3)}-host autonomous blast radius
   ─────────────────────────────────────────────────────────────────────
"""
    print(banner)
    uvicorn.run(
        app,
        host=host,
        port=port,
        log_level=args.log_level,
        access_log=False,
        ws_ping_interval=20,
        ws_ping_timeout=20,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
