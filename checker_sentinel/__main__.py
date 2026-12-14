import argparse
import sys
from . import dashboard, gate, gate_status, generate_demo, service_monitor, watch


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(prog="checker-sentinel", description="TCP service monitoring and admission control.")
    parser.add_argument("-V", "--version", action="version", version="%(prog)s " + service_monitor.VERSION)
    commands = parser.add_subparsers(dest="command", title="commands")
    actions = {
        "monitor": (service_monitor.main, "Analyze a PCAP or watch a live interface"),
        "demo": (generate_demo.main, "Generate local sample PCAP files"),
        "gate": (gate.run, "Run the TCP proxy (default mode is shadow)"),
        "stats": (gate_status.main, "Read the latest TCP proxy statistics and policy"),
        "web": (dashboard.main, "Open a local dashboard for proxy and monitor reports"),
        "watch": (watch.main, "Run live analysis and the local dashboard together"),
    }
    for name, (_, description) in actions.items():
        commands.add_parser(name, help=description, add_help=False)
    if not args:
        parser.print_help()
        return 0
    command = parser.parse_args(args[:1]).command
    try:
        return actions[command][0](args[1:])
    except OSError as exc:
        parser.exit(1, f"checker-sentinel {command}: {exc}\n")
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
