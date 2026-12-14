"""Run live TCP monitoring and its local dashboard in one session."""
import argparse
import shutil
import sys
import tempfile
import threading
from contextlib import ExitStack
from pathlib import Path

from . import dashboard, service_monitor
from .controls import WatchControls


def print_window(report):
    error = report['capture'].get('error')
    if error:
        print(f'Capture stopped: {error}', file=sys.stderr, flush=True)
        return
    services = report['services']
    packets = sum(service['packets'] for service in services)
    anomalies = sum(len(service.get('anomalies', ())) for service in services)
    print(f"{report['updated_at']} | TCP services {len(services)} | Packets {packets} "
          f"| Anomalies {anomalies} | {report['observation_status']}", flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(prog='checker-sentinel watch', description=__doc__,
                                     epilog='Service discovery is automatic unless --service-port is specified.')
    parser.add_argument('--live', default='any', metavar='IFACE',
                        help='capture interface (default: any)')
    service_monitor.add_capture_options(parser, require_service_mode=False, default_duration=10)
    parser.add_argument('--port', type=service_monitor.bounded(1, 65535), default=8765,
                        help='local dashboard port (default: 8765)')
    parser.add_argument('--json', dest='json_path', type=Path, metavar='PATH',
                        help='keep the latest JSON report at this path')
    parser.add_argument('--gate', action='append', type=Path, default=[], metavar='PATH',
                        help='display an existing gate snapshot; repeat for multiple listeners')
    parser.add_argument('--focus-port', type=service_monitor.bounded(1, 65535),
                        help='initial port selection in discovery mode')
    parser.add_argument('--allow-block-port', type=service_monitor.bounded(1, 65535),
                        action='append', default=[], help='allow temporary manual blocks on this TCP service')
    parser.add_argument('--control-key', type=Path, help='private file with an operator key for manual blocks')
    parser.set_defaults(pcap=None, repeat=True, packet_log=200)
    args = parser.parse_args(argv)
    args.auto = not args.service_port
    if not args.auto and (args.focus_port or args.allow_block_port):
        parser.error('interactive controls require automatic discovery')
    if args.focus_port in args.exclude_port:
        parser.error('cannot focus on an excluded port')
    if 22 in args.allow_block_port or args.port in args.allow_block_port:
        parser.error('SSH and dashboard ports are protected')
    key = None
    if args.allow_block_port:
        if not args.control_key or not shutil.which('nft'):
            parser.error('manual blocks require nft and --control-key')
        if not args.control_key.is_file() or args.control_key.stat().st_mode & 0o077:
            parser.error('the operator key must be a private regular file (0600)')
        key = args.control_key.read_bytes().strip()
        if len(key) < 24 or len(key) > 256 or not key.isascii():
            parser.error('use an ASCII operator key of 24 to 256 bytes')
    if not args.live:
        parser.error('specify a nonempty capture interface')
    gates = list(dict.fromkeys(args.gate))
    if len(gates) > 31:
        parser.error('at most 31 gate reports can be displayed alongside the live monitor')

    with ExitStack() as stack:
        if args.json_path is None:
            temp_dir = stack.enter_context(tempfile.TemporaryDirectory(prefix='checker-sentinel-watch-'))
            args.json_path = Path(temp_dir) / 'monitor.stats.json'
        elif not args.json_path.parent.is_dir():
            parser.error('the JSON report directory must exist')
        if any(args.json_path.resolve() == path.resolve() for path in gates):
            parser.error('the JSON report path must differ from each gate snapshot path')
        profiles = service_monitor.validate_options(parser, args)
        sources = [('monitor', args.json_path)] + [('gate', path) for path in gates]
        server = stack.enter_context(dashboard.DashboardServer(args.port, sources))
        if args.auto:
            args.controls = server.controls = WatchControls(args, key)
            stack.callback(args.controls.blocks.close)
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.1},
                                  name='sentinel-dashboard')
        thread.start()
        stack.callback(thread.join)
        stack.callback(server.shutdown)
        print(f'Dashboard at http://{dashboard.ADDRESS}:{server.server_port}', flush=True)
        print(f'Watching {args.live} in {args.duration}s windows. Press Ctrl+C to stop.', flush=True)
        return service_monitor.run_capture(args, profiles, on_report=print_window)
