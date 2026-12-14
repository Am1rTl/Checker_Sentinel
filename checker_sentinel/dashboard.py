"""Serve configured Sentinel reports on the local loopback interface."""
import argparse
import json
import os
import re
import stat
import subprocess
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from pathlib import Path
from urllib.parse import urlsplit

from .auto_scope import ScopeError
from .service_monitor import bounded


ADDRESS = '127.0.0.1'
MAX_REPORT_BYTES = 1024 * 1024
LOCAL_HOST = re.compile(r'(?:127\.0\.0\.1|localhost)(?::[0-9]{1,5})?', re.IGNORECASE)
ASSETS = {
    '/': ('index.html', 'text/html; charset=utf-8'),
    '/dashboard.css': ('dashboard.css', 'text/css; charset=utf-8'),
    '/dashboard.js': ('dashboard.js', 'text/javascript; charset=utf-8'),
}


def open_report(path, kind):
    flags = os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_REPORT_BYTES:
            raise ValueError('unsupported file')
        raw = stream.read(MAX_REPORT_BYTES + 1)
    if len(raw) > MAX_REPORT_BYTES:
        raise ValueError('oversized report')
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError('invalid report')
    if kind == 'gate':
        valid = data.get('kind') == 'gate' and isinstance(data.get('listen'), dict) and isinstance(data.get('counts'), dict)
    else:
        valid = isinstance(data.get('capture'), dict) and isinstance(data.get('services'), list)
    if not valid:
        raise ValueError('unexpected report type')
    json.dumps(data, allow_nan=False)
    return data, datetime.fromtimestamp(info.st_mtime, timezone.utc).isoformat()


def snapshot(path, kind, key):
    report = {'kind': kind, 'id': key, 'name': path.name}
    try:
        report['data'], report['file_updated_at'] = open_report(path, kind)
    except FileNotFoundError:
        report['state'] = 'missing'
    except OSError:
        report['state'] = 'unreadable'
    except (ValueError, RecursionError, OverflowError):
        report['state'] = 'invalid'
    else:
        report['state'] = 'ok'
    return report


class DashboardServer(ThreadingHTTPServer):
    def __init__(self, port, sources):
        self.sources = sources
        self.controls = None
        web = files('checker_sentinel.web')
        self.assets = {url: (web.joinpath(name).read_bytes(), mime) for url, (name, mime) in ASSETS.items()}
        super().__init__((ADDRESS, port), DashboardHandler)


class DashboardHandler(BaseHTTPRequestHandler):
    timeout = 5

    def do_POST(self):
        controls = self.server.controls
        if not controls or self.path != '/api/control':
            self.send_error(501)
            return
        host = self.headers.get('Host', '')
        if (not LOCAL_HOST.fullmatch(host) or self.headers.get('Origin') != 'http://' + host
                or self.headers.get('Content-Type') != 'application/json'
                or self.headers.get('X-Sentinel') != 'watch'):
            self.send_error(403)
            return
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= 2048:
                raise ValueError('Некорректный размер запроса')
            request = json.loads(self.rfile.read(size))
            if not isinstance(request, dict):
                raise ValueError('Ожидался объект')
            controls.change(request)
        except ValueError as exc:
            self.send_response(400)
            body = json.dumps({'error': str(exc)}).encode()
        except (OSError, subprocess.SubprocessError, ScopeError):
            self.send_response(503)
            body = json.dumps({'error': 'Проверьте доступ к nftables и сетевым интерфейсам'}).encode()
        else:
            self.send_response(200)
            body = b'{}'
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        hosts = self.headers.get_all('Host') or []
        if len(hosts) != 1 or LOCAL_HOST.fullmatch(hosts[0]) is None:
            self.send_error(HTTPStatus.FORBIDDEN)
            return
        try:
            target = urlsplit(self.path)
        except ValueError:
            self.send_error(HTTPStatus.BAD_REQUEST)
            return
        if target.scheme or target.netloc:
            self.send_error(HTTPStatus.BAD_REQUEST)
            return
        if target.path == '/api/snapshots':
            reports = [snapshot(path, kind, key) for key, (kind, path) in enumerate(self.server.sources)]
            data = {'sources': reports}
            if self.server.controls:
                data['controls'] = self.server.controls.state()
            body = json.dumps(data, allow_nan=False).encode('utf-8')
            mime = 'application/json; charset=utf-8'
        elif target.path in self.server.assets:
            body, mime = self.server.assets[target.path]
        else:
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        self.send_response(HTTPStatus.OK)
        self.send_header('Content-Type', mime)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, fmt, *args):
        # Frequent polling is visible in the dashboard itself.
        pass


def main(argv=None):
    parser = argparse.ArgumentParser(prog='checker-sentinel web', description=__doc__)
    parser.add_argument('--gate', action='append', type=Path, default=[], metavar='PATH',
                        help='gate --stats-file snapshot, repeat for multiple listeners')
    parser.add_argument('--monitor', action='append', type=Path, default=[], metavar='PATH',
                        help='monitor --json report, repeat for multiple captures')
    parser.add_argument('--port', type=bounded(1, 65535), default=8765, help='local dashboard port (default: 8765)')
    args = parser.parse_args(argv)
    sources = [('gate', path) for path in args.gate] + [('monitor', path) for path in args.monitor]
    sources = list(dict.fromkeys(sources))
    if not sources:
        parser.error('specify at least one --gate or --monitor report')
    if len(sources) > 32:
        parser.error('at most 32 reports can be displayed')
    with DashboardServer(args.port, sources) as server:
        print(f'Checker Sentinel dashboard at http://{ADDRESS}:{server.server_port}', flush=True)
        server.serve_forever()
