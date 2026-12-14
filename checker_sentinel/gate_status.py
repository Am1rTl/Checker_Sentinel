"""Display a snapshot written by the TCP proxy."""
import argparse
import json
from pathlib import Path


ADMISSION = {
    'learn': 'Admission is open while learning.',
    'observe': 'Admission is open because learning yielded no usable allowlist.',
    'shadow': 'Sources outside the allowlist count as would_block and remain eligible to connect.',
    'enforce': 'Sources outside the allowlist are rejected before connecting to the backend.',
}


def endpoint(address, port):
    host = f'[{address}]' if ':' in address else address
    return f'{host}:{port}'


def summary(snapshot):
    mode = snapshot['mode']
    limits = snapshot['limits']
    counts = snapshot['counts']
    traffic = snapshot['bytes']
    lines = [
        f"{snapshot['status'].capitalize()} | Updated {snapshot['updated_at']} | Uptime {snapshot['uptime_seconds']} s",
        f"{endpoint(**snapshot['listen'])} -> {endpoint(**snapshot['backend'])}",
        f"Mode {mode} (configured {snapshot['requested_mode']}). {ADMISSION[mode]}",
        f"Active {snapshot['active']}/{limits['capacity']} | Accepted {counts['accepted']} | Forwarded {counts['forwarded']}",
        f"Blocked {counts['blocked']} | Would block {counts['would_block']} | Disconnected {counts['disconnected']}",
        f"Capacity rejections {counts['overload']} | Idle timeouts {counts['idle']} | Errors {counts['errors']} "
        f"(upstream connect {counts['backend_connect_errors']}, relay {counts['relay_errors']})",
        f"Bytes relayed | To backend {traffic['client_to_backend']} | To clients {traffic['backend_to_client']}",
        f"Limits | Idle {limits['idle_seconds']} s | Upstream connect {limits['backend_timeout_seconds']} s",
    ]
    learning = snapshot['learning']
    if learning is not None:
        lines += [
            f"Learning | Rounds {learning['rounds_completed']}/{learning['rounds_total']} "
            f"at {learning['period_seconds']} s | Observed sources {learning['sources_seen']}/{learning['source_limit']}",
            f"Allowlist threshold {learning['rounds_required']}/{learning['rounds_total']} rounds (at least 80%) "
            f"| Highest observed {learning['max_rounds_seen']}",
        ]
        if learning['fallback_reason'] == 'source_limit':
            lines.append('Learning reached the source limit and detected additional sources.')
        elif learning['fallback_reason'] == 'no_candidates':
            lines.append('Learning finished with zero qualifying sources.')
    rounds = snapshot['rounds_seen']
    allowed = [f'{addr} ({rounds[addr]} rounds)' if addr in rounds else addr for addr in snapshot['allowed']]
    lines.append(f"Allowlist ({len(allowed)}) | " + (', '.join(allowed) if allowed else 'empty'))
    events = snapshot.get('events', [])
    if events:
        lines.append('Recent TCP connection events')
        for event in events[:10]:
            lines.append(f"{event['timestamp']} | {event['action']} | {endpoint(**event['client'])} | {event['reason']}")
    return '\n'.join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(prog='checker-sentinel stats', description=__doc__)
    parser.add_argument('path', type=Path, help='snapshot path supplied to gate --stats-file')
    parser.add_argument('--json', action='store_true', help='show the raw JSON fields')
    args = parser.parse_args(argv)
    try:
        with args.path.open(encoding='utf-8') as fp:
            snapshot = json.load(fp)
        if not isinstance(snapshot, dict) or snapshot.get('kind') != 'gate' or snapshot.get('schema_version') != 1:
            raise ValueError('expected a gate statistics snapshot with schema version 1')
        output = json.dumps(snapshot, indent=2) if args.json else summary(snapshot)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        parser.exit(1, f'checker-sentinel stats: {args.path}: {exc}\n')
    print(output)
