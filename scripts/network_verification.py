#!/usr/bin/env python3
"""Opt-in, non-destructive network verification for disposable Linux hosts.

This harness is intentionally conservative: it does not install firewall rules,
flush tables, or assume that a named Docker bridge is isolated. Every probe is
classified with fail-closed semantics when the backend, DNS or listener state is
unknown.
"""

import argparse
import errno
import ipaddress
import json
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

VALID_STATUSES = ('BLOCKED', 'REACHABLE', 'INCONCLUSIVE', 'NOT_TESTED')
DEFAULT_TARGETS = (
    {'name': 'host-gateway', 'family': 4, 'port': 443, 'target': 'gateway'},
    {'name': 'host-local', 'family': 4, 'port': 22, 'target': '127.0.0.1'},
    {'name': 'ipv6', 'family': 6, 'port': 443, 'target': '::1'},
)


def normalize_status(value: Any) -> str:
    if value is None:
        return 'NOT_TESTED'
    text = str(value).strip().upper()
    aliases = {
        'OK': 'REACHABLE',
        'REACHABLE': 'REACHABLE',
        'BLOCKED': 'BLOCKED',
        'FILTERED': 'BLOCKED',
        'TIMED_OUT': 'BLOCKED',
        'TIMEOUT': 'BLOCKED',
        'INCONCLUSIVE': 'INCONCLUSIVE',
        'UNKNOWN': 'INCONCLUSIVE',
        'NOT-TESTED': 'NOT_TESTED',
        'NOT_TESTED': 'NOT_TESTED',
    }
    return aliases.get(text, 'INCONCLUSIVE')


def family_to_socket(family: Any) -> int | None:
    if family in (None, 'auto', 'ANY', 'unspecified'):
        return socket.AF_UNSPEC
    symbol = str(family).strip().lower()
    mapping = {'4': socket.AF_INET, '6': socket.AF_INET6, 'ipv4': socket.AF_INET, 'ipv6': socket.AF_INET6,
               'inet': socket.AF_INET, 'inet6': socket.AF_INET6}
    if isinstance(family, int) and family in (socket.AF_INET, socket.AF_INET6):
        return family
    if symbol in mapping:
        return mapping[symbol]
    return None


def parse_target(entry: str) -> tuple[str, int, int | None]:
    raw = entry.strip()
    if not raw:
        raise ValueError('empty target is not allowed')
    if raw.startswith('['):
        host, port = raw[1:].rsplit(']:', 1)
    else:
        host, port = raw.rsplit(':', 1)
    if not host:
        raise ValueError(f'Invalid target: {entry!r}')
    try:
        port_number = int(port)
    except ValueError as exc:
        raise ValueError(f'Invalid port in target: {entry!r}') from exc
    family = None if ':' not in host else 6
    return host, port_number, family


def is_ip_literal(value: Any) -> bool:
    if value is None:
        return False
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


def classify_probe(*, status: Any = None, target: Any = None, family: Any = None,
                   ipv6_enabled: bool | None = None, firewall_backend: Any = None,
                   dns_ok: bool = True, target_exists: bool = True,
                   result: Any = None, reason: str | None = None) -> str:
    """Classify a probe result conservatively; unknown network state is never safe."""
    normalized = normalize_status(status)
    if normalized in {'BLOCKED', 'REACHABLE'}:
        return normalized
    if result is not None:
        result_value = normalize_status(result)
        if result_value in {'BLOCKED', 'REACHABLE'}:
            return result_value

    if family == 6 and ipv6_enabled is False:
        return 'NOT_TESTED'
    if family == 6 and ipv6_enabled is None:
        return 'NOT_TESTED'
    backend = str(firewall_backend or '').strip().lower()
    if backend and backend not in {'iptables', 'nftables', 'docker', 'unknown'}:
        return 'INCONCLUSIVE'
    if backend == 'unknown':
        return 'INCONCLUSIVE'
    if not dns_ok and not is_ip_literal(target):
        return 'INCONCLUSIVE'
    if not target_exists:
        return 'INCONCLUSIVE'
    if normalized == 'NOT_TESTED':
        return 'NOT_TESTED'
    if reason and ('dns' in reason.lower() or 'missing' in reason.lower() or 'no usable address family' in reason.lower()):
        return 'INCONCLUSIVE'
    return 'INCONCLUSIVE'


def probe_target(host: str, *, port: int = 443, family: int | None = None, timeout: float = 1.0) -> Mapping[str, Any]:
    """Attempt a TCP connection without assuming that a timeout proves a firewall block."""
    if not host:
        raise ValueError('host is required')
    families = (family_to_socket(family) or socket.AF_UNSPEC,)
    if families[0] == socket.AF_UNSPEC:
        families = (socket.AF_INET, socket.AF_INET6)
    last_error = None
    for family_id in families:
        if family_id not in (socket.AF_INET, socket.AF_INET6):
            continue
        sock = None
        try:
            info = socket.getaddrinfo(host, port, family_id, socket.SOCK_STREAM)
            for family_info, _, _, _, sockaddr in info:
                sock = socket.socket(family_info, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                sock.connect(sockaddr)
                return {'status': 'REACHABLE', 'host': host, 'port': port, 'family': family_info}
        except socket.timeout:
            return {'status': 'BLOCKED', 'host': host, 'port': port, 'family': family_id, 'reason': 'timed out'}
        except ConnectionRefusedError:
            return {'status': 'INCONCLUSIVE', 'host': host, 'port': port, 'family': family_id, 'reason': 'connection refused'}
        except OSError as error:
            last_error = error
            if getattr(error, 'errno', None) in {errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL}:
                continue
            return {'status': 'INCONCLUSIVE', 'host': host, 'port': port, 'family': family_id, 'reason': str(error)}
        finally:
            if sock is not None:
                sock.close()
    if last_error is not None:
        return {'status': 'INCONCLUSIVE', 'host': host, 'port': port, 'family': family, 'reason': str(last_error)}
    return {'status': 'NOT_TESTED', 'host': host, 'port': port, 'family': family, 'reason': 'no usable address family'}


def verify_targets(targets: Sequence[Mapping[str, Any]] | None = None, *, firewall_backend: Any = None,
                   dns_ok: bool = True, ipv6_enabled: bool | None = None) -> list[dict[str, Any]]:
    """Verify a set of operator-specified, known-listening targets."""
    if targets is None:
        targets = DEFAULT_TARGETS
    results = []
    for target in targets:
        name = str(target.get('name') or 'probe')
        host = target.get('target')
        family = target.get('family')
        port = int(target.get('port', 443))
        if host is None or host == 'gateway':
            result = {'status': 'NOT_TESTED', 'name': name, 'reason': 'missing target'}
        else:
            result = probe_target(host, port=port, family=family)
        status = classify_probe(
            status=result.get('status'),
            target=host,
            family=family,
            ipv6_enabled=ipv6_enabled,
            firewall_backend=firewall_backend,
            dns_ok=dns_ok,
            target_exists=bool(host and host != 'gateway'),
            reason=result.get('reason'),
        )
        entry = {'name': name, 'status': status, 'target': host, 'family': family, 'port': port,
                 'reason': result.get('reason', '')}
        if 'status' in result:
            entry['probe_status'] = result['status']
        results.append(entry)
    return results


def run_in_docker_bridge(args: argparse.Namespace) -> list[dict[str, Any]]:
    if not args.docker_network:
        raise ValueError('docker network is required')
    if shutil.which('docker') is None:
        raise RuntimeError('docker is required when --docker-network is set')
    repo_root = str(Path(__file__).resolve().parents[1])
    command = ['docker', 'run', '--rm', '--network', args.docker_network,
               '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
               '-v', f'{repo_root}:/workspace:ro', '--entrypoint', 'python3',
               args.docker_image, '/workspace/scripts/network_verification.py', '--json',
               '--backend', args.backend, '--dns-ok' if args.dns_ok else '--dns-fail',
               '--target', *[f'{target}' for target in args.target]]
    if args.ipv6_enabled is not None:
        if args.ipv6_enabled:
            command.append('--ipv6-enabled')
        else:
            command.append('--no-ipv6')
    result = subprocess.run(command, text=True, capture_output=True, timeout=120)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or 'docker probe failed')
    data = json.loads(result.stdout)
    if 'statuses' not in data:
        raise RuntimeError('expected statuses in docker probe output')
    return data['statuses']


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--json', action='store_true', help='emit JSON instead of human-readable output')
    parser.add_argument('--backend', default='unknown', help='firewall backend as reported by Docker or host: iptables/nftables/docker/unknown')
    parser.add_argument('--dns-ok', action='store_true', default=True, help='set to confirm DNS works for the selected targets')
    parser.add_argument('--dns-fail', action='store_false', dest='dns_ok', help='treat DNS as failed (fail-closed)')
    parser.add_argument('--ipv6-enabled', action='store_true', default=None, help='mark IPv6 as available when enabled on this host')
    parser.add_argument('--no-ipv6', action='store_false', dest='ipv6_enabled', help='mark IPv6 as unavailable and report NOT_TESTED')
    parser.add_argument('--docker-network', help='run the probe inside a disposable container attached to this Docker bridge network')
    parser.add_argument('--docker-image', default='python:3.12-slim', help='Docker image to use for a bridge-scoped probe container')
    parser.add_argument('--allow-inconclusive', action='store_true', help='allow INCONCLUSIVE results to exit 0')
    parser.add_argument('--allow-not-tested', action='store_true', help='allow NOT_TESTED results to exit 0')
    parser.add_argument('--allow-blocked', action='store_true', help='allow BLOCKED results to exit 0')
    parser.add_argument('--target', action='append', default=[], help='add a target in host:port form (for example 127.0.0.1:22 or [::1]:443)')
    args = parser.parse_args(argv)
    if args.docker_network:
        report = run_in_docker_bridge(args)
    else:
        targets = []
        for entry in args.target:
            host, port, family = parse_target(entry)
            targets.append({'name': host, 'target': host, 'port': port, 'family': family})
        if not targets:
            targets = list(DEFAULT_TARGETS)
        report = verify_targets(targets, firewall_backend=args.backend, dns_ok=args.dns_ok, ipv6_enabled=args.ipv6_enabled)
    if args.json:
        payload = {'statuses': report, 'backend': args.backend, 'dns_ok': args.dns_ok, 'ipv6_enabled': args.ipv6_enabled}
        json.dump(payload, sys.stdout, indent=2, sort_keys=True)
        print()
    else:
        for row in report:
            print(f"{row['name']}: {row['status']} ({row.get('reason') or 'no reason'})")
    statuses = {row['status'] for row in report}
    if statuses - {'REACHABLE'}:
        if args.allow_inconclusive and 'INCONCLUSIVE' in statuses:
            statuses.discard('INCONCLUSIVE')
        if args.allow_not_tested and 'NOT_TESTED' in statuses:
            statuses.discard('NOT_TESTED')
        if args.allow_blocked and 'BLOCKED' in statuses:
            statuses.discard('BLOCKED')
        if statuses - {'REACHABLE'}:
            return 1
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        print(f'FAIL: {exc}', file=sys.stderr)
        raise SystemExit(1)
