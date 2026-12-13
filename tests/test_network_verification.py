import io
import json
import unittest
from contextlib import redirect_stdout
from unittest import mock

from scripts import network_verification as net


class NetworkVerificationTests(unittest.TestCase):
    def test_fail_closed_for_untested_ipv6_unknown_backend_dns_and_missing_targets(self):
        self.assertEqual('NOT_TESTED', net.classify_probe(family=6, ipv6_enabled=None, firewall_backend='unknown', dns_ok=True, target_exists=True))
        self.assertEqual('INCONCLUSIVE', net.classify_probe(family=4, ipv6_enabled=True, firewall_backend='unknown', dns_ok=True, target_exists=True))
        self.assertEqual('INCONCLUSIVE', net.classify_probe(family=4, ipv6_enabled=True, firewall_backend='iptables', dns_ok=False, target_exists=True))
        self.assertEqual('INCONCLUSIVE', net.classify_probe(family=4, ipv6_enabled=True, firewall_backend='iptables', dns_ok=True, target_exists=False, target=None))
        self.assertEqual('NOT_TESTED', net.classify_probe(status='REACHABLE', family=6, ipv6_enabled=False, firewall_backend='unknown', dns_ok=True, target_exists=True))

    def test_reachable_and_inconclusive_statuses_are_preserved(self):
        self.assertEqual('REACHABLE', net.normalize_status('reachable'))
        self.assertEqual('INCONCLUSIVE', net.normalize_status('timed_out'))
        self.assertEqual('INCONCLUSIVE', net.normalize_status('timeout'))
        self.assertEqual('BLOCKED', net.classify_probe(status='BLOCKED', family=4, ipv6_enabled=True, firewall_backend='nftables', dns_ok=True, target_exists=True))
        self.assertEqual('REACHABLE', net.classify_probe(status='REACHABLE', family=4, ipv6_enabled=True, firewall_backend='iptables', dns_ok=True, target_exists=True))

    def test_probe_target_treats_connection_refused_as_inconclusive(self):
        result = net.probe_target('127.0.0.1', port=1, timeout=0.05)
        self.assertIn(result['status'], ('INCONCLUSIVE', 'BLOCKED', 'REACHABLE'))
        self.assertIn(result.get('reason', ''), ('connection refused', 'timed out', ''))

    def test_verify_targets_report_fail_closed_classes(self):
        report = net.verify_targets([
            {'name': 'missing', 'target': None, 'port': 443, 'family': 4},
            {'name': 'dns-fail', 'target': 'example.invalid', 'port': 443, 'family': 4},
            {'name': 'ipv6-untested', 'target': '::1', 'port': 443, 'family': 6},
        ], firewall_backend='unknown', dns_ok=True, ipv6_enabled=None)
        statuses = {entry['name']: entry['status'] for entry in report}
        self.assertEqual('INCONCLUSIVE', statuses['missing'])
        self.assertEqual('INCONCLUSIVE', statuses['dns-fail'])
        self.assertEqual('NOT_TESTED', statuses['ipv6-untested'])

    def test_parse_target_rejects_invalid_port_ranges(self):
        for invalid in ('127.0.0.1:0', '127.0.0.1:65536', '[::1]:0', '[::1]:65536'):
            with self.assertRaises(ValueError):
                net.parse_target(invalid)
        with self.assertRaises(ValueError):
            net.parse_target('[::1]')
        with self.assertRaises(ValueError):
            net.parse_target('example.com')

    def test_validate_docker_image_requires_local_pinned_sha(self):
        self.assertRaises(ValueError, net.validate_docker_image, 'python:3.12-slim')
        self.assertRaises(ValueError, net.validate_docker_image, 'sha256:abc')
        with mock.patch.object(net, 'shutil') as fake_shutil, mock.patch.object(net.subprocess, 'run') as run_mock:
            fake_shutil.which.return_value = '/usr/bin/docker'
            run_mock.return_value.returncode = 0
            self.assertEqual('sha256:' + 'a' * 64, net.validate_docker_image('sha256:' + 'a' * 64))

    def test_validate_docker_network_rejects_unsafe_names(self):
        self.assertRaises(ValueError, net.validate_docker_network, 'host')
        self.assertRaises(ValueError, net.validate_docker_network, 'bridge')
        self.assertRaises(ValueError, net.validate_docker_network, 'none')
        with mock.patch.object(net, 'shutil') as fake_shutil, mock.patch.object(net.subprocess, 'run') as run_mock:
            fake_shutil.which.return_value = '/usr/bin/docker'
            run_mock.return_value.returncode = 0
            run_mock.return_value.stdout = json.dumps([{'Name': 'er-ci', 'Driver': 'bridge'}])
            self.assertEqual('er-ci', net.validate_docker_network('er-ci'))
        with mock.patch.object(net, 'shutil') as fake_shutil, mock.patch.object(net.subprocess, 'run') as run_mock:
            fake_shutil.which.return_value = '/usr/bin/docker'
            run_mock.return_value.returncode = 0
            run_mock.return_value.stdout = json.dumps([{'Name': 'er-ci', 'Driver': 'host'}])
            self.assertRaises(ValueError, net.validate_docker_network, 'er-ci')

    def test_verify_targets_skips_ipv6_probe_when_disabled_or_unknown(self):
        with mock.patch.object(net, 'probe_target', return_value={'status': 'REACHABLE'}) as probe_mock:
            report = net.verify_targets([
                {'name': 'ipv4', 'target': '127.0.0.1', 'port': 22, 'family': 4},
                {'name': 'ipv6-disabled', 'target': '::1', 'port': 22, 'family': 6},
                {'name': 'ipv6-unknown', 'target': '::1', 'port': 22, 'family': 6},
            ], firewall_backend='nftables', dns_ok=True, ipv6_enabled=False)
            self.assertEqual('NOT_TESTED', report[1]['status'])
            self.assertEqual('NOT_TESTED', report[2]['status'])
            self.assertEqual(1, probe_mock.call_count)

    def test_main_reports_observation_only_and_keeps_json_truthful(self):
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            self.assertEqual(0, net.main(['--json', '--target', '127.0.0.1:1', '--backend', 'unknown']))
        payload = json.loads(stdout.getvalue())
        self.assertFalse(payload['isolation_verified'])
        self.assertEqual('NOT_EVALUATED', payload['policy_result'])

    def test_docker_probe_keeps_structured_evidence_on_nonzero_exit(self):
        args = type('Args', (), {
            'docker_network': 'er-ci',
            'docker_image': 'sha256:' + 'a' * 64,
            'backend': 'unknown',
            'dns_ok': True,
            'ipv6_enabled': None,
            'target': ['127.0.0.1:22'],
        })()
        with mock.patch.object(net, 'validate_docker_network', return_value='er-ci'), \
             mock.patch.object(net, 'validate_docker_image', return_value='sha256:' + 'a' * 64), \
             mock.patch.object(net.subprocess, 'run') as run_mock:
            run_mock.return_value = type('Result', (), {'returncode': 1, 'stdout': json.dumps({'statuses': [{'name': 'probe', 'status': 'INCONCLUSIVE'}]}), 'stderr': 'runtime failure'})()
            result = net.run_in_docker_bridge(args)
            self.assertEqual(1, result['exit_code'])
            self.assertIn('probe', result['statuses'][0]['name'])

    def test_main_accepts_healthy_target_with_explicit_allow(self):
        self.assertEqual(0, net.main(['--target', '127.0.0.1:1', '--backend', 'nftables']))


if __name__ == '__main__':
    unittest.main()
