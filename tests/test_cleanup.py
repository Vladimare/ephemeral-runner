import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

MODULE_PATH = Path(__file__).resolve().parents[1] / 'scripts' / 'runner-cleanup.py'
spec = importlib.util.spec_from_file_location('runner_cleanup', MODULE_PATH)
mod = importlib.util.module_from_spec(spec)
import sys
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


class CleanupTests(unittest.TestCase):
    def setUp(self):
        self.cfg = mod.Config('example', 'example/project', 'er-example-abc12345',
                              'er-example-abc12345', 'example-ci', 'runner:v1')
        self.name = 'er-example-abc12345-1793132445-5892'

    def record(self, **kwargs):
        r = {'name': self.name, 'id': 50, 'status': 'offline', 'busy': False,
             'labels': [{'name': self.cfg.label}]}
        r.update(kwargs)
        return r

    def container(self, cid, *, name=None, image='runner:v1', instance='example'):
        return {
            'Id': cid,
            'Name': '/' + (name or self.name),
            'Config': {'Image': image, 'Labels': {mod.OWNERSHIP_LABEL: instance}},
        }

    def set_state_identity(self, *, cid='a' * 64, image='sha256:' + 'b' * 64):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        state_id = root / 'current-id'
        state_image = root / 'current-image'
        state_id.write_text(cid)
        state_image.write_text(image)
        return state_id, state_image

    def test_omitted_ephemeral_is_owned(self):
        self.assertTrue(mod.owned(self.cfg, self.record()))
        self.assertFalse(mod.owned(self.cfg, self.record(ephemeral=False)))

    def test_different_repo_instance_label_not_owned(self):
        self.assertFalse(mod.owned(self.cfg, self.record(labels=[{'name': 'er-gsd-abc12345'}])))
        self.assertFalse(mod.owned(self.cfg, self.record(name='er-other-abc12345-1793132445-5892')))
        self.assertFalse(mod.owned(self.cfg, self.record(name='er-example-abc12345;rm -rf /')))

    def test_sweep_only_offline_idle_missing_container(self):
        rows = [self.record(), self.record(id=51, status='online'),
                self.record(id=52, busy=True), self.record(id=53, ephemeral=False),
                self.record(id=54, labels=[{'name': 'other'}])]
        with patch.object(mod, 'runners', return_value=rows), \
                patch.object(mod, 'docker_exists', return_value=False), \
                patch.object(mod, 'delete', return_value=True) as delete:
            mod.sweep(self.cfg, dry_run=True)
            self.assertEqual(delete.call_count, 1)
            self.assertEqual(delete.call_args.args[1]['id'], 50)

    def test_docker_errors_fail_closed(self):
        result = type('Process', (), {'returncode': 1, 'stderr': 'daemon unavailable'})()
        with patch.object(mod, 'command', return_value=result):
            with self.assertRaises(RuntimeError):
                mod.docker_exists(self.name)

    def test_existing_container_never_deleted(self):
        with patch.object(mod, 'docker_exists', return_value=True), \
                patch.object(mod, 'github') as gh:
            self.assertFalse(mod.delete(self.cfg, self.record(), dry_run=False))
            gh.assert_not_called()

    def test_current_preserves_state_on_github_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            filename = Path(tmp) / 'current-name'
            filename.write_text(self.name)
            with patch.object(mod.Config, 'state', property(lambda _: filename)), \
                    patch.object(mod, 'stop_container'), \
                    patch.object(mod, 'docker_exists', return_value=False), \
                    patch.object(mod, 'runners', return_value=[self.record()]), \
                    patch.object(mod, 'delete', side_effect=RuntimeError('403')):
                with self.assertRaises(RuntimeError):
                    mod.current(self.cfg, dry_run=False)
                self.assertEqual(filename.read_text(), self.name)

    def test_current_deletes_and_clears_state_when_verified(self):
        with tempfile.TemporaryDirectory() as tmp:
            filename = Path(tmp) / 'current-name'
            filename.write_text(self.name)
            with patch.object(mod.Config, 'state', property(lambda _: filename)), \
                    patch.object(mod, 'stop_container'), \
                    patch.object(mod, 'docker_exists', return_value=False), \
                    patch.object(mod, 'runners', side_effect=[[self.record()], []]), \
                    patch.object(mod, 'delete', return_value=True) as delete:
                mod.current(self.cfg, dry_run=False)
                delete.assert_called_once()
                self.assertFalse(filename.exists())

    def test_force_rejects_stale_id_name_reuse_without_registration(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / 'current-name'
            state.write_text(self.name)
            state_id = Path(tmp) / 'current-id'
            state_id.write_text('a' * 64)
            state_image = Path(tmp) / 'current-image'
            state_image.write_text('sha256:' + 'b' * 64)
            foreign = self.container('b' * 64)
            expected = self.container('a' * 64, image='sha256:' + 'b' * 64)
            mapping = {self.name: foreign, 'a' * 64: expected}
            with patch.object(mod.Config, 'state', property(lambda _: state)), \
                    patch.object(mod.Config, 'state_id', property(lambda _: state_id)), \
                    patch.object(mod.Config, 'state_image', property(lambda _: state_image)), \
                    patch.object(mod, 'check_private_root'), \
                    patch.object(mod, 'runners', return_value=[]), \
                    patch.object(mod, 'docker_exists', return_value=True), \
                    patch.object(mod, 'inspect_container', side_effect=lambda ref: mapping.get(ref)), \
                    patch.object(mod, 'stop_container') as stop:
                with self.assertRaisesRegex(RuntimeError, 'ID mismatch'):
                    mod.current(self.cfg, dry_run=False, force=True)
                stop.assert_not_called()
                self.assertTrue(state.exists())

    def test_verify_forced_container_rejects_mismatched_image_or_label(self):
        state_id, state_image = self.set_state_identity()
        with patch.object(mod.Config, 'state_id', property(lambda _: state_id)), \
                patch.object(mod.Config, 'state_image', property(lambda _: state_image)), \
                patch.object(mod, 'check_private_root'), \
                patch.object(mod, 'docker_exists', return_value=True):
            cases = (
                self.container('a' * 64, image='sha256:' + 'c' * 64),
                self.container('a' * 64, instance='different'),
            )
            for payload in cases:
                mapping = {self.name: payload, 'a' * 64: payload}
                with self.subTest(payload=payload), \
                        patch.object(mod, 'inspect_container', side_effect=lambda ref: mapping.get(ref)):
                    with self.assertRaises(RuntimeError):
                        mod.verify_forced_container(self.cfg, self.name)

    def test_verify_forced_container_accepts_pinned_image_when_config_uses_tag(self):
        state_id, state_image = self.set_state_identity()
        payload = self.container('a' * 64, image='sha256:' + 'b' * 64)
        mapping = {self.name: payload, 'a' * 64: payload}
        with patch.object(mod.Config, 'state_id', property(lambda _: state_id)), \
                patch.object(mod.Config, 'state_image', property(lambda _: state_image)), \
                patch.object(mod, 'check_private_root'), \
                patch.object(mod, 'docker_exists', return_value=True), \
                patch.object(mod, 'inspect_container', side_effect=lambda ref: mapping.get(ref)):
            expected = mod.verify_forced_container(self.cfg, self.name)
        self.assertEqual('sha256:' + 'b' * 64, expected['image'])

    def test_verify_forced_container_missing_or_malformed_image_state_fails_closed(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        state_id = root / 'current-id'
        state_id.write_text('a' * 64)
        missing_state_image = root / 'current-image'
        with patch.object(mod.Config, 'state_id', property(lambda _: state_id)), \
                patch.object(mod.Config, 'state_image', property(lambda _: missing_state_image)), \
                patch.object(mod, 'check_private_root'), \
                patch.object(mod, 'docker_exists', return_value=True):
            with self.assertRaisesRegex(RuntimeError, 'current-image state is missing'):
                mod.verify_forced_container(self.cfg, self.name)
        malformed = root / 'current-image'
        malformed.write_text('runner:v1')
        with patch.object(mod.Config, 'state_id', property(lambda _: state_id)), \
                patch.object(mod.Config, 'state_image', property(lambda _: malformed)), \
                patch.object(mod, 'check_private_root'), \
                patch.object(mod, 'docker_exists', return_value=True):
            with self.assertRaisesRegex(RuntimeError, 'Invalid current-image state'):
                mod.verify_forced_container(self.cfg, self.name)

    def test_verify_forced_container_unknown_inspect_fails_closed(self):
        state_id, state_image = self.set_state_identity()
        with patch.object(mod.Config, 'state_id', property(lambda _: state_id)), \
                patch.object(mod.Config, 'state_image', property(lambda _: state_image)), \
                patch.object(mod, 'check_private_root'), \
                patch.object(mod, 'docker_exists', return_value=True), \
                patch.object(mod, 'inspect_container', side_effect=RuntimeError('inspect error')):
            with self.assertRaisesRegex(RuntimeError, 'inspect error'):
                mod.verify_forced_container(self.cfg, self.name)

    def test_force_known_owned_busy_runner_stops_then_retains_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / 'current-name'
            state.write_text(self.name)
            expected = {'id': 'a' * 64, 'name': self.name, 'image': self.cfg.image, 'instance': self.cfg.instance}
            with patch.object(mod.Config, 'state', property(lambda _: state)), \
                    patch.object(mod, 'verify_forced_container', return_value=expected), \
                    patch.object(mod, 'stop_container') as stop, \
                    patch.object(mod, 'runners', return_value=[dict(self.record(), busy=True)]):
                with self.assertRaisesRegex(RuntimeError, 'retry later'):
                    mod.current(self.cfg, dry_run=False, force=True)
                stop.assert_called_once_with(self.name, expected=expected)
                self.assertTrue(state.exists())

    def test_force_refetches_registration_after_stop_and_rejects_busy_transition(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / 'current-name'
            state.write_text(self.name)
            expected = {'id': 'a' * 64, 'name': self.name, 'image': 'sha256:' + 'b' * 64, 'instance': self.cfg.instance}
            before = [self.record(status='offline', busy=False)]
            after = [self.record(status='online', busy=True)]
            with patch.object(mod.Config, 'state', property(lambda _: state)), \
                    patch.object(mod, 'verify_forced_container', return_value=expected), \
                    patch.object(mod, 'stop_container') as stop, \
                    patch.object(mod, 'runners', side_effect=[before, after]), \
                    patch.object(mod, 'delete') as delete:
                with self.assertRaisesRegex(RuntimeError, 'retry later'):
                    mod.current(self.cfg, dry_run=False, force=True)
                stop.assert_called_once_with(self.name, expected=expected)
                delete.assert_not_called()
                self.assertTrue(state.exists())

    def test_force_refetch_failure_after_stop_preserves_state_and_skips_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / 'current-name'
            state.write_text(self.name)
            expected = {'id': 'a' * 64, 'name': self.name, 'image': 'sha256:' + 'b' * 64, 'instance': self.cfg.instance}
            before = [self.record(status='offline', busy=False)]
            with patch.object(mod.Config, 'state', property(lambda _: state)), \
                    patch.object(mod, 'verify_forced_container', return_value=expected), \
                    patch.object(mod, 'stop_container') as stop, \
                    patch.object(mod, 'runners', side_effect=[before, RuntimeError('outage')]), \
                    patch.object(mod, 'delete') as delete:
                with self.assertRaisesRegex(RuntimeError, 'outage'):
                    mod.current(self.cfg, dry_run=False, force=True)
                stop.assert_called_once_with(self.name, expected=expected)
                delete.assert_not_called()
                self.assertTrue(state.exists())

    def test_force_no_verified_container_never_falls_back_to_name_stop(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / 'current-name'
            state.write_text(self.name)
            with patch.object(mod.Config, 'state', property(lambda _: state)), \
                    patch.object(mod, 'runners', return_value=[]), \
                    patch.object(mod, 'docker_exists', side_effect=[False, True]), \
                    patch.object(mod, 'stop_container') as stop:
                with self.assertRaisesRegex(RuntimeError, 'Container exists; state preserved'):
                    mod.current(self.cfg, dry_run=False, force=True)
                stop.assert_not_called()
                self.assertTrue(state.exists())

    def test_stop_container_requires_verified_identity(self):
        with self.assertRaisesRegex(RuntimeError, 'requires verified container identity'):
            mod.stop_container(self.name, expected=None)

    def test_config_parses_generated_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / 'example').mkdir()
            (base / 'example' / 'config.env').write_text(
                'REPOSITORY=example/project\nRUNNER_LABEL=er-example-abc12345\n'
                'RUNNER_PREFIX=er-example-abc12345\nDOCKER_NETWORK=example-ci\n'
                'RUNNER_IMAGE=ephemeral-runner:2.338.0\n'
            )
            (base / 'example' / 'auth.curl.conf').write_text('header = "Authorization: Bearer TEST"\n')
            with patch.object(mod, 'CONFIG_BASE', base), patch.object(mod, 'check_private_root'):
                cfg = mod.load_config('example')
                self.assertEqual(cfg.repository, 'example/project')
                self.assertTrue(cfg.valid_name(self.name))

    def test_dangerous_instance_rejected_before_io(self):
        for name in ('../file', 'EXAMPLE', '', 'example/other'):
            with self.assertRaises(ValueError):
                mod.load_config(name)

    def test_config_rejects_extra_shell_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / 'example').mkdir()
            (base / 'example' / 'config.env').write_text('REPOSITORY=$(curl.example.com)\n')
            with patch.object(mod, 'CONFIG_BASE', base), patch.object(mod, 'check_private_root'):
                with self.assertRaises(ValueError):
                    mod.load_config('example')


if __name__ == '__main__':
    unittest.main()
