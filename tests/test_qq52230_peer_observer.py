"""Offline cleanup failure regressions. No Frida, process or target API access."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

TOOL = Path(__file__).resolve().parents[1] / 'tools/qq52230_peer_observer'
with patch.dict(sys.modules):
    sys.path.insert(0, str(TOOL))
    try:
        spec = importlib.util.spec_from_file_location('qq52230_peer_observer_run', TOOL / 'run.py')
        run = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(run)
    finally:
        sys.path.pop(0)


class Cancel:
    def cancel(self):
        pass


class ObserverCleanupChecks(unittest.TestCase):
    def invoke(self, root, failure=None, pair=True):
        calls = []
        raw = Path(root) / 'new-private-output'
        class Identity:
            def __init__(self, pid, expected):
                calls.append('identity-open')
            def snapshot(self):
                calls.append('identity-snapshot')
                if failure == 'identity-before-attach':
                    raise RuntimeError('PRIVATE_SNAPSHOT_ERROR')
                return {'same_instance_alive': True}
            def close(self):
                calls.append('handle-close')
                if failure == 'handle-close':
                    raise RuntimeError('PRIVATE_CLOSE_ERROR')
        class Script:
            def on(self, name, callback):
                self.callback = callback
            def load(self, **kwargs):
                calls.append('load')
            def initialize(self, guards, **kwargs):
                calls.append('initialize')
                self.pre = [{'rva': g['rva'], 'hex': g['hex']} for g in guards['guards']]
                if failure == 'initialize':
                    raise RuntimeError('PRIVATE_PARTIAL_INIT_ERROR')
                if pair:
                    self.callback({'type': 'send', 'payload': {'kind': 'PAIR', 'raw_key': 'PRIVATE_MODEL_KEY'}}, None)
                return {'pre': self.pre, 'hooks': 2}
            def stop(self, **kwargs):
                calls.append('stop')
                if failure == 'stop':
                    raise RuntimeError('PRIVATE_STOP_ERROR')
                return {'post': [] if failure == 'code-readback' else self.pre}
            def unload(self, **kwargs):
                calls.append('unload')
                if failure == 'unload':
                    raise RuntimeError('PRIVATE_UNLOAD_ERROR')
        script = Script()
        script.exports_sync = script
        class Session:
            def on(self, *args):
                pass
            def create_script(self, *args, **kwargs):
                return script
            def detach(self, **kwargs):
                calls.append('detach')
                if failure == 'detach':
                    raise RuntimeError('PRIVATE_DETACH_ERROR')
        def attach(pid, **kwargs):
            calls.append('attach')
            return Session()
        frida = SimpleNamespace(__version__='17.9.3', Cancellable=Cancel,
                                get_local_device=lambda: SimpleNamespace(attach=attach))
        before = {t.ident for t in threading.enumerate()}
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            with patch.object(run, 'ProcessIdentity', Identity), patch.dict(sys.modules, {'frida': frida}):
                args = ['--pid', '123', '--expected-creation-filetime', '456',
                        '--output-dir', str(raw), '--live-GO']
                if pair:
                    code = run.main(args)  # The actual CLI return path used to ignore cleanup failures.
                else:
                    result = run.observe(SimpleNamespace(pid=123, expected_creation_filetime=456,
                                                        output_dir=raw), frida, Identity, window=.001)
                    code = result['exit_code']
        self.assertEqual({t.ident for t in threading.enumerate()}, before)
        self.assertNotIn('PRIVATE', stdout.getvalue())
        summary = json.loads(stdout.getvalue())
        result = json.loads((raw / 'result.json').read_text(encoding='utf-8'))
        return code, result, summary, calls, raw

    def test_cleanup_failures_return_nonzero_and_attempt_later_cleanup(self):
        for failure in ('stop', 'code-readback', 'unload', 'detach', 'handle-close'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as root:
                code, result, summary, calls, raw = self.invoke(root, failure)
                self.assertEqual(code, 1)
                self.assertEqual(result['outcome'], 'UNKNOWN')
                self.assertEqual(summary['outcome'], 'UNKNOWN')
                self.assertFalse(result['cleanup_ok'])
                tail = calls[calls.index('stop'):]
                self.assertEqual(tail, ['stop', 'unload', 'detach', 'identity-snapshot', 'handle-close'])

    def test_partial_initialization_is_not_a_successful_restoration(self):
        with tempfile.TemporaryDirectory() as root:
            code, result, summary, calls, raw = self.invoke(root, 'initialize')
            self.assertEqual(code, 1)
            self.assertFalse(result['initialized'])
            self.assertIsNone(result['cleanup']['code_restored'])
            self.assertTrue(result['cleanup']['stopped'])
            self.assertTrue(result['cleanup']['handle_closed'])
            self.assertEqual(calls[-5:], ['stop', 'unload', 'detach', 'identity-snapshot', 'handle-close'])

    def test_failed_first_identity_snapshot_still_closes_owned_handle(self):
        with tempfile.TemporaryDirectory() as root:
            code, result, summary, calls, raw = self.invoke(root, 'identity-before-attach')
            self.assertEqual(code, 1)
            self.assertNotIn('attach', calls)
            self.assertEqual(calls[-1], 'handle-close')
            self.assertTrue(result['cleanup']['handle_closed'])
            self.assertIsNone(result['cleanup']['detached'])

    def test_only_pair_with_completed_cleanup_returns_zero(self):
        with tempfile.TemporaryDirectory() as root:
            code, result, summary, calls, raw = self.invoke(root)
            self.assertEqual(code, 0)
            self.assertEqual(result['outcome'], 'PAIR_CAPTURED')
            self.assertTrue(result['cleanup_ok'])
        with tempfile.TemporaryDirectory() as root:
            code, result, summary, calls, raw = self.invoke(root, pair=False)
            self.assertEqual(code, 2)
            self.assertEqual(result['status'], 'NO_CAPTURE')
            self.assertTrue(result['cleanup_ok'])

    def test_cleanup_continues_if_private_error_report_cannot_be_written(self):
        original = Path.write_text
        def write(path, *args, **kwargs):
            if path.name == 'stopped-error.json':
                raise OSError('PRIVATE_DISK_ERROR')
            return original(path, *args, **kwargs)
        with tempfile.TemporaryDirectory() as root, patch.object(Path, 'write_text', write):
            code, result, summary, calls, raw = self.invoke(root, 'stop')
            self.assertEqual(code, 1)
            self.assertIn('stopped-error.json', result['evidence_errors'])
            self.assertEqual(calls[-1], 'handle-close')
            self.assertTrue(result['cleanup']['handle_closed'])

    def test_existing_output_is_preserved_without_target_access(self):
        with tempfile.TemporaryDirectory() as root:
            raw = Path(root) / 'existing'
            raw.mkdir()
            (raw / 'sentinel').write_text('OWNED_HISTORY', encoding='utf-8')
            with patch.object(run, 'ProcessIdentity', side_effect=AssertionError('must not open')):
                with self.assertRaises(FileExistsError):
                    run.observe(SimpleNamespace(output_dir=raw), object())
            self.assertEqual((raw / 'sentinel').read_text(encoding='utf-8'), 'OWNED_HISTORY')


if __name__ == '__main__':
    unittest.main()
