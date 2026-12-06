"""Focused close-preparation MODEL; no native worker, factory or network."""
import ctypes
import os
import threading
import unittest
from contextlib import nullcontext
from types import SimpleNamespace as NS

from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
from qq_nt_replica.primary_windows_threads import WindowsSDKThreadService as Service


def fixture():
    service = Service.__new__(Service)
    task, local = 0x1000, 0x2000
    values = {head + offset: head for head in (task + 0x28, task + 0x60)
              for offset in (0, 8)}
    values[task + 0x20] = 1  # Source is running until destroy_task, not prepare.
    service._runtime = NS(memory=NS(load=lambda address, width: values.get(address, 0)))
    service._owner = os.getpid(), threading.get_native_id()
    service._timeout_ms = 0
    service._closing = service._closed = service._draining = False
    service._close_quiescing = service._active_owner = False
    service._execution, service._execution_tid = threading.Lock(), None
    service._sync_quiescent = lambda: True
    service._gate = threading.Event()
    service._close_token = object()
    service._registrar = NS(operation=lambda **kwargs: nullcontext())
    service._failure = service._holder_failure = None
    service._holder_active = set()
    service._holder_values = {}
    service._module_pending = {}
    service._crt_domains = {}
    service.prepare_heartbeat_close = lambda: None
    calls = []
    native_exit = [259]

    def exit_code(handle, pointer):
        calls.append('prove_still_active')
        ctypes.cast(pointer, ctypes.POINTER(ctypes.c_uint32))[0] = native_exit[0]
        return True

    service._kernel = NS(GetExitCodeThread=exit_code)
    launch = NS(joined=False, handle_closed=False, retired=False, exit_code=None, failure=None)

    def join(timeout):
        calls.append(('join', timeout))
        launch.joined = launch.handle_closed = True
        launch.exit_code = 0

    launch.join = join
    checkpoint = threading.Event()
    checkpoint.set()
    row = dict(_kind='secondary', task=task, state='caller_mode1_waiting',
               thread_id=service._owner[1] + 1, handle=1, handle_closed=False,
               source_completed=False, joined=False, host_failure=None,
               _checkpoint=checkpoint, _caller_mode1_port=object(), _launch=launch,
               _caller_wait_source=(NS(f_locals={'destination': local}),))
    service._threads = service._secondary = [row]
    return service, row, values, calls, native_exit


class CloseCallerResidentModel(unittest.TestCase):
    def test_teardown_debt_notes_persist_without_replacing_failure(self):
        import ast
        import hashlib
        from pathlib import Path
        import types
        from unittest.mock import patch
        from trusted_login_capture import LoginCapture
        service, row, _, calls, _ = fixture()
        row.update(state='host_failed', host_failure='OSError',
                   crt_fls_cleanup='not_observed', holder_fls_cleanup='not_observed')
        row['_host_exception'] = OSError(5, 'MODEL FLS cleanup denied at 0x123456789abc')
        row['_launch'].failure = ValueError('MODEL native epilogue failure')
        service._failure = RuntimeError('MODEL original worker failure')
        service._holder_failure = PrimarySemanticUnavailable('MODEL holder callback failure')
        service._holder_failure.code = 'MODEL_HOLDER_FAILURE'
        service._holder_values[row['thread_id']] = object()
        service._module_pending[12345] = object()
        service._crt_domains[row['thread_id']] = {}
        snapshots = []

        def snapshot():
            snapshots.append(True)
            return dict(callback_failure='RuntimeError', callbacks_active=1,
                        pending_thread_ids=(row['thread_id'],))

        service._runtime.crt_startup_observations = NS(snapshot=snapshot,
            _callback_failure=RuntimeError('MODEL original CRT callback failure'))
        service._join_secondary = lambda *a, **kw: self.fail('observation must not join')
        service.stop_checkpoint = lambda *a, **kw: self.fail('observation must not stop')
        with self.assertRaises(PrimarySemanticUnavailable) as raised:
            service.finish_workers()
        error = raised.exception
        message = 'secondary shutdown retains live, failed or unknown source/native obligations'
        self.assertEqual(error.args, (message,))
        self.assertEqual(snapshots, [True])  # Only the guard's pre-existing snapshot.
        self.assertEqual(calls, [])
        note = error.__notes__[0]
        for expected in ('thread_handle', 'launch_retirement', 'crt_domain',
                         'holder_value', 'crt_pending', "'ordinal': 0", "'kind': 'secondary'",
                         "'state': 'host_failed'", "'joined': False", "'handle_closed': False",
                         "'source_completed': False", "'launch_retired': False",
                         "'crt_fls_cleanup': 'not_observed'", "'allow_resident': False",
                         "'allow_creator': True", "'host_error': 'OSError'",
                         "'launch_error': 'ValueError'", "'worker_failure': 'RuntimeError'",
                         "'holder_failure': 'PrimarySemanticUnavailable'",
                         "'crt_callback_failure': 'RuntimeError'"):
            self.assertIn(expected, note)
        self.assertNotIn('0x123456789abc', note)
        self.assertNotIn('MODEL', note)  # No arbitrary failure text/attributes.
        self.assertNotIn('object at', note)
        self.assertFalse(row['joined'])
        self.assertFalse(row['_launch'].retired)

        # Execute the actual signer failure handler/group construction, with only
        # earlier preflights replaced. AST extraction avoids all native imports.
        source = Path(__file__).resolve().parents[1] / 'src/qq_nt_replica/primary_windows_signer.py'
        tree = ast.parse(source.read_text(encoding='utf-8'))
        signer_class = next(node for node in tree.body if isinstance(node, ast.ClassDef)
                            and node.name == 'WindowsSigner')
        signer_class.body = [node for node in signer_class.body if isinstance(node, ast.FunctionDef)
                             and node.name in ('_check_owner', '_release_resources', 'close')]
        summary = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                       and node.name == '_error_summary')
        scope = dict(__package__='qq_nt_replica', os=os, threading=threading,
                     nullcontext=nullcontext, hashlib=hashlib,
                     PrimarySemanticUnavailable=PrimarySemanticUnavailable)
        exec(compile(ast.Module(body=[summary, signer_class], type_ignores=[]), str(source), 'exec'), scope)
        owner = scope['WindowsSigner'].__new__(scope['WindowsSigner'])
        owner._pid, owner._thread = service._owner
        owner._state, owner._busy, owner._cleanup_failure = 'open', False, None
        owner._cleanup_outcomes, owner.diagnostics = [], {'model': True}
        owner._successful_operation_result = None
        for name in ('_construction_cleanup', '_own_cold12', '_registrar',
                     '_core_observations', '_supplied_environment'):
            setattr(owner, name, None)
        for name in ('_worker_wmi_pending', '_worker_system_records_pending',
                     '_worker_hardware_pending', '_worker_process_records_pending', '_worker_files_pending'):
            setattr(owner, name, False)
        owner._threads = service
        service.prepare_close = lambda: calls.append('prepare_close')
        modules = {}
        for module, function in (('primary_windows_request_capi', 'preflight'),
                                 ('primary_client_configuration_scope', 'preflight_owner'),
                                 ('primary_windows_mmkv_host_init', 'preflight_close')):
            stub = types.ModuleType('qq_nt_replica.' + module)
            setattr(stub, function, lambda owner: None)
            modules[stub.__name__] = stub
        with patch.dict('sys.modules', modules):
            with self.assertRaises(ExceptionGroup) as grouped:
                owner.close()
        self.assertEqual(owner._state, 'cleanup_failed')
        self.assertEqual(owner._cleanup_outcomes[-1]['stage'], 'sdk_threads_finish_workers')
        self.assertEqual(owner._cleanup_outcomes[-1]['status'], 'failed')
        self.assertIs(type(grouped.exception.exceptions[0]), PrimarySemanticUnavailable)
        self.assertEqual(grouped.exception.exceptions[0].args, (message,))
        self.assertEqual(grouped.exception.exceptions[0].__notes__, [note])
        self.assertEqual(calls, ['prepare_close'])
        self.assertEqual(snapshots, [True, True])

        # Exercise capture.exception -> record -> JSONL without constructing a
        # real capture or retaining business frame locals.
        output = Path(os.environ['QQ_CLOSE_DEBT_CHECK_OUTPUT'])
        capture = LoginCapture.__new__(LoginCapture)
        capture.path = capture.login_root = output
        capture._lock = threading.RLock()
        capture.sequence = 0
        capture.closed, capture.available = False, True
        capture.observed, capture.failures, capture.unserialized = [], [], []
        capture.dto_types, capture.reader_types = set(), set()
        path = output / 'captured-exception.jsonl'
        with path.open('w', encoding='utf-8') as capture._events:
            capture.exception('MODEL.cleanup_exception', grouped.exception)
        self.assertTrue(capture.available)
        self.assertEqual(capture.failures, [])
        saved = path.read_text(encoding='utf-8')
        self.assertIn(message, saved)
        self.assertIn('Windows signer cleanup failed', saved)
        self.assertIn('finish_workers', saved)
        self.assertIn('in attempt', saved)
        self.assertIn("'crt_callback_failure': 'RuntimeError'", saved)
        self.assertIn('launch_retirement', saved)
        self.assertNotIn('0x123456789abc', saved)

        class BrokenObservation(dict):
            def get(self, key, default=None):
                raise RuntimeError('MODEL diagnostic observation failed')

        service._threads = service._secondary = [BrokenObservation(row)]
        with self.assertRaises(PrimarySemanticUnavailable) as retained:
            service.finish_workers()
        self.assertEqual(retained.exception.args, (message,))
        self.assertEqual(retained.exception.__notes__,
                         ['teardown debt details unavailable: RuntimeError'])
        self.assertEqual(calls, ['prepare_close'])
        self.assertFalse(row['joined'])
        self.assertFalse(row['_launch'].retired)

    def test_teardown_notes_preserve_unknown_and_success(self):
        import ast
        service, row, _, calls, _ = fixture()
        row.pop('source_completed')
        with self.assertRaises(PrimarySemanticUnavailable) as raised:
            service.finish_workers()
        note = ast.literal_eval(raised.exception.__notes__[0])
        self.assertEqual(note['rows'][0]['source_completed'], 'unknown')
        self.assertEqual(note['rows'][0]['host_error'], 'unknown')
        self.assertEqual(note['crt_pending'], 'unknown')
        self.assertFalse(note['crt_observed'])
        row.update(joined=True, handle_closed=True)
        row['_launch'].retired = True
        self.assertIsNone(service.finish_workers())
        self.assertEqual(calls, [])

    def test_prepare_retains_proved_caller_until_source_stop(self):
        service, row, values, calls, _ = fixture()
        source_fields = dict(values)
        service.prepare_close()
        self.assertEqual(calls, ['prove_still_active'])
        self.assertEqual(values, source_fields)
        self.assertEqual(row['state'], 'caller_mode1_waiting')
        self.assertFalse(row['joined'])
        self.assertFalse(row['handle_closed'])
        self.assertFalse(row['_launch'].retired)
        self.assertTrue(service._closing)
        self.assertFalse(service._draining)
        self.assertFalse(service._close_quiescing)
        # Preparation is not final shutdown and cannot discharge these debts.
        with self.assertRaisesRegex(PrimarySemanticUnavailable, 'retains live'):
            service._check_teardown_obligations(allow_resident=False)

    def test_same_resident_proof_for_public_drain(self):
        service, row, _, calls, _ = fixture()
        service._drain_secondary(row, consume=True)
        self.assertEqual(calls, ['prove_still_active'])
        self.assertFalse(row['joined'])

    def test_public_drain_still_requires_pending_work_to_be_consumed(self):
        for pending in ('queue', 'counter'):
            with self.subTest(pending=pending):
                service, row, values, calls, _ = fixture()
                if pending == 'queue':
                    head, node = row['task'] + 0x60, 0x3000
                    values.update({head: node, head + 8: node, head + 16: 1,
                                   node: head, node + 8: head})
                else:
                    values[row['task'] + 0x90] = 1
                before = dict(values)
                with self.assertRaisesRegex(PrimarySemanticUnavailable, 'timed out'):
                    service._drain_secondary(row, consume=True)
                self.assertEqual(values, before)
                self.assertEqual(calls, [])
                self.assertFalse(row['joined'])

    def test_incomplete_caller_evidence_never_becomes_resident(self):
        for missing in ('checkpoint', 'source_frame', 'destination', 'queue_links',
                        'pending_local', 'native_still_active'):
            with self.subTest(missing=missing):
                service, row, values, calls, native_exit = fixture()
                if missing == 'checkpoint':
                    row['_checkpoint'].clear()
                elif missing == 'source_frame':
                    del row['_caller_wait_source']
                elif missing == 'destination':
                    row['_caller_wait_source'][0].f_locals.clear()
                elif missing == 'queue_links':
                    values[0x1028] = 0
                elif missing == 'pending_local':
                    values[0x2010] = 1
                else:
                    native_exit[0] = 0
                with self.assertRaises(PrimarySemanticUnavailable):
                    service.prepare_close()
                self.assertFalse(row['joined'])
                self.assertFalse(row['_launch'].retired)
                self.assertFalse(any(isinstance(call, tuple) for call in calls))
                self.assertFalse(service._close_quiescing)

    def test_returned_noncaller_keeps_original_join(self):
        service, row, _, calls, _ = fixture()
        del row['_caller_mode1_port']
        row['state'] = 'source_terminated'
        service._drain_secondary(row, consume=False)
        self.assertEqual(calls, [('join', 0)])
        self.assertTrue(row['joined'])
        self.assertEqual(row['state'], 'joined')

    def test_returned_caller_also_requires_native_join(self):
        service, row, _, calls, _ = fixture()
        row['state'] = 'source_terminated'
        service._drain_secondary(row, consume=False)
        self.assertEqual(calls, [('join', 0)])
        self.assertTrue(row['joined'])

    def test_native_join_failure_retains_failure_and_safe_state_note(self):
        service, row, _, _, _ = fixture()
        row['state'] = 'source_terminated'
        failure = PrimarySemanticUnavailable('worker native termination remains unproved: 258')

        def fail(timeout):
            raise failure

        row['_launch'].join = fail
        with self.assertRaises(PrimarySemanticUnavailable) as raised:
            service._drain_secondary(row, consume=False)
        self.assertIs(raised.exception, failure)
        self.assertEqual(failure.__notes__, [
            'SDK native join worker_kind=secondary; caller_waiting=False; resident_parked=False'])
        self.assertFalse(row['joined'])
        self.assertFalse(row['handle_closed'])
        self.assertFalse(row['_launch'].retired)


if __name__ == '__main__':
    unittest.main()
