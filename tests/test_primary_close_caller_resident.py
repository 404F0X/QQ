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

    def test_incomplete_caller_evidence_never_becomes_resident(self):
        for missing in ('checkpoint', 'source_frame', 'destination', 'queue_links',
                        'pending_source', 'pending_local', 'native_still_active'):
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
                elif missing == 'pending_source':
                    values[0x1090] = 1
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
