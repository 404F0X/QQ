"""MODEL: serialized protocol state; no physical Windows execution claim."""
import sys
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from qq_nt_replica.primary_windows_threads import WindowsSDKThreadService
from qq_nt_replica.primary_device_request import _DeviceDrainGrant
from qq_nt_replica.errors import InputError


class FailureTransferTests(unittest.TestCase):
    def fixture(self):
        service = object.__new__(WindowsSDKThreadService)
        tid = threading.get_native_id()
        row = dict(thread_id=tid, task=12, state='parked_at_BD4B60',
                   _resume=threading.Event(), _checkpoint=threading.Event())
        service._secondary = [row]
        service._runtime = NS(image_base=0)
        service._failure = None
        service._execution = threading.Lock()
        service._execution.acquire()
        service._execution_tid = tid
        service._closing = False
        service._ticket_sequence = 0
        service._check_owner = lambda: None
        domain = {}
        service._crt_domains = {tid: domain}
        self.addCleanup(service._execution.release)
        return service, row, domain

    def test_issue_failure_claim_cancels_without_consumption(self):
        service, row, domain = self.fixture()
        service._issue_ticket(row, 'drain')
        ticket = row['_ticket']
        grant = _DeviceDrainGrant(ticket, object(), (), 1, None)
        row['_device_drain_grant'] = grant
        failure = RuntimeError('primary')
        service._remember_failure(failure, row)
        self.assertNotIn('_ticket', row)
        self.assertNotIn('_device_drain_grant', row)
        self.assertIs(row['_cancelled_drain_grant'], grant)
        with self.assertRaises(RuntimeError) as caught:
            service._claim_continuation(row, domain)
        self.assertIs(caught.exception, failure)
        self.assertNotIn('consumed_ticket', row)
        self.assertNotIn('continuation_kind', row)

    def test_claim_then_failure_prevents_new_issue(self):
        service, row, domain = self.fixture()
        service._issue_ticket(row, 'drain')
        ticket = service._claim_continuation(row, domain)
        self.assertEqual(row['consumed_ticket'], ticket[0])
        failure = RuntimeError('primary')
        service._remember_failure(failure, row)
        row['state'] = 'parked_at_BD4B60'
        with self.assertRaises(RuntimeError):
            service._issue_ticket(row, 'drain')
        self.assertEqual(row['consumed_ticket'], ticket[0])
        self.assertNotIn('_cancelled_ticket', row)

    def test_foreign_domain_does_not_consume(self):
        service, row, domain = self.fixture()
        service._issue_ticket(row, 'drain')
        with self.assertRaises(InputError):
            service._claim_continuation(row, {})
        self.assertIn('_ticket', row)
        self.assertNotIn('consumed_ticket', row)

    def test_first_failure_retained(self):
        service, row, domain = self.fixture()
        first, second = RuntimeError('first'), RuntimeError('second')
        service._remember_failure(first, row)
        service._remember_failure(second, row)
        self.assertIs(service._failure, first)
        self.assertIs(row['_host_exception'], second)


class SerializedTicketBindingTests(unittest.TestCase):
    # MODEL host scheduling boundaries; production issuer and both callers run.
    def fixture(self):
        from contextlib import contextmanager
        service = object.__new__(WindowsSDKThreadService)
        tid = threading.get_native_id()
        row = dict(thread_id=tid, task=12, state='parked_at_BD4B60',
                   joined=False, handle_closed=False, handle=1,
                   _resume=threading.Event(), _checkpoint=threading.Event())
        row['_checkpoint'].set()
        service._secondary = [row]
        service._runtime = NS(image_base=0, locks={}, memory=NS(load=lambda *a: 0))
        service._failure = None
        service._execution = threading.Lock()
        service._execution_tid = None
        service._closing = False
        service._active_owner = False
        service._owner = (0, tid)
        service._ticket_sequence = 0
        service._check_owner = lambda: None
        service._sync_quiescent = lambda: True
        service._close_token = object()
        service._gate = threading.Event()
        service._drain_timeout = lambda *a: 1
        service._timeout_ms = 1
        service._queues_empty = lambda task: False
        @contextmanager
        def operation(**kw):
            self.assertIs(kw['token'], service._close_token)
            self.assertTrue(service._execution.locked())
            yield
        service._registrar = NS(operation=operation)
        return service, row

    def test_drain_binds_and_restores_identity(self):
        service, row = self.fixture()
        service._join_secondary = lambda *a, **kw: None
        # Return from the modeled continuation checkpoint without changing issuer.
        class Checkpoint:
            def wait(inner, timeout):
                return True
            def clear(inner):
                pass
        row['_checkpoint'] = Checkpoint()
        service._drain_secondary(row, consume=True)
        self.assertEqual(row['_ticket'][2], 'drain')
        self.assertIsNone(service._execution_tid)
        self.assertFalse(service._execution.locked())
        self.assertFalse(service._active_owner)

    def test_drain_exception_restores_identity_and_lock(self):
        service, row = self.fixture()
        failure = RuntimeError('issuer-primary')
        service._failure = failure
        service._execution_tid = -1
        with self.assertRaises(RuntimeError) as caught:
            service._drain_secondary(row, consume=True)
        self.assertIs(caught.exception, failure)
        self.assertEqual(service._execution_tid, -1)
        self.assertFalse(service._execution.locked())
        self.assertNotIn('_ticket', row)

    def test_issuer_still_rejects_unlocked_and_wrong_thread(self):
        service, row = self.fixture()
        service._execution_tid = threading.get_native_id()
        with self.assertRaisesRegex(InputError, 'current serialized execution'):
            service._issue_ticket(row, 'drain')
        with service._execution:
            service._execution_tid = -1
            with self.assertRaisesRegex(InputError, 'current serialized execution'):
                service._issue_ticket(row, 'drain')
        self.assertNotIn('_ticket', row)

    def test_caller_drain_preserves_stored_original_failure_cause(self):
        service, row = self.fixture()
        original = RuntimeError('original-online-audit')
        row['_caller_mode1_port'] = object()
        row['host_failure'] = type(original).__name__
        row['_host_exception'] = original
        with self.assertRaisesRegex(Exception, 'caller drain retains worker failure') as caught:
            service._drain_secondary(row, consume=True)
        self.assertIs(caught.exception.__cause__, original)
        self.assertFalse(service._execution.locked())
        self.assertIsNone(service._execution_tid)

    def test_close_mints_before_suspend_and_waits_unlocked(self):
        from contextlib import contextmanager
        service, row = self.fixture()
        service._closing = service._active_owner = True
        service._execution_tid = service._owner[1]
        service._execution.acquire()
        self.addCleanup(service._execution.release)
        service._save_domain = lambda: 'saved'
        restored = []
        service._restore_domain = restored.append
        failure = RuntimeError('wait-primary')
        @contextmanager
        def suspend():
            self.assertEqual(row['_ticket'][2], 'close')
            self.assertTrue(service._execution.locked())
            self.assertTrue(service._active_owner)
            yield
        service._registrar.current_lease = lambda: NS(suspend=suspend)
        class Checkpoint:
            def clear(inner):
                pass
            def wait(inner, timeout):
                self.assertFalse(service._execution.locked())
                self.assertIsNone(service._execution_tid)
                self.assertFalse(service._active_owner)
                raise failure
        row['_checkpoint'] = Checkpoint()
        with self.assertRaises(RuntimeError) as caught:
            service.stop_checkpoint(service._runtime, row['task'])
        self.assertIs(caught.exception, failure)
        self.assertTrue(service._execution.locked())
        self.assertEqual(service._execution_tid, service._owner[1])
        self.assertTrue(service._active_owner)
        self.assertEqual(restored, ['saved'])
        self.assertEqual(row['_ticket'][2], 'close')
        self.assertTrue(row['_resume'].is_set())


class CleanupBoundaryTests(unittest.TestCase):
    def test_foreign_frame_cannot_release_even_with_native_held_marker(self):
        from qq_nt_replica.primary_sign_lifecycle import _resume_failure_cleanup
        service = object.__new__(WindowsSDKThreadService)
        service._runtime = NS()
        service._failure = RuntimeError('primary')
        releases = []
        service._heartbeat_import = lambda *args: releases.append(args)
        port = NS(held=threading.get_native_id(), state='held')
        with self.assertRaisesRegex(InputError, 'original returned native SRW identity'):
            _resume_failure_cleanup(service, {}, {}, 'acquire', port)
        self.assertEqual(releases, [])
        self.assertEqual(port.state, 'held')

    def test_foreign_compensating_release_preserves_record(self):
        service = object.__new__(WindowsSDKThreadService)
        failure = RuntimeError('primary')
        port = NS(held=None, state='idle')
        row = {}
        owner = NS(row=row, service=service)
        runtime = NS(_primary_secondary_postfetch_owner=owner)
        service._runtime, service._failure = runtime, failure
        row['_failure_cleanup_release'] = (port, owner, None,
            threading.get_native_id(), 'acquire', failure)
        with self.assertRaisesRegex(InputError, 'compensating release'):
            service.caller_mode1_srw_release(runtime, port)
        self.assertIn('_failure_cleanup_release', row)

    def test_matching_compensation_consumes_once_without_native_release(self):
        service = object.__new__(WindowsSDKThreadService)
        failure = RuntimeError('primary')
        port = NS(held=None, state='idle')
        row = {}
        owner = NS(row=row, service=service)
        runtime = NS(_primary_secondary_postfetch_owner=owner)
        service._runtime, service._failure = runtime, failure
        # MODEL only the receipt from a prior real release, not cleanup eligibility.
        row['_failure_cleanup_release'] = (port, owner, sys._getframe(),
            threading.get_native_id(), 'acquire', failure)
        try:
            raise failure
        except RuntimeError:
            self.assertIs(service.caller_mode1_srw_release(runtime, port), False)
        self.assertNotIn('_failure_cleanup_release', row)


if __name__ == '__main__':
    unittest.main()
