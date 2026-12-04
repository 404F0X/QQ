"""Finite MODEL wait adapters only; no native worker or Owner factory."""
import threading
import unittest
from contextlib import nullcontext
from types import SimpleNamespace as NS
from unittest.mock import patch
from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
from qq_nt_replica.primary_windows_threads import WindowsSDKThreadService as Service
from qq_nt_replica.primary_windows_signer import WindowsSigner


def fixture():
    s = Service.__new__(Service)
    s._timeout_ms = 10000
    s._closing = s._draining = s._active_owner = False
    s._gate = threading.Event()
    s._execution = threading.Lock()
    s._check_owner = lambda: None
    s._runtime = NS()
    s._threads = []
    s._secondary = []
    s._failure = None
    s._retire_joined_domains = lambda: None
    s._failure_for_raise = lambda: s._failure
    s._registrar = NS(operation=lambda **kw: nullcontext())
    s._close_token = object()
    s._queues_empty = lambda task: False
    return s


class DrainWaitModel(unittest.TestCase):
    def test_invalid_before_gate_or_state(self):
        for value in (True, False, 1.0, -1, 0xffffffff, '10'):
            s = fixture()
            with self.subTest(value=value), self.assertRaises(InputError):
                s.drain(timeout_ms=value)
            self.assertFalse(s._draining)
            self.assertFalse(s._gate.is_set())

    def test_wait_chain_and_default_close_path(self):
        for value in (None, 0, 65000, 0xfffffffe):
            for consume in (True, False):
                s = fixture()
                expected = 10000 if value is None else value
                calls = []
                primary = dict(handle=1, handle_closed=False)
                row = dict(_kind='secondary', handle=2, handle_closed=False, state='parked_at_BD4B60',
                           task=4, thread_id=5, joined=False)
                class Checkpoint:
                    def wait(self, seconds):
                        calls.append(('checkpoint', seconds))
                        if len([x for x in calls if x[0] == 'checkpoint']) == 2:
                            row['state'] = 'returned'
                        return True
                row['_checkpoint'] = Checkpoint()
                launch = NS(joined=True, handle_closed=True, exit_code=0, failure=None, retired=True)
                launch.join = lambda ms: calls.append(('join', ms))
                row['_launch'] = launch
                s._issue_ticket = lambda *a: None
                s._kernel = NS(WaitForSingleObject=lambda h, ms: calls.append(('primary', ms)) or 0,
                               GetExitCodeThread=lambda *a: True, CloseHandle=lambda h: True)
                s._threads, s._secondary = [primary, row], [row]
                with patch('qq_nt_replica.primary_creator_domain._open_ids', return_value=set()), patch('qq_nt_replica.primary_creator_domain._closing_ids', return_value=set()):
                    if consume:
                        s.drain(timeout_ms=value)
                    else:
                        # close's existing call omits the override.
                        s._quiesce(consume=False)
                actual = expected if consume else 10000
                self.assertEqual(calls, [('primary', actual), ('checkpoint', actual / 1000),
                                         ('checkpoint', actual / 1000), ('join', actual)])
                self.assertEqual(s._timeout_ms, 10000)
                self.assertFalse(s._draining)

    def test_false_checkpoint_retains_draining(self):
        s = fixture()
        seen = []
        row = dict(handle=2, handle_closed=False,
                   _checkpoint=NS(wait=lambda seconds: seen.append(seconds) or False))
        s._threads = s._secondary = [row | {'_kind': 'secondary'}]
        with self.assertRaisesRegex(PrimarySemanticUnavailable, 'not reached a proved'):
            s.drain(timeout_ms=65000)
        self.assertEqual(seen, [65])
        self.assertTrue(s._draining)

    def test_existing_failure_cannot_succeed(self):
        s = fixture()
        failure = RuntimeError('original')
        s._failure = failure
        with patch('qq_nt_replica.primary_creator_domain._open_ids', return_value=set()):
            with self.assertRaises(RuntimeError) as caught:
                s.drain(timeout_ms=65000)
        self.assertIs(caught.exception, failure)
        self.assertIs(s._failure, failure)

    def test_signer_forwarding_and_busy_guard(self):
        owner = WindowsSigner.__new__(WindowsSigner)
        owner._check_owner = lambda: None
        owner._signer = NS(runtime=object())
        owner._busy = False
        seen = []
        owner._threads = NS(drain=lambda **kw: seen.append(kw))
        with patch('qq_nt_replica.primary_outer_init.require_selected_outer_ready'):
            owner.drain()
            owner.drain(timeout_ms=65000)
            owner._busy = True
            with self.assertRaises(InputError):
                owner.drain(timeout_ms=1)
        self.assertEqual(seen, [dict(timeout_ms=None), dict(timeout_ms=65000)])

    def test_second_checkpoint_timeout_retains_draining(self):
        s = fixture()
        waits = []
        def wait(seconds):
            waits.append(seconds)
            return len(waits) == 1
        row = dict(_kind='secondary', handle=2, handle_closed=False,
                   state='parked_at_BD4B60', task=4, _checkpoint=NS(wait=wait))
        s._threads = s._secondary = [row]
        s._issue_ticket = lambda *args: None
        with self.assertRaisesRegex(PrimarySemanticUnavailable, 'continuation has not returned'):
            s.drain(timeout_ms=65000)
        self.assertEqual(waits, [65, 65])
        self.assertTrue(s._draining)

    def test_wait_failure_diagnostic_uses_actual_timeout(self):
        s = fixture()
        s._crt_domains = {}
        s._holder_values = {}
        s._holder_active = set()
        s._module_pending = {}
        row = dict(state='running', _diagnostic_role='bootstrap', wait_result=258)
        self.assertEqual(dict(s._safe_wait_failure(0, row, timeout_ms=65000))['timeout_ms'], 65000)
        self.assertEqual(dict(s._safe_wait_failure(0, row))['timeout_ms'], 10000)
        self.assertEqual(s._timeout_ms, 10000)
