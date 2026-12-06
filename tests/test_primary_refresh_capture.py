"""Real PrimaryRuntime event-list contract; controlled MODEL, no Native IO."""
import os
from pathlib import Path
import threading
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

from qq_nt_replica.primary_authenticated_sdk_session import FreshNormalSdkSession, AuthenticatedSessionError
from qq_nt_replica.primary_memory import PrimaryMemory
from qq_nt_replica.primary_sign import PrimaryRuntime
from qq_nt_replica import primary_response_refresh as response


class RefreshCaptureModel(unittest.TestCase):
    def fixture(self, capture=True):
        runtime = PrimaryRuntime(PrimaryMemory(), filetimes=(), qpc=(), entropy=(),
            allocations=(), frames=(), tls_epoch_address=0x2000, image_base=0x180000000)
        phase = FreshNormalSdkSession.__new__(FreshNormalSdkSession)
        phase._runtime = runtime
        phase._capture_lock = threading.RLock()
        phase._identity = os.getpid(), threading.get_native_id()
        saved = []
        def record(label, **fields):
            saved.append((label, fields))
            return {'event_index': len(saved)}
        phase._capture = NS(available=True, record=record) if capture else None
        return phase, runtime, saved

    def test_real_runtime_function_and_events_survive_success_clear(self):
        phase, runtime, saved = self.fixture()
        phase._bind_refresh_capture(runtime)
        # The actual imported predicate receives this exact runtime. Its existing
        # feature-off path never reads a clock or the material cache.
        with patch.object(response, '_predicate_message'), patch.object(response, '_clock') as clock:
            self.assertEqual(response.signing_value(runtime, None, b'fallback', {}), b'fallback')
        clock.assert_not_called()
        self.assertIs(type(runtime), PrimaryRuntime)
        self.assertEqual(Path(response.signing_value.__code__.co_filename).resolve(),
                         Path(response.__file__).resolve())
        runtime.events.clear()  # Actual successful public-direct cleanup contract.
        response._record_refresh_event(runtime, 'normal.pending_enqueued', {'sdk_sequence': 7})
        runtime.events.clear()
        phase._record('checkpoint')
        phase._record('checkpoint')
        rows = [row for name, row in saved if name == 'fresh_normal.source_refresh']
        self.assertEqual([row['event_name'] for row in rows],
                         ['response.signing_value', 'normal.pending_enqueued'])
        self.assertEqual([row['event_index'] for row in rows], [0, 1])
        self.assertTrue(all(row['runtime_identity'] == id(runtime) for row in rows))
        self.assertFalse(phase._refresh_capture_binding[1].pending)

    def test_no_capture_keeps_only_original_list_and_no_queue(self):
        phase, runtime, _ = self.fixture(capture=False)
        phase._bind_refresh_capture(runtime)
        response._record_refresh_event(runtime, 'response.refresh', {'decision': 'busy'})
        self.assertFalse(hasattr(runtime, '_fresh_refresh_capture'))
        self.assertEqual(len(runtime.events), 1)

    def test_failed_receipt_keeps_pending_until_available_success(self):
        for available, receipt in ((True, None), (False, {'event_index': 1})):
            with self.subTest(available=available):
                phase, runtime, saved = self.fixture()
                phase._bind_refresh_capture(runtime)
                response._record_refresh_event(runtime, 'response.refresh', {'decision': 'busy'})
                original = phase._capture.record
                phase._capture.available = available
                phase._capture.record = lambda *a, **k: receipt
                with self.assertRaisesRegex(AuthenticatedSessionError, 'CAPTURE_UNAVAILABLE'):
                    phase._record('checkpoint')
                self.assertEqual(len(phase._refresh_capture_binding[1].pending), 1)
                phase._capture.available, phase._capture.record = True, original
                phase._record('checkpoint')
                self.assertFalse(phase._refresh_capture_binding[1].pending)

    def test_binding_never_overwrites_or_unbinds_another_capture(self):
        phase, runtime, _ = self.fixture()
        other = object()
        runtime._fresh_refresh_capture = other
        with self.assertRaisesRegex(AuthenticatedSessionError, 'ALREADY_BOUND'):
            phase._bind_refresh_capture(runtime)
        phase._unbind_refresh_capture()
        self.assertIs(runtime._fresh_refresh_capture, other)

    def test_close_failure_preserves_original_exception_and_unbinds(self):
        phase, runtime, saved = self.fixture()
        original = RuntimeError('MODEL source close failed')
        def close():
            response._record_refresh_event(runtime, 'response.claim_release', {'path': 'worker'})
            raise original
        phase._state, phase._close_failure, phase._closed_parts = 'failed', None, set()
        phase._normal = phase._carrier = phase._qimei_observations = phase._encoder = phase._inputs = None
        phase._owner = NS(close=close)
        with self.assertRaises(RuntimeError) as raised:
            phase.close()
        self.assertIs(raised.exception, original)
        self.assertIs(phase._close_failure, original)
        self.assertFalse(hasattr(runtime, '_fresh_refresh_capture'))
        self.assertEqual(saved[0][1]['event_name'], 'response.claim_release')
