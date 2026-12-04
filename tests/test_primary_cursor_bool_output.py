"""MODEL caller BOOL/output ABI; no native API, desktop or Source Owner."""
import unittest
from unittest.mock import Mock

from qq_nt_replica.primary_memory import PrimaryMemory
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
from qq_nt_replica.primary_windows_caller import WindowsCallerAPIBackend, WindowsCallerObservations
from types import SimpleNamespace


class CursorBoolOutput(unittest.TestCase):
    def backend(self, result, error, raw):
        backend = WindowsCallerAPIBackend.__new__(WindowsCallerAPIBackend)
        backend.user = object()
        def call(library, name, result_type, argument_types, values):
            self.assertIs(library, backend.user)
            self.assertEqual(len(values[-1].raw), len(raw))
            values[-1].raw = raw
            return result, error
        backend._call = Mock(side_effect=call)
        backend.close = Mock()
        return backend

    def test_cursor_false_has_no_output_and_preserves_last_error(self):
        # BOOL false must discard even touched local bytes; no zero POINT claim.
        backend = self.backend(0, 87, b'TOUCHED!')
        caller = WindowsCallerObservations(backend=backend)
        self.addCleanup(caller.close)
        runtime = SimpleNamespace(memory=PrimaryMemory(), events=[])
        runtime.memory.map(0x1000, bytearray(b'ORIGINAL'), name='MODEL POINT', initialized=True)
        writes = list(runtime.memory.writes)
        self.assertEqual(caller.take(runtime, 'GetCursorPos', ()), (0, b''))
        self.assertEqual(caller.take(runtime, 'GetLastError', ()), (87, None))
        self.assertEqual(caller.records[0]['status'], 'observed')
        self.assertEqual(caller.records[0]['effect_bytes'], 0)
        self.assertEqual(runtime.memory.read(0x1000, 8), b'ORIGINAL')
        self.assertEqual(runtime.memory.writes, writes)
        backend._call.assert_called_once()

    def test_cursor_success_returns_exact_eight_bytes(self):
        raw = (-123).to_bytes(4, 'little', signed=True) + (456).to_bytes(4, 'little', signed=True)
        backend = self.backend(1, 321, raw)
        self.assertEqual(backend.request('GetCursorPos', ()), (1, raw, 321))
        backend._call.assert_called_once()

    def test_window_rect_false_keeps_original_failure(self):
        backend = self.backend(0, 5, b'?' * 16)
        with self.assertRaisesRegex(PrimarySemanticUnavailable, 'GetWindowRect did not initialize its native output'):
            backend.request('GetWindowRect', (123,))
        backend._call.assert_called_once()
