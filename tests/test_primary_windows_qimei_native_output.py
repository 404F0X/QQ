"""Fake calls only: no Owner construction or native API invocation."""
import ctypes
import unittest
from qq_nt_replica.primary_windows_qimei_context import WindowsQimeiContextAPIBackend
from qq_nt_replica.primary_windows_device_hardware import adapter_buffer_effect
from qq_nt_replica.primary_qimei_storage import StorageBuffer
from qq_nt_replica.primary_qimei_context import ContextObservationError
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable


class FakeBackend(WindowsQimeiContextAPIBackend):
    def __init__(self, status=0, fault=None):
        self._targets = {123: 1}
        self._connections = set()
        self.status, self.fault = status, fault
    def _check(self):
        pass
    def _call(self, name, result, types, args):
        target, output, count = args
        self.base = ctypes.addressof(output)
        raw = bytearray(len(output))
        raw[:8] = (self.base + 704).to_bytes(8, 'little')
        for offset in (0, 704):
            raw[offset + 12:offset + 14] = b'N\0'
            raw[offset + 408:offset + 414] = b'ABCDEF'
        if self.fault == 'pointer':
            raw[:8] = (self.base + len(raw)).to_bytes(8, 'little')
        if self.fault == 'cycle':
            raw[704:712] = (self.base + 704).to_bytes(8, 'little')
        self.raw = bytes(raw)
        ctypes.memmove(output, self.raw, len(raw))
        ctypes.memmove(count, (1408).to_bytes(4, 'little'), 4)
        return self.status


class NativeOutputFake(unittest.TestCase):
    def query(self, backend, known=False):
        before = StorageBuffer(b'Z' * 11264) if known else StorageBuffer.unknown(11264)
        return backend.request('GetAdaptersInfo', (123, before, StorageBuffer((11264).to_bytes(4, 'little'))))

    def test_actual_poststate_unknown_and_known_multinode(self):
        for initialized in (False, True):
            with self.subTest(initialized=initialized):
                backend = FakeBackend()
                reply = self.query(backend, initialized)
                self.assertEqual(reply.result, 0)
                self.assertEqual(reply.base, backend.base)
                self.assertEqual(reply.output.read(), backend.raw)
                self.assertEqual(reply.output.read(0, 8), (reply.base + 704).to_bytes(8, 'little'))
                self.assertEqual(reply.size.read(), (1408).to_bytes(4, 'little'))
                for node in (0, 704):
                    self.assertEqual(reply.output.read(node + 404, 4), bytes(4))
                    self.assertEqual(reply.output.read(node + 408, 6), b'ABCDEF')
                self.assertEqual(reply.output.known, b'\1' * 11264)

    def test_bad_pointer_and_cycle_still_rejected(self):
        for fault in ('pointer', 'cycle'):
            with self.subTest(fault=fault), self.assertRaises(PrimarySemanticUnavailable):
                self.query(FakeBackend(fault=fault))

    def test_nonzero_status_does_not_promote_unknown(self):
        reply = self.query(FakeBackend(status=111))
        self.assertEqual(reply.result, 111)
        self.assertEqual(reply.size.read(), (1408).to_bytes(4, 'little'))
        self.assertEqual(reply.output.known, bytes(11264))
        with self.assertRaises(ContextObservationError):
            reply.output.read(408, 6)

    def test_generic_sparse_zero_length_remains_unknown(self):
        backend = FakeBackend()
        reply = self.query(backend)
        effect = adapter_buffer_effect(backend.raw, reply.base)
        self.assertEqual(effect.known[408:414], bytes(6))


if __name__ == '__main__':
    unittest.main()
