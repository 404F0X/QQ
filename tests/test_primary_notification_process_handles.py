import hashlib
import unittest
from unittest.mock import patch
from signature_core import load_core


class ByteVectorChecks(unittest.TestCase):
    def test_resize_with_real_upper_allocator(self):
        core = load_core()
        try:
            with core.activate():
                from qq_nt_replica.primary_signer import PrimarySigner, SigningEnvironment
                from qq_nt_replica.primary_notification_files import FileSelectorMaterial
                from qq_nt_replica.primary_custom_allocator import install_model_allocator, dispose_model_allocator
                from qq_nt_replica.primary_worker_consumer import _invoke
                from qq_nt_replica.primary_notification_process_handles import _resize
                from qq_nt_replica.primary_vm import PrimarySemanticUnavailable, PrimaryProgramLimit
                for crt in (False, True):
                    with self.subTest(crt=crt):
                        signer = PrimarySigner(SigningEnvironment(cursor=None, process_path=b'C:/explicit/m.exe', module_path=b'C:/explicit/m.dll', stack_modules=()), initial_stack=None, primary_backend='direct')
                        runtime = signer.runtime
                        memory = runtime.memory
                        raw = b'explicit --notcmalloc\0' if crt else b'explicit-model-custom\0'
                        pointer = 0x7600000000
                        initial = bytes(2)
                        material = FileSelectorMaterial(initial, pointer, raw, 'synthetic-test-input', 'explicit-model', hashlib.sha256(initial + pointer.to_bytes(8, 'little') + raw).hexdigest())
                        install_model_allocator(runtime, material, supplier=signer.addresses.allocation)
                        descriptor = signer.addresses.allocation(24, False)[2]
                        memory.map(descriptor, bytearray(24), name='explicit byte vector descriptor', initialized=True)
                        _resize(runtime, descriptor, 4)
                        first = memory.load(descriptor, 8)
                        self.assertEqual(memory.read(first, 4), bytes(4))
                        memory.write(first, b'abcd', source='explicit vector payload')
                        _resize(runtime, descriptor, 2)
                        _resize(runtime, descriptor, 3)
                        self.assertEqual(memory.read(first, 4), b'ab\0d')
                        _resize(runtime, descriptor, 3)
                        _resize(runtime, descriptor, 5)
                        second = memory.load(descriptor, 8)
                        self.assertNotEqual(first, second)
                        self.assertEqual(memory.load(descriptor + 16, 8) - second, 8)
                        self.assertEqual(memory.read(second, 5), b'ab\0\0\0')
                        self.assertFalse(any(region.address == first for region in memory._regions))
                        snapshot = memory.read(descriptor, 24)
                        payload = memory.read(second, 5)
                        # Fail only the allocator storage hook; resize and dispatcher remain real.
                        if not crt:
                            hooks = runtime._custom_allocator_backend.storage.hooks
                            with patch.object(hooks, 'before_allocate', side_effect=MemoryError('explicit allocation failure')):
                                with self.assertRaises(MemoryError):
                                    _resize(runtime, descriptor, 9)
                        else:
                            with patch.object(runtime, '_allocations', new=lambda size, zero: (size, zero, 0)):
                                with self.assertRaises(PrimaryProgramLimit):
                                    _resize(runtime, descriptor, 9)
                        self.assertEqual(memory.read(descriptor, 24), snapshot)
                        self.assertEqual(memory.read(second, 5), payload)
                        with self.assertRaises(PrimarySemanticUnavailable):
                            _resize(runtime, descriptor, 1 << 63)
                        self.assertEqual(memory.read(descriptor, 24), snapshot)
                        _resize(runtime, descriptor, 0)
                        self.assertEqual(memory.load(descriptor, 8), second)
                        self.assertEqual(memory.load(descriptor + 8, 8), second)
                        self.assertTrue(any(region.address == second for region in memory._regions))
                        _invoke(runtime, 0xB75029, second)
                        dispose_model_allocator(runtime)
        finally:
            core.close()


if __name__ == '__main__':
    unittest.main()
