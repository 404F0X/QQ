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
                        from qq_nt_replica.primary_notification_process_handles import (
                            ObjectQueryResult, _object_type, _object_name, _destroy_wide)
                        from types import SimpleNamespace
                        target = runtime.image_base + 0x6D891D8
                        memory.map(target, (0x12345678).to_bytes(8, 'little'), name='explicit query target', initialized=True)
                        output = signer.addresses.allocation(24, False)[2]
                        memory.map(output, bytearray(24), name='explicit wide output', initialized=True)
                        for helper, info in ((_object_type, 2), (_object_name, 1)):
                            for mode in ('normal', 'long', 'odd', 'zero', 'null', 'fail', 'retry', 'retryfail'):
                                calls = []
                                def query(rt, request):
                                    calls.append(request)
                                    self.assertEqual(request.target, 0x12345678)
                                    self.assertEqual(request.handle, 99)
                                    self.assertEqual(request.information_class, info)
                                    if len(calls) == 1:
                                        self.assertEqual(request.preimage, bytes(4096))
                                    if mode in ('retry', 'retryfail') and len(calls) == 1:
                                        return ObjectQueryResult(0xC0000004, 5000, request.preimage)
                                    if mode in ('retry', 'retryfail'):
                                        self.assertEqual(request.size, 5000)
                                        self.assertNotEqual(request.buffer, calls[0].buffer)
                                    if mode in ('fail', 'retryfail'):
                                        return ObjectQueryResult(0xC0000001, 77, request.preimage)
                                    payload = ('long-wide-payload' if mode == 'long' else 'File').encode('utf-16-le')
                                    length = 0 if mode == 'zero' else len(payload) + (mode == 'odd')
                                    raw = bytearray(request.preimage)
                                    raw[:2] = length.to_bytes(2, 'little')
                                    raw[8:16] = (0 if mode == 'null' else request.buffer + 32).to_bytes(8, 'little')
                                    raw[32:32+len(payload)] = payload
                                    return ObjectQueryResult(0, 88, bytes(raw))
                                runtime.notification_process_handle_observations = SimpleNamespace(query_object=query)
                                self.assertEqual(helper(runtime, output, 99), output)
                                long = memory.load(output, 1) & 1
                                chars = memory.load(output + 8, 8) if long else memory.load(output, 1) >> 1
                                ptr = memory.load(output + 16, 8) if long else output + 2
                                expected = ('<Unknown>' if info == 2 else '') if mode in ('null', 'fail', 'retryfail') else ('' if mode == 'zero' else ('long-wide-payload' if mode == 'long' else 'File'))
                                self.assertEqual(memory.read(ptr, chars * 2 + 2), expected.encode('utf-16-le') + bytes(2))
                                self.assertEqual(len(calls), 2 if mode.startswith('retry') else 1)
                                self.assertFalse(any(region.address == calls[-1].buffer for region in memory._regions))
                                _destroy_wide(runtime, output)
                        from qq_nt_replica.primary_notification_process_handles import _query_object
                        memory.write(descriptor, bytes(24), source='explicit query preimage')
                        memory.write(output, bytes(24), source='explicit output sentinel')
                        # Even a benign first effect must not be applied before a later bad one.
                        for effects in (((descriptor, b'x'),), ((output, b'x'),),
                                        ((descriptor, b'x'), (output, b'y')),
                                        ((descriptor, b'x'), (descriptor, b'y'))):
                            runtime.notification_process_handle_observations = SimpleNamespace(
                                query_object=lambda rt, req: ObjectQueryResult(0, 0, bytes(24), effects))
                            with self.assertRaises(PrimarySemanticUnavailable):
                                _query_object(runtime, 99, 1, descriptor, 24, 0)
                            self.assertEqual(memory.read(descriptor, 24), bytes(24))
                            self.assertEqual(memory.read(output, 24), bytes(24))
                        raw = bytearray(24)
                        raw[:2] = (2).to_bytes(2, 'little')
                        raw[8:16] = output.to_bytes(8, 'little')
                        runtime.notification_process_handle_observations = SimpleNamespace(
                            query_object=lambda rt, req: ObjectQueryResult(0, 0, bytes(raw)))
                        with self.assertRaises(PrimarySemanticUnavailable):
                            _query_object(runtime, 99, 1, descriptor, 24, 0)
                        self.assertEqual(memory.read(descriptor, 24), bytes(24))
                        del runtime.notification_process_handle_observations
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
