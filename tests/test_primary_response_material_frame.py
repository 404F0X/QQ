"""MODEL mapped-frame contracts only; no owner/native reply or install evidence."""
import unittest

from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_logger import _String
from qq_nt_replica.primary_memory import PrimaryMemoryLimit
from qq_nt_replica.primary_request_entry import _MaterialState
from qq_nt_replica.primary_request_material import RequestMaterial
from qq_nt_replica.primary_request_response import respond
from test_primary_feature4_worker import MemoryRuntime


def runtime():
    value = MemoryRuntime()
    value.memory.map(value.image_base + 0x677D000, bytearray(0x200),
                     name='MODEL material globals', initialized=True)
    value.locks = {value.image_base + 0x677D048: 0}
    return value


class ResponseMaterialFrame(unittest.TestCase):
    def test_response_enters_material_state_with_its_original_338_frame(self):
        value = runtime()
        storage = value._operator_new(0x80)
        output, source, metadata, status = storage, storage + 24, storage + 48, storage + 72
        _String.construct(value, b'').write_to(source)
        metadata_value = _String.construct(value, bytes(32))
        metadata_value.write_to(metadata)
        frame = value.next
        try:
            self.assertEqual(respond(value, output, source, 0, metadata, status), output)
            self.assertEqual(value.memory.load(status, 4), 0)
            self.assertEqual(_String.read(value, output).value(), b'')
            self.assertEqual(value.locks[value.image_base + 0x677D048], 0)
            with self.assertRaises(PrimaryMemoryLimit):
                value.memory._span(frame, 1)
        finally:
            metadata_value.destroy()
            value._free_allocation(storage)

    def test_two_fixed_callers_keep_exact_original_frame_and_global_state(self):
        for size in (0x338, 0x448):
            with self.subTest(size=size):
                value = runtime()
                frame = 0x200000
                value.memory.map(frame, bytearray(size), name='MODEL exact frame', initialized=False)
                region, offset = value.memory._span(frame, size)
                state = _MaterialState(value, frame, frame_size=size)
                self.assertIs(state.runtime, value)
                self.assertEqual(state.frame_region, (frame, region, size))
                self.assertIs(state.frame_region[1], region)
                self.assertEqual(offset, 0)
                self.assertEqual(state.current, RequestMaterial(bytes(168)))
                self.assertEqual(state.lookup(b'absent'), (state.current, False))
                self.assertFalse(state.reset())
                self.assertEqual(len(region.data), size)
                self.assertFalse(any(region.initialized))

    def test_wrong_size_interior_offset_and_unsupported_contract_are_rejected(self):
        cases = ((0x338, 0x448, 0, PrimaryMemoryLimit),
                 (0x448, 0x338, 0, InputError),
                 (0x448, 0x338, 8, InputError),
                 (0x449, 0x448, 0, InputError),
                 (0x448, 0x339, 0, InputError),
                 (0x448, True, 0, InputError),
                 (0x448, 824.0, 0, InputError))
        for mapped_size, contract_size, offset, error in cases:
            with self.subTest(mapped=mapped_size, contract=contract_size, offset=offset):
                value = runtime()
                frame = 0x200000
                value.memory.map(frame, bytearray(mapped_size), name='MODEL rejected frame', initialized=False)
                with self.assertRaises(error):
                    _MaterialState(value, frame + offset, frame_size=contract_size)
