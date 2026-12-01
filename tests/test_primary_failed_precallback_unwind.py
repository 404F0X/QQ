"""MODEL pre-callback host-exception cleanup; no Owner/native/SDK execution."""
from collections import Counter
import unittest
from unittest.mock import patch

from qq_nt_replica.primary_logger import _String
from qq_nt_replica.primary_memory import PrimaryMemoryLimit
from qq_nt_replica import primary_request_response as response
from qq_nt_replica import primary_request_transport as transport
from test_primary_response_material_frame import runtime


class FailedPrecallbackUnwind(unittest.TestCase):
    def test_response_constructor_failure_releases_only_local_acquisition(self):
        for cleanup_failure in (False, True):
            with self.subTest(cleanup_failure=cleanup_failure):
                value = runtime()
                lock = value.image_base + 0x677D048
                value.locks[lock] = 3
                storage = value._operator_new(0x80)
                output, source, metadata, status = storage, storage + 24, storage + 48, storage + 72
                wire = _String.construct(value, b'\x0a\x28' + b'c' * 40 + b'\x1a\x28' + b'd' * 40)
                info = _String.construct(value, bytes(32))
                wire.write_to(source); info.write_to(metadata)
                failure = PrimaryMemoryLimit('MODEL material constructor failure')
                cleanup_error = RuntimeError('MODEL local String release failed')
                freed, unmapped = [], []
                original_free, original_unmap = value._free_allocation, value.memory.unmap
                local_pointers = []

                def fault(*args, **kwargs):
                    self.assertEqual(kwargs, {'frame_size': 0x338})
                    local_pointers.extend(p for p in value.allocations if p not in (storage, wire.get(16, 8), info.get(16, 8)))
                    raise failure

                def free(pointer):
                    freed.append(pointer)
                    if cleanup_failure and pointer == local_pointers[-1]:
                        raise cleanup_error
                    original_free(pointer)

                def unmap(address):
                    unmapped.append(address)
                    return original_unmap(address)

                try:
                    with patch.object(response, '_MaterialState', side_effect=fault) as constructor, \
                         patch.object(value, '_free_allocation', side_effect=free), \
                         patch.object(value.memory, 'unmap', side_effect=unmap):
                        with self.assertRaises(PrimaryMemoryLimit) as caught:
                            response.respond(value, output, source, 1, metadata, status)
                    self.assertIs(caught.exception, failure)
                    constructor.assert_called_once()
                    self.assertEqual(value.locks[lock], 3)
                    self.assertEqual(len(local_pointers), 2)
                    self.assertFalse(any(source == 'request.response_status' for _, _, source in value.memory.writes))
                    self.assertEqual(freed, list(reversed(local_pointers)))
                    self.assertEqual(len(set(unmapped)), len(unmapped))
                    self.assertEqual(sum(name == 'LeaveCriticalSection' for name, *_ in value.events), 1)
                    self.assertFalse(any(name in ('request.response_material_verified', 'request.completion_consumed') for name, *_ in value.events))
                    if cleanup_failure:
                        self.assertIn(local_pointers[-1], value.allocations)
                        self.assertTrue(any('MODEL local String release failed' in note for note in failure.__notes__))
                    else:
                        self.assertFalse(any(p in value.allocations for p in local_pointers))
                    self.assertFalse(any(region.name == '1CD3CB0.response_consumer_frame' for region in value.memory._region_snapshot()))
                finally:
                    for pointer in list(value.allocations):
                        original_free(pointer)

    def test_completion_constructor_failure_preserves_original_pending(self):
        for cleanup_failure in (False, True):
            with self.subTest(cleanup_failure=cleanup_failure):
                value = runtime()
                gate, node, record = (value._operator_new(size) for size in (0x80, 56, 192))
                value.memory.write(gate, bytes(0x80), source='MODEL receiver')
                value.memory.write(node, bytes(56), source='MODEL pending node')
                value.memory.write(record, bytes(192), source='MODEL pending record')
                sequence, original_refcount, receiver_count = 7, 2, 4
                value.memory.store(gate + 32, node, 8, source='MODEL root')
                value.memory.store(node + 32, sequence, 8, source='MODEL sequence')
                value.memory.store(node + 40, record + 24, 8, source='MODEL alias')
                value.memory.store(node + 48, record, 8, source='MODEL control')
                value.memory.store(record + 8, original_refcount, 4, source='MODEL original references')
                value.memory.store(record + 128, sequence, 8, source='MODEL record sequence')
                for offset, data in ((24, b'MODEL tag'), (48, transport._COMMANDS[1]), (72, bytes(32))):
                    _String.construct(value, data).write_to(record + offset)
                storage = value._operator_new(0x80)
                wire = _String.construct(value, b'\x0a\x28' + b'c' * 40)
                wire.write_to(storage)
                pending_bytes = value.memory.read(node, 56)
                original_allocations = set(value.allocations)
                failure = PrimaryMemoryLimit('MODEL material constructor failure')
                cleanup_error = RuntimeError('MODEL local audit destroy failed')
                calls, local_destroyed, freed, unmapped = [], [], [], []
                original_free, original_unmap = value._free_allocation, value.memory.unmap
                original_audit_destroy = transport_audit.destroy
                counts = {'receiver': receiver_count}

                def invoke(actual, rva, *args):
                    self.assertIs(actual, value)
                    calls.append(rva)
                    if rva == 0xBA21A0:
                        return gate
                    if rva == 0x75B070:
                        self.assertEqual(args, (gate + 56,))
                        counts['receiver'] += 1
                        return
                    if rva == 0x75B0A0:
                        self.assertEqual(args, (gate + 56,))
                        counts['receiver'] -= 1
                        return
                    if rva == 0x1CD3CB0:
                        return response.respond(value, *args)
                    self.fail(f'unexpected callback or Source invoke {rva:X}')

                def destroy(actual, event):
                    local_destroyed.append(event)
                    if cleanup_failure:
                        raise cleanup_error
                    return original_audit_destroy(actual, event)

                def free(pointer):
                    freed.append(pointer)
                    return original_free(pointer)

                def unmap(address):
                    unmapped.append(address)
                    return original_unmap(address)

                try:
                    with patch.object(transport, '_invoke', side_effect=invoke), \
                         patch.object(transport, '_logger', return_value=0), \
                         patch.object(transport, 'feature', return_value=0), \
                         patch.object(transport_audit, 'begin', side_effect=lambda actual: actual.events.append(('MODEL global audit begin',))) as begin, \
                         patch.object(transport_audit, 'destroy', side_effect=destroy), \
                         patch.object(response, '_MaterialState', side_effect=failure) as constructor, \
                         patch.object(value, '_free_allocation', side_effect=free), \
                         patch.object(value.memory, 'unmap', side_effect=unmap):
                        with self.assertRaises(PrimaryMemoryLimit) as caught:
                            transport._complete(value, gate, storage, wire.get(16, 8), len(wire.value()), 1, sequence, 0, consume_command=False)
                    self.assertIs(caught.exception, failure)
                    constructor.assert_called_once(); begin.assert_called_once()
                    self.assertEqual(calls.count(0x1CD3CB0), 1)
                    self.assertEqual(calls.count(0x75B070), 1)
                    self.assertEqual(calls.count(0x75B0A0), 1)
                    self.assertEqual(counts['receiver'], receiver_count)
                    self.assertEqual(value.memory.load(record + 8, 4), original_refcount)
                    self.assertEqual(value.memory.read(node, 56), pending_bytes)
                    self.assertEqual(value.memory.load(gate + 32, 8), node)
                    self.assertEqual(value.memory.load(record + 128, 8), sequence)
                    self.assertEqual(value.locks[value.image_base + 0x677D048], 0)
                    self.assertEqual(len(local_destroyed), 1)
                    self.assertTrue(all(n == 1 for n in Counter(freed).values()))
                    self.assertTrue(all(n == 1 for n in Counter(unmapped).values()))
                    self.assertFalse(any(region.name in ('1CD3CB0.response_consumer_frame', '1CE9930.request_completion_frame') for region in value.memory._region_snapshot()))
                    self.assertFalse(any(event[0] in ('request.completion_consumed', 'request.response_material_verified', 'worker.response_parsed') for event in value.events))
                    self.assertFalse(any(source == 'request.business_success' for _, _, source in value.memory.writes))
                    if not cleanup_failure:
                        self.assertEqual(set(value.allocations), original_allocations)
                    if cleanup_failure:
                        self.assertTrue(any('MODEL local audit destroy failed' in note for note in failure.__notes__))
                finally:
                    for pointer in list(value.allocations):
                        original_free(pointer)


from qq_nt_replica import primary_request_audit as transport_audit
