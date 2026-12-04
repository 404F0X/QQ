"""Controlled Source-memory checks; these are MODEL, never SDK evidence."""
import unittest
from contextlib import contextmanager

from qq_nt_replica.primary_memory import PrimaryMemory, UnknownMemory
from qq_nt_replica.primary_logger import _String
from qq_nt_replica.primary_feature4_worker import (
    TASK_KINDS, UnsupportedTaskExecute, construct_task, execute_task, release_task,
    enqueue_locked, take_queue_locked, task_is_current,
    construct_base_task, heartbeat_payload,
    construct_callback, clone_callback, destroy_callback, callback_image,
    registration_image, RegistrationTree, wrap_factory, register_locked, destroy_factory_wrapper,
    parse_reply, enqueue_reply_locked, task_payload,
)


class MemoryRuntime:
    def __init__(self):
        self.memory, self.image_base, self.events = PrimaryMemory(), 0x180000000, []
        self.allocations, self.next = {}, 0x100000
        self._temporaries = object()

    def _next(self, stream, name, size):
        if stream is not self._temporaries:
            raise AssertionError('unprovided MODEL input stream')
        address = self.next
        self.next += (size + 15) & ~15
        return size, address, None

    def _operator_new(self, size):
        pointer = self.next
        self.next += (size + 15) & ~15
        self.memory.map(pointer, bytearray(size), name='MODEL upper allocation', initialized=False)
        self.allocations[pointer] = size
        return pointer

    def _free_allocation(self, pointer):
        del self.allocations[pointer]
        self.memory.unmap(pointer)

    def invoke(self, vm, rva, cells):
        values = tuple(vm.cells.value(index) for index in cells)
        if rva == 0xB75000:
            return self._operator_new(values[0])
        if rva == 0xB75029:
            return self._free_allocation(values[0])
        if rva == 0x28F0:
            return None
        if rva == 0x1FE0:
            return self._free_allocation(values[0])
        if rva in (0x1C406C0, 0x1C40790, 0x1C39A50, 0x1C39A70, 0x1C408A0, 0x1C408F0):
            from qq_nt_replica.primary_feature4_worker import invoke
            return invoke(self, rva, values)
        from qq_nt_replica.primary_feature4_worker import _CARRIER_CLONES
        if rva in {entry for pair in _CARRIER_CLONES for entry in pair} or rva in {
                0x1C33440, 0x1C334A0, 0x1C33540, 0x1C33570, 0x1C335B0,
                *(kind.factory for kind in TASK_KINDS)}:
            from qq_nt_replica.primary_feature4_worker import invoke
            return invoke(self, rva, values)
        raise AssertionError(f'unprovided Source call {rva:X}')


def inputs(runtime):
    memory = runtime.memory
    configuration = runtime._operator_new(0x98)
    values = (b'origin\0bytes', b'long second configuration String' * 2,
              b'c', b'd', b'e', b'f')
    for offset, value in zip((0, 0x18, 0x30, 0x48, 0x60, 0x80), values):
        _String.construct(runtime, value).write_to(configuration + offset)
    memory.store(configuration + 0x78, 0xFEDCBA98, 4, source='MODEL actual configuration DWORD')
    descriptor = runtime._operator_new(0x40)
    memory.store(descriptor + 8, 2, 4, source='MODEL descriptor ID')
    _String.construct(runtime, b'report metadata\0raw').write_to(descriptor + 0x10)
    _String.construct(runtime, b'second descriptor String' * 2).write_to(descriptor + 0x28)
    counter, token = runtime._operator_new(4), runtime._operator_new(24)
    memory.store(counter, 0xFFFFFFFF, 4, source='MODEL Source counter')
    _String.construct(runtime, b'token\0unchanged').write_to(token)
    return descriptor, configuration, counter, token, values


@contextmanager
def public_feature4_fixture(transport):
    """Actual public notification/Windows owner with explicit MODEL SDK inputs.

    The initial settings reply deliberately ends auth3 after notification; it
    does not represent material installation or a successful SDK transaction.
    """
    from types import SimpleNamespace
    from test_primary_client_configuration_request import source_threads
    from test_primary_client_configuration_startup import creator
    from test_primary_own_sdk_request import Capi
    from qq_nt_replica.primary_request_material import RequestMaterial
    from qq_nt_replica.primary_request_random import RequestRandom
    from qq_nt_replica.primary_request_encoder import encrypt_request_body
    from qq_nt_replica.primary_feature_notifications import _logger, register
    from qq_nt_replica.primary_windows_signer_setup import business_metadata
    with source_threads(request_transport=transport.binding,
                        construction_setup=transport.construction_setup) as values:
        owner, runtime, physical, bridge = values
        owner.initialize_provider(business_metadata(uin=1, machine_id=b'explicit-model-machine'),
                                  private_context_tail=None)
        with creator(owner):
            signer = owner.signer
            signer.initialize_own_sdk_request(request_capi=Capi(),
                clock_inputs=dict(wall_seconds=lambda: 1, monotonic_ns=lambda: 1, clock_ns=lambda: 1),
                random_environment=SimpleNamespace(random_bytes=lambda count: bytes(count)),
                state17_owner=lambda: bytes(range(17)), transport_context=transport._receiver)
            component = signer._own_sdk_request
            raw = bytearray(168)
            raw[:32] = bytes(range(32))
            raw[32:48] = b'\xff' * 16
            raw[48:80] = b'r' * 32
            component.material.current = RequestMaterial(bytes(raw))
            component.material.random = RequestRandom(1)
            original = signer.create_own_device_request(())
            carrier = runtime._operator_new(0x28)
            runtime.memory.store(carrier + 8, runtime.image_base + 0x414A2C8, 8,
                                 source='MODEL original feature notification constructor carrier')
            runtime.memory.store(carrier + 0x20, carrier + 8, 8, source='MODEL inline notification owner')
            register(runtime, _logger(runtime), carrier)
            runtime._free_allocation(carrier)
        settings = b'\x08\x00\x10\x00\x20\x01'
        body = b'\x0a\x40' + bytes(64) + b'\x10\x01\x18\x02\x22\x01p\x2a' + bytes([len(settings)]) + settings
        encrypted = encrypt_request_body(body, original.decode_material.key, bytes(12))
        from qq_nt_replica.wire import bytes_field
        completion = owner.complete_own_device_request(original, bytes_field(1, encrypted), transport_status=0)
        yield owner, runtime, physical, bridge, completion


class TaskMemory(unittest.TestCase):
    def test_Est_record_vector_moves_its_copies_and_keeps_original_task_result(self):
        runtime = MemoryRuntime()
        descriptor, configuration, counter, response_value, values = inputs(runtime)
        raw = b'long descriptor metadata\0' * 3
        _String.construct(runtime, raw).write_to(descriptor + 0x10)
        task = construct_task(runtime, TASK_KINDS[0], descriptor, configuration, counter, response_value)
        execute_task(runtime, task)
        before = dict(runtime.allocations)
        tag, payload = task_payload(runtime, task, 3600)
        self.assertEqual(tag, b'taskReport')
        self.assertIn(raw, payload)
        self.assertEqual(runtime.allocations, before)
        self.assertEqual(_String.read(runtime, task + 0xE8).value(), raw)
        self.assertEqual(_String.read(runtime, task + 0x130).value(), b'')
        self.assertEqual(len([event for event in runtime.events if event[0] == 'heartbeat.Est_record_produced']), 1)
        release_task(runtime, task)

    def test_normal_codec_reply_projection_queues_ack_then_real_Est_factories(self):
        runtime = MemoryRuntime()
        for address, raw, readonly in registration_image(runtime.image_base):
            runtime.memory.map(runtime.image_base + address, raw, name='MODEL Source factory vtable', initialized=True)
        descriptor, configuration, counter, response_value, values = inputs(runtime)
        worker, carrier = runtime._operator_new(0xA8), runtime._operator_new(0x28)
        runtime.memory.write(worker + 0x60, bytes(24), source='MODEL Source empty W queue')
        runtime.memory.store(worker + 0x80, 1, 4, source='MODEL actual W generation')
        runtime.memory.store(worker + 0x88, worker + 0x90, 8, source='MODEL registration tree begin')
        runtime.memory.write(worker + 0x90, bytes(16), source='MODEL registration tree root/count')
        runtime.memory.store(carrier + 8, runtime.image_base + TASK_KINDS[0].table - 0x50, 8, source='MODEL actual Est carrier')
        runtime.memory.store(carrier + 0x20, carrier + 8, 8, source='MODEL carrier inline owner')
        register_locked(runtime, worker, 2, wrap_factory(runtime, carrier))
        status, parsed = parse_reply(runtime, b'\x0a\x01r\x12\x05\x08\x02\x12\x01A\x12\x02\x08\x10\x12\x05\x08\x02\x12\x01B')
        self.assertEqual(status, 0x100)
        enqueue_reply_locked(runtime, worker, configuration, 19, parsed)
        self.assertEqual(runtime.memory.load(worker + 0x98, 8), 2)
        unknown = RegistrationTree(runtime, worker + 0x88).find(16)
        self.assertNotEqual(unknown, 0)
        self.assertEqual(runtime.memory.load(unknown + 0x48, 8), 0)
        parsed.destroy()
        batch = take_queue_locked(runtime, worker)
        tasks = [task for item, generation, task in batch.items()]
        self.assertEqual([runtime.memory.load(task, 8) - runtime.image_base for task in tasks],
                         [0x4149EE8, 0x414A368, 0x414A368])
        self.assertEqual([_String.read(runtime, task + 0xE8).value() for task in tasks[1:]], [b'A', b'B'])
        for task in tasks:
            execute_task(runtime, task)
        self.assertEqual(task_payload(runtime, tasks[0], 3600)[0], b'taskAck')
        self.assertTrue(task_payload(runtime, tasks[1], 3600)[1].endswith(b'\x52\x03\x0a\x01A'))
        self.assertTrue(task_payload(runtime, tasks[2], 3600)[1].endswith(b'\x52\x03\x0a\x01B'))
        for item, generation, task in batch.items():
            batch.release_current(item, task)
        batch.finish()
        before = list(runtime.memory.writes)
        self.assertEqual(parse_reply(runtime, b'\x12\x00'), (0x102, None))
        self.assertEqual(runtime.memory.writes, before)

    def test_seven_factory_tree_uses_unsigned_keys_clones_and_replaces_owned_value(self):
        runtime = MemoryRuntime()
        for address, raw, readonly in registration_image(runtime.image_base):
            runtime.memory.map(runtime.image_base + address, raw, name='MODEL Source factory vtable', initialized=True)
        descriptor, configuration, counter, response_value, values = inputs(runtime)
        worker, carrier = runtime._operator_new(0xA8), runtime._operator_new(0x28)
        runtime.memory.store(worker + 0x88, worker + 0x90, 8, source='MODEL registration tree begin')
        runtime.memory.write(worker + 0x90, bytes(16), source='MODEL registration tree root/count')
        for kind in TASK_KINDS:
            runtime.memory.store(carrier + 8, runtime.image_base + kind.table - 0x50, 8, source='MODEL actual factory carrier')
            runtime.memory.store(carrier + 0x20, carrier + 8, 8, source='MODEL inline factory owner')
            register_locked(runtime, worker, kind.identifier, wrap_factory(runtime, carrier))
        tree = RegistrationTree(runtime, worker + 0x88)
        self.assertEqual([runtime.memory.load(node + 0x20, 4) for node in tree.nodes()], [2, 3, 5, 7, 8, 10, 12])
        node = tree.find(2)
        original = runtime.memory.load(node + 0x48, 8)
        runtime.memory.store(carrier + 8, runtime.image_base + TASK_KINDS[0].table - 0x50, 8, source='MODEL replacement Est carrier')
        replacement = wrap_factory(runtime, carrier)
        register_locked(runtime, worker, 2, replacement)
        self.assertNotIn(original, runtime.allocations)
        self.assertEqual(runtime.memory.load(worker + 0x98, 8), 7)
        from qq_nt_replica.primary_worker_consumer import _invoke
        task = _invoke(runtime, 0x1C335B0, replacement, descriptor, configuration, counter, response_value)
        self.assertEqual(runtime.memory.load(task, 8), runtime.image_base + TASK_KINDS[0].table)
        release_task(runtime, task)
        for identifier in (0xFFFFFFFF, 0x80000000, 0x7FFFFFFF):
            tree.emplace(identifier)
        self.assertEqual([runtime.memory.load(node + 0x20, 4) for node in tree.nodes()],
                         [2, 3, 5, 7, 8, 10, 12, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF])
        for item in list(tree.nodes()):
            active = runtime.memory.load(item + 0x48, 8)
            if active:
                destroy_factory_wrapper(runtime, active, free=True)
            runtime._free_allocation(item)

    def test_box_moves_owned_tag_deep_clones_nested_W_capture_and_destroys_once(self):
        runtime = MemoryRuntime()
        for address, raw, readonly in callback_image(runtime.image_base):
            runtime.memory.map(runtime.image_base + address, raw, name='MODEL Source callback vtable', initialized=True)
        source = runtime._operator_new(0x48)
        _String.construct(runtime, b'heartbeat long owned command' * 2).write_to(source)
        runtime.memory.store(source + 0x18, 0xFFFFFFFF, 4, source='MODEL original task counter')
        runtime.memory.store(source + 0x28, runtime.image_base + 0x4149D88, 8, source='MODEL W capture vtable')
        runtime.memory.store(source + 0x30, 0x12345678, 8, source='MODEL actual raw W pointer')
        runtime.memory.store(source + 0x40, source + 0x28, 8, source='MODEL inline capture owner')
        tag_allocation = runtime.memory.load(source + 16, 8)
        box = construct_callback(runtime, source)
        self.assertEqual(runtime.memory.read(source, 24), bytes(24))
        self.assertEqual(runtime.memory.load(box + 24, 8), tag_allocation)
        copied = clone_callback(runtime, box)
        self.assertNotEqual(runtime.memory.load(box + 24, 8), runtime.memory.load(copied + 24, 8))
        self.assertEqual(runtime.memory.load(copied + 0x38, 8), 0x12345678)
        self.assertEqual(runtime.memory.load(copied + 0x20, 4), 0xFFFFFFFF)
        destroy_callback(runtime, box, free=True)
        self.assertEqual(_String.read(runtime, copied + 8).value(), b'heartbeat long owned command' * 2)
        destroy_callback(runtime, copied, free=True)
        self.assertEqual(set(runtime.allocations), {source})

    def test_initial_heartbeat_and_ack_preserve_distinct_Source_fields(self):
        runtime = MemoryRuntime()
        descriptor, configuration, counter, opaque_value, values = inputs(runtime)
        baseline = set(runtime.allocations)
        heartbeat = construct_base_task(runtime, configuration, 0xFFFFFFFF)
        ack = construct_base_task(runtime, configuration, 7, opaque_value)
        self.assertEqual(runtime.memory.load(heartbeat, 8), runtime.image_base + 0x414A238)
        self.assertEqual(runtime.memory.load(ack, 8), runtime.image_base + 0x4149EE8)
        self.assertEqual(runtime.memory.load(heartbeat + 0x38, 8), runtime.image_base + 0x41497F0)
        self.assertEqual(runtime.memory.load(heartbeat + 0x30, 4), 0)
        self.assertEqual(_String.read(runtime, heartbeat + 0x118).value(), b'')
        self.assertEqual(_String.read(runtime, ack + 0x118).value(), b'token\0unchanged')
        self.assertTrue(heartbeat_payload(runtime, heartbeat, 3600).endswith(b'\x10\xff\xff\xff\xff\x0f\x18\x90\x1c'))
        for task in (heartbeat, ack):
            execute_task(runtime, task)
            release_task(runtime, task)
        self.assertEqual(set(runtime.allocations), baseline)

    def test_queue_keeps_order_generations_and_releases_skipped_tasks(self):
        runtime = MemoryRuntime()
        descriptor, configuration, counter, token, values = inputs(runtime)
        worker = runtime._operator_new(0xA8)
        runtime.memory.write(worker + 0x60, bytes(24), source='MODEL Source empty W queue')
        runtime.memory.store(worker + 0x80, 1, 4, source='MODEL first generation')
        baseline = set(runtime.allocations)
        first = construct_task(runtime, TASK_KINDS[0], descriptor, configuration, counter, token)
        second = construct_task(runtime, TASK_KINDS[0], descriptor, configuration, counter, token)
        enqueue_locked(runtime, worker, first)
        runtime.memory.store(worker + 0x80, 2, 4, source='MODEL changed generation')
        enqueue_locked(runtime, worker, second)
        batch = take_queue_locked(runtime, worker)
        self.assertEqual([(generation, task) for item, generation, task in batch.items()], [(1, first), (2, second)])
        self.assertEqual(runtime.memory.read(worker + 0x60, 24), bytes(24))
        self.assertFalse(task_is_current(runtime, worker, 1, first, configuration))
        self.assertTrue(task_is_current(runtime, worker, 2, second, configuration))
        for item, generation, task in batch.items():
            batch.release_current(item, task)
        batch.finish()
        self.assertEqual(set(runtime.allocations), baseline)
        self.assertFalse(any('wake' in event[0].lower() for event in runtime.events))

    def test_batch_cleanup_failure_retains_cursor_vector_and_task(self):
        runtime = MemoryRuntime()
        descriptor, configuration, counter, token, values = inputs(runtime)
        worker = runtime._operator_new(0xA8)
        runtime.memory.write(worker + 0x60, bytes(24), source='MODEL Source empty W queue')
        runtime.memory.store(worker + 0x80, 1, 4, source='MODEL current generation')
        task = construct_task(runtime, TASK_KINDS[0], descriptor, configuration, counter, token)
        _String.construct(runtime, b'nonempty result').write_to(task + 0x130)
        enqueue_locked(runtime, worker, task)
        batch = take_queue_locked(runtime, worker)
        with self.assertRaisesRegex(Exception, 'extra result ownership'):
            batch.release_current(batch.cursor, task)
        self.assertEqual(batch.cursor, batch.begin)
        self.assertIn(task, runtime.allocations)
        self.assertIn(batch.begin, runtime.allocations)
        with self.assertRaisesRegex(Exception, 'still owns'):
            batch.finish()

    def test_callback_destructor_observes_common_retype_before_task_free(self):
        runtime = MemoryRuntime()
        descriptor, configuration, counter, token, values = inputs(runtime)
        task = construct_task(runtime, TASK_KINDS[0], descriptor, configuration, counter, token)
        table = runtime._operator_new(32)
        runtime.memory.store(table + 24, runtime.image_base + 0xFEED, 8, source='MODEL callback destructor target')
        runtime.memory.store(task + 0x10, table, 8, source='MODEL actual inline task callback')
        runtime.memory.store(task + 0x28, task + 0x10, 8, source='MODEL inline task callback owner')
        calls = []
        invoke = runtime.invoke
        def observe(vm, rva, cells):
            if rva == 0xFEED:
                self.assertEqual(vm.cells.value(0), task + 0x10)
                self.assertIn(task, runtime.allocations)
                calls.append(runtime.memory.load(task, 8))
                return None
            return invoke(vm, rva, cells)
        runtime.invoke = observe
        release_task(runtime, task)
        self.assertEqual(calls, [runtime.image_base + 0x41497A8])

    def test_copy_failure_exposes_partial_allocation_without_false_rollback(self):
        runtime = MemoryRuntime()
        descriptor, configuration, counter, token, values = inputs(runtime)
        baseline = set(runtime.allocations)
        runtime.memory.forget(configuration + 0x60, 1, source='MODEL unavailable actual String discriminator')
        with self.assertRaises(UnknownMemory) as raised:
            construct_task(runtime, TASK_KINDS[0], descriptor, configuration, counter, token)
        event = runtime.events[-1]
        self.assertEqual((event[0], event[2]), ('heartbeat.task_construction_failed', 2))
        self.assertIn(event[1], runtime.allocations)
        self.assertGreater(len(runtime.allocations), len(baseline))
        self.assertIn('partially constructed task retained', raised.exception.__notes__[0])

    def test_factory_copies_owned_strings_and_preserves_unknown_padding(self):
        runtime = MemoryRuntime()
        descriptor, configuration, counter, token, values = inputs(runtime)
        baseline = set(runtime.allocations)
        task = construct_task(runtime, TASK_KINDS[0], descriptor, configuration, counter, token)
        self.assertEqual(runtime.memory.load(task + 0xE0, 4), 0xFFFFFFFF)
        self.assertEqual(runtime.memory.load(task + 0xC0, 4), 0xFEDCBA98)
        for offset, value in zip((0x48, 0x60, 0x78, 0x90, 0xA8, 0xC8), values):
            self.assertEqual(_String.read(runtime, task + offset).value(), value)
        self.assertNotEqual(runtime.memory.load(task + 0x70, 8), runtime.memory.load(configuration + 0x28, 8))
        with self.assertRaises(UnknownMemory):
            runtime.memory.load(task + 8, 1)
        execute_task(runtime, task)
        self.assertEqual(_String.read(runtime, task + 0x130).value(), b'')
        release_task(runtime, task)
        self.assertEqual(set(runtime.allocations), baseline)
        self.assertEqual(_String.read(runtime, descriptor + 0x28).value(), b'second descriptor String' * 2)

    def test_other_typed_execute_fails_with_exact_identity_and_can_release_unexecuted(self):
        runtime = MemoryRuntime()
        descriptor, configuration, counter, token, values = inputs(runtime)
        baseline = set(runtime.allocations)
        for kind in TASK_KINDS[1:]:
            task = construct_task(runtime, kind, descriptor, configuration, counter, token)
            with self.assertRaises(UnsupportedTaskExecute) as raised:
                execute_task(runtime, task)
            self.assertEqual((raised.exception.identifier, raised.exception.rva), (kind.identifier, kind.execute))
            release_task(runtime, task)
        self.assertEqual(set(runtime.allocations), baseline)

    def test_nonempty_or_unknown_extra_retains_all_owned_backing(self):
        runtime = MemoryRuntime()
        descriptor, configuration, counter, token, values = inputs(runtime)
        task = construct_task(runtime, TASK_KINDS[0], descriptor, configuration, counter, token)
        _String.construct(runtime, b'nonempty unknown Source owner' * 2).write_to(task + 0x130)
        baseline = dict(runtime.allocations)
        with self.assertRaisesRegex(Exception, 'extra result ownership'):
            release_task(runtime, task)
        self.assertEqual(runtime.allocations, baseline)
        runtime.memory.forget(task + 0x130, 1, source='MODEL missing extra ownership evidence')
        with self.assertRaises(UnknownMemory):
            release_task(runtime, task)
        self.assertEqual(runtime.allocations, baseline)


if __name__ == '__main__':
    unittest.main()
