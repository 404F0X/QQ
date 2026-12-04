"""MODEL reference lifetimes through real registered static callbacks."""
import pytest
import test_provider_cache_upper_delete as fixtures
from qq_nt_replica.primary_custom_allocator import dispose_model_allocator
from qq_nt_replica.primary_worker_consumer import _invoke
from qq_nt_replica.primary_logger import _String
from qq_nt_replica.primary_request_manager import raw_rehash


@pytest.mark.parametrize('crt', [False, True])
@pytest.mark.parametrize('case', ['transferred', 'unpublished', 'wrong_queue', 'consumer_exited'])
def test_online_queue_real_threads_publish_splice_and_destroy(crt, case):
    import threading
    from qq_nt_replica.primary_caller_diagnostics import _Strings
    from qq_nt_replica.primary_caller_queue import _initialize_list, _write, append_node, push
    from qq_nt_replica.primary_worker_entry import _splice_vector
    from qq_nt_replica.primary_task_exit import clear_vector_queue
    from qq_nt_replica.primary_custom_allocator import CustomDomainUnsupported
    from qq_nt_replica.primary_sign_lifecycle import region_at
    from qq_nt_replica.errors import InputError
    r, reg = fixtures.CacheUpperDelete().fixture(crt, primary_backend='reference')
    m = r.memory
    task, record, local, other = (r._operator_new(size) for size in (0x100, 40, 24, 24))
    m.write(task, bytes(0x100), source='MODEL mode1 online task')
    m.store(task + 0xD8, 1, 4, source='MODEL mode1')
    head = task + 0x60
    for queue in (head, local, other): _initialize_list(r, queue)
    m.store(head + 40, 10, 4, source='MODEL source queue capacity')
    m.store(head + 45, 1, 1, source='MODEL source queue enabled')
    m.write(record, bytes(40), source='MODEL input record')
    backend = r._custom_allocator_backend
    saved, failures = {}, []
    published, finish = threading.Event(), threading.Event()
    def producer():
        try:
            columns = _Strings(r)
            columns.push(_String.construct(r, b'MODEL producer long online column' * 3))
            _write(r, record, columns)
            if case == 'unpublished':
                append_node(r, head, record)
                columns.destroy()
            else:
                push(r, head, record, False)
            node = m.load(head + 8, 8)
            vector = m.load(node + 24, 8)
            payload = _String.read(r, vector).get(16, 8)
            upper = backend.records[payload]
            saved.update(node=node, vector=vector, payload=payload, upper=upper,
                lower=backend.storage.live.get(payload), region=region_at(m, payload),
                producer=threading.current_thread())
            published.set()
            assert finish.wait(5)
        except BaseException as error:
            failures.append(error)
            published.set()
    def consumer():
        try:
            assert published.wait(5)
            if failures: return
            _splice_vector(r, local, head)
            payload = saved['payload']
            if case == 'consumer_exited': return
            if case == 'wrong_queue':
                with pytest.raises(InputError, match='another original publication'):
                    _splice_vector(r, other, local)
            elif case == 'unpublished':
                with pytest.raises(CustomDomainUnsupported, match='unproved cross-thread upper'):
                    clear_vector_queue(r, local)
            else:
                # A handed-off pointer still cannot be deleted outside its
                # owning Source vector destructor, even on the consumer.
                with pytest.raises(CustomDomainUnsupported):
                    _invoke(r, 0xB75029, payload)
                assert backend.records[payload] is saved['upper']
                clear_vector_queue(r, local)
                assert payload not in backend.records
                assert payload not in backend.storage.live
                assert saved['node'] not in r.allocations
                assert saved['vector'] not in r.allocations
        except BaseException as error:
            failures.append(error)
        finally:
            finish.set()
    producer_thread, consumer_thread = threading.Thread(target=producer), threading.Thread(target=consumer)
    try:
        producer_thread.start(); consumer_thread.start()
        producer_thread.join(7); consumer_thread.join(7)
        assert not producer_thread.is_alive() and not consumer_thread.is_alive()
        assert not failures, failures
        if case == 'consumer_exited':
            with pytest.raises(CustomDomainUnsupported, match='no live transferred consumer'):
                clear_vector_queue(r, local)
        if case != 'transferred':
            assert backend.records[saved['payload']] is saved['upper']
            assert region_at(m, saved['payload']) is saved['region']
            assert backend.storage.live.get(saved['payload']) is saved['lower']
        assert saved['upper'][3] == saved['producer'].ident
    finally:
        finish.set()
        producer_thread.join(5); consumer_thread.join(5)
        # Explicit MODEL disposal preserves the distinction from Source frees
        # in each intentionally failed handoff case.
        dispose_model_allocator(r)
        for pointer in tuple(r.allocations): r._free_allocation(pointer)


@pytest.mark.parametrize('crt', [False, True])
def test_mode1_online_queue_releases_cloned_strings_through_their_allocator(crt):
    from qq_nt_replica.primary_caller_diagnostics import _Strings
    from qq_nt_replica.primary_caller_queue import _initialize_list, _write, append_node, _destroy
    from qq_nt_replica.primary_task_exit import clear_vector_queue
    from qq_nt_replica.primary_sign_lifecycle import region_at
    from qq_nt_replica.primary_vm import PrimaryProgramLimit
    r, reg = fixtures.CacheUpperDelete().fixture(crt, primary_backend='reference')
    m = r.memory
    head, record, unrelated = (r._operator_new(size) for size in (24, 40, 64))
    m.write(record, bytes(40), source='MODEL online record')
    m.write(unrelated, b'U' * 64, source='MODEL unrelated lower allocation')
    _initialize_list(r, head)
    backend = r._custom_allocator_backend
    try:
        with reg.operation():
            columns = _Strings(r)
            columns.push(_String.construct(r, b'MODEL online long string payload' * 3))
            original = columns.at(0).get(16, 8)
            _write(r, record, columns)
            append_node(r, head, record)
            node = m.load(head + 8, 8)
            vector = m.load(node + 24, 8)
            cloned = _String.read(r, vector).get(16, 8)
            original_region = region_at(m, original)
            cloned_region = region_at(m, cloned)
            assert cloned != original
            assert backend.records[cloned][0] is cloned_region
            assert backend.records[original][0] is original_region
            assert vector in r.allocations and vector not in backend.records
            if not crt:
                with pytest.raises(PrimaryProgramLimit, match='actual allocation'):
                    r._free_allocation(cloned)
                assert region_at(m, cloned) is cloned_region
            clear_vector_queue(r, head)
            assert cloned not in backend.records
            assert cloned not in r.allocations
            assert node not in r.allocations and vector not in r.allocations
            assert region_at(m, original) is original_region
            assert columns.at(0).value() == b'MODEL online long string payload' * 3
            assert m.read(unrelated, 64) == b'U' * 64
            _destroy(r, record)
            assert original not in backend.records
        reg.close()
    finally:
        dispose_model_allocator(r)
        for pointer in tuple(r.allocations):
            r._free_allocation(pointer)


@pytest.mark.parametrize('crt', [False, True])
def test_registered_static_sets_large_rehash(crt):
    from qq_nt_replica.primary_notification_static_initializers import construct_process_names, construct_module_startup
    r, reg = fixtures.CacheUpperDelete().fixture(crt, primary_backend='reference')
    m = r.memory
    address = 0x7800000000
    def temporary(size):
        nonlocal address
        result = size, address, None
        address += 0x10000
        return result
    r._temporaries = temporary
    key, out = r._operator_new(24), r._operator_new(16)
    baseline = set(r._custom_allocator_backend.records)
    try:
        with reg.operation():
            construct_process_names(r)
            construct_module_startup(r)
            for offset in (0x6D890C0, 0x677DF20, 0x677DF48):
                table = r.image_base + offset
                text = _String.construct(r, b'MODEL long static extension key ' * 4)
                text.write_to(key)
                _invoke(r, 0x92FAA, table, out, key)
                text.destroy()
                for count in (1031, 2053):
                    old = m.load(table, 8)
                    raw_rehash(r, table, count)
                    assert m.load(table + 8, 8) * 8 > 4096
                    assert old not in r._custom_allocator_backend.records
        reg.close()
        assert all(row.status == 'completed' for row in reg._records)
        assert set(r._custom_allocator_backend.records) == baseline
    finally:
        dispose_model_allocator(r)
        for pointer in tuple(r.allocations):
            r._free_allocation(pointer)


@pytest.mark.parametrize('crt', [False, True])
def test_joint_registered_callbacks(crt):
    from qq_nt_replica.primary_super_reporter import initialize_joint_module
    r, reg = fixtures.CacheUpperDelete().fixture(crt, primary_backend='reference')
    m = r.memory
    address = 0x7800000000
    def temporary(size):
        nonlocal address
        result = size, address, None
        address += 0x10000
        return result
    r._temporaries = temporary
    header = r.image_base + 0x6D86558
    key, out = r._operator_new(24), r._operator_new(16)
    try:
        with reg.operation():
            initialize_joint_module(r)
            text = _String.construct(r, b'MODEL joint long extension key ' * 5)
            text.write_to(key)
            _invoke(r, 0x92FAA, header, out, key)
            text.destroy()
            for count in (1031, 2053):
                old = m.load(header, 8)
                raw_rehash(r, header, count)
                assert old not in r._custom_allocator_backend.records
            unchanged = m.read(header + 8, 32)
            owned = set()
            node = m.load(header + 16, 8)
            while node:
                owned.add(node)
                if m.load(node + 16, 1) & 1:
                    owned.add(m.load(node + 32, 8))
                node = m.load(node, 8)
            owned.add(m.load(header, 8))
        reg.close()
        assert all(row.status == 'completed' for row in reg._records)
        callback = next(row for row in reg._records if row.address == r.image_base + 0x2DF2A90)
        assert callback.status == 'completed'
        assert not owned.intersection(r._custom_allocator_backend.records)
        assert m.load(header, 8) == 0
        assert m.read(header + 8, 32) == unchanged
    finally:
        dispose_model_allocator(r)
        for pointer in tuple(r.allocations):
            r._free_allocation(pointer)


@pytest.mark.parametrize('crt', [False, True])
def test_local_upper_vector_and_independent_lower_vector(crt):
    from qq_nt_replica.primary_notification_collectors import grow_push_copy
    from qq_nt_replica.primary_device_notification_worker import _destroy_vector
    from qq_nt_replica.primary_device_refresh import _StringVector
    r, reg = fixtures.CacheUpperDelete().fixture(crt, primary_backend='reference')
    m = r.memory
    upper, lower, item = (r._operator_new(24) for _ in range(3))
    m.write(upper, bytes(24), source='MODEL empty upper vector')
    m.write(lower, bytes(24), source='MODEL empty independent lower vector')
    baseline = set(r._custom_allocator_backend.records)
    try:
        with reg.operation():
            for index in range(9):
                text = _String.construct(r, ('MODEL long vector value %d' % index).encode())
                text.write_to(item)
                old = m.load(upper, 8)
                grow_push_copy(r, upper, item)
                if old and old != m.load(upper, 8):
                    assert old not in r._custom_allocator_backend.records
                _StringVector(r, lower).append(text)
                text.destroy()
            assert m.load(upper + 16, 8) - m.load(upper, 8) > 4096
            lower_backing = m.load(lower, 8)
            assert lower_backing in r.allocations
            assert lower_backing not in r._custom_allocator_backend.records
            _destroy_vector(r, upper)
            assert _String.read(r, m.load(lower, 8)).value() == b'MODEL long vector value 0'
            _StringVector(r, lower).destroy()
            assert lower_backing not in r.allocations
            assert set(r._custom_allocator_backend.records) == baseline
        reg.close()
    finally:
        dispose_model_allocator(r)
        for pointer in tuple(r.allocations):
            r._free_allocation(pointer)


@pytest.mark.parametrize('crt', [False, True])
def test_real_first_prefix_boundary(crt):
    from test_primary_notification_parent_complete import parent_fixture
    from qq_nt_replica.primary_device_notification_worker import _first_prefix
    from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
    r, reg, frames, command, command_pointer = parent_fixture(crt)
    consumed_pointers = set()
    conversions = r.worker_observations
    environment = r.notification_environment_observations
    from qq_nt_replica.primary_worker import WorkerObservations
    class Worker(WorkerObservations):
        def __init__(self):
            super().__init__(())
        def take(self, runtime, name, args):
            if name == 'CRT.lc_locale_name':
                return 0, None
            if name == '_localtime64':
                return 0x7900000000, __import__('struct').pack('<9i', 0, 0, 0, 1, 0, 126, 0, 0, 0)
            if name == 'GetForegroundWindow':
                frame = next(region.address for region in runtime.memory._region_snapshot()
                             if region.name == '1C21700.notification_frame')
                for vector in (frame + 0xA0, frame + 0x60):
                    begin, end = (runtime.memory.load(vector + offset, 8) for offset in (0, 8))
                    consumed_pointers.add(begin)
                    for item in range(begin, end, 24):
                        value = _String.read(runtime, item)
                        if value.get(0, 1) & 1:
                            consumed_pointers.add(value.get(16, 8))
            if name in ('GetForegroundWindow', 'GetCurrentProcessId', 'IsWindowVisible'):
                return 1, None
            if name in ('GetWindowTextA', 'GetClassNameA'):
                return 5, b'MODEL\0'
            if name == 'GetWindowRect':
                return 1, bytes(16)
            if name == 'GetWindowThreadProcessId':
                return 1, 1
            if name == 'GetCursorPos':
                return 1, bytes(8)
            if name in ('GetCurrentProcess', 'GetModuleHandleW'):
                return 1, None
            if name == 'GetProcAddress':
                return 0, None
            if name == 'GetVersionExW':
                raw = bytearray(284)
                raw[:4] = (284).to_bytes(4, 'little')
                return 1, bytes(raw)
            return conversions.take(runtime, name, args)
    class Environment:
        def take(self, runtime, name, args):
            if name in ('PathRemoveFileSpecW',):
                return 0, bytes(520)
            if name == 'GetFileVersionInfoSizeW':
                return 0, bytes(4)
            return environment.take(runtime, name, args)
    r.worker_observations = Worker()
    r.notification_environment_observations = Environment()
    try:
        with reg.operation():
            with pytest.raises(PrimarySemanticUnavailable, match='separate nonnested notification source window'):
                _first_prefix(r)
            assert consumed_pointers
            assert not consumed_pointers.intersection(r._custom_allocator_backend.records)
        reg.close()
    finally:
        dispose_model_allocator(r)
        for pointer in tuple(r.allocations):
            r._free_allocation(pointer)
        for region in tuple(r.memory._region_snapshot()):
            if region.address in frames:
                r.memory.unmap(region.address)


@pytest.mark.parametrize('crt', [False, True])
def test_large_client_copy_and_directory_local_cleanup(crt):
    from qq_nt_replica.primary_client_configuration import copy_set, destroy_set
    from qq_nt_replica.primary_notification_modules import _insert_directory, _destroy_directories
    from contextlib import ExitStack
    r, reg = fixtures.CacheUpperDelete().fixture(crt, primary_backend='reference')
    m = r.memory
    address = 0x7800000000
    def temporary(size):
        nonlocal address
        result = size, address, None
        address += 0x10000
        return result
    r._temporaries = temporary
    first, copied, directories = (r._operator_new(40) for _ in range(3))
    key, out = r._operator_new(24), r._operator_new(16)
    path = r._operator_new(256)
    for table in (first, copied, directories):
        m.write(table, bytes(40), source='MODEL empty local set')
        m.store(table + 32, 0x3f800000, 4, source='MODEL load factor')
    baseline = set(r._custom_allocator_backend.records)
    try:
        with reg.operation():
            with ExitStack() as owned:
                owned.callback(_destroy_directories, r, directories)
                for index in range(8):
                    raw = ('c:/model/long directory number %d/' % index).encode()
                    text = _String.construct(r, raw)
                    text.write_to(key)
                    _invoke(r, 0x92FAA, first, out, key)
                    text.destroy()
                    m.write(path, raw + b'\0', source='MODEL directory input')
                    _insert_directory(r, path, directories)
                for table in (first, directories):
                    for count in (1031, 2053):
                        old = m.load(table, 8)
                        raw_rehash(r, table, count)
                        assert old not in r._custom_allocator_backend.records
                copy_set(r, copied, first)
                assert m.load(copied + 24, 8) == 8
                assert m.load(copied + 8, 8) * 8 > 4096
                destroy_set(r, copied)
                destroy_set(r, first)
            assert set(r._custom_allocator_backend.records) == baseline
        reg.close()
    finally:
        dispose_model_allocator(r)
        for pointer in tuple(r.allocations):
            r._free_allocation(pointer)
