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
                        from qq_nt_replica.primary_notification_process_handles import install_image
                        from qq_nt_replica.errors import InputError
                        target = runtime.image_base + 0x6D891D0
                        self.assertEqual(memory.read(target, 16), bytes(16))
                        memory.store(target, 123, 8, source='MODEL resolved target')
                        with self.assertRaisesRegex(InputError, 'overlap'):
                            install_image(memory, runtime.image_base)
                        self.assertEqual(memory.load(target, 8), 123)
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
                        memory.store(target, 0x12345678, 8, source='MODEL query target')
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
                        from qq_nt_replica.primary_notification_process_handles import (
                            _WideTree, _wide_units, _write_wide, _path_predicate, _PATH_NEEDLES)
                        tree_address = signer.addresses.allocation(24, False)[2]
                        memory.map(tree_address, bytearray(24), name='explicit wide tree', initialized=True)
                        memory.store(tree_address, tree_address + 8, 8, source='explicit empty tree')
                        tree = _WideTree(runtime, tree_address)
                        for needle in _PATH_NEEDLES:
                            payload = b''.join(x.to_bytes(2, 'little') for x in needle)
                            _write_wide(runtime, output, bytes(2) + payload, len(payload) + 2)
                            self.assertFalse(_path_predicate(runtime, output))
                            _destroy_wide(runtime, output)
                            swapped = tuple(x ^ 32 if 65 <= x <= 90 or 97 <= x <= 122 else x for x in needle)
                            payload = b''.join(x.to_bytes(2, 'little') for x in swapped)
                            _write_wide(runtime, output, payload, len(payload))
                            self.assertTrue(_path_predicate(runtime, output))
                            _destroy_wide(runtime, output)
                        for payload in (b'', b'a\0'):
                            _write_wide(runtime, output, payload, len(payload))
                            self.assertTrue(_path_predicate(runtime, output))
                        keys = [(0xE000,), (0xD800, 0xDC00), (0,), (65,), (), (65, 0), tuple(range(70, 90))]
                        before = set(runtime._custom_allocator_backend.records)
                        for key in keys:
                            payload = b''.join(x.to_bytes(2, 'little') for x in key)
                            _write_wide(runtime, output, payload, len(payload))
                            node, inserted = tree.insert_wide(output)
                            self.assertTrue(inserted)
                            allocated = set(runtime._custom_allocator_backend.records)
                            self.assertEqual(tree.insert_wide(output), (node, False))
                            self.assertEqual(set(runtime._custom_allocator_backend.records), allocated)
                            _destroy_wide(runtime, output)
                        self.assertEqual([_wide_units(runtime, node + 32) for node in tree.nodes()], sorted(keys))
                        self.assertEqual(memory.load(tree_address + 16, 8), len(keys))
                        tree.destroy_nodes()
                        self.assertEqual(set(runtime._custom_allocator_backend.records), before)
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


    def test_collect_reference(self):
        core = load_core()
        try:
            with core.activate():
                import importlib
                import test_provider_cache_upper_delete as upper_fixtures
                import test_primary_notification_parent_complete as parent_fixtures
                importlib.reload(upper_fixtures)
                parent_fixture = importlib.reload(parent_fixtures).parent_fixture
                from qq_nt_replica.primary_notification_process_handles import collect, HandleAPIResult, ProcessQueryResult, ObjectQueryResult
                from qq_nt_replica.primary_logger import _String
                for crt in (False, True):
                    for mode in ('init', 'exports', 'fail', 'retry', 'wrap', 'names', 'hit'):
                        with self.subTest(crt=crt, mode=mode):
                            r, reg, frames, command, command_pointer = parent_fixture(crt)
                            m = r.memory
                            self.assertEqual(m.read(r.image_base + 0x6D891D0, 16), bytes(16))
                            out = r._operator_new(24)
                            calls = []
                            names = {1: 'z-long-file-path-value|end', 2: 'a-long-file-path-value', 3: 'z-long-file-path-value|end', 6: 'b-long-file-path-value'+chr(0)+'tail', 4: chr(92)+'Windows'+chr(92)+'excluded-long-file-path', 5: 'not-a-file'}
                            if mode == 'hit': names = {1: 'NaPcAt'}
                            class OS:
                                def api(self, rt, req):
                                    calls.append((req.name, req.arguments))
                                    if req.name == 'GetModuleHandleW': return HandleAPIResult(0 if mode == 'init' else 100)
                                    if req.name == 'GetProcAddress': return HandleAPIResult(0 if mode == 'exports' and req.arguments[1] == 'NtQueryInformationProcess' else 101)
                                    if req.name == 'GetCurrentProcess': return HandleAPIResult((1 << 64) - 1)
                                    raise AssertionError(req)
                                def query_process(self, rt, req):
                                    calls.append(('query', req))
                                    assert req.information_class == 0x33
                                    if mode == 'wrap': return ProcessQueryResult(0xC0000004, 0xFFFFF000 if req.size else 0, req.preimage)
                                    if mode == 'retry': return ProcessQueryResult(0xC0000004, 20000, req.preimage)
                                    if mode == 'fail': return ProcessQueryResult(0xC0000001, 0, req.preimage)
                                    raw = bytearray(req.size); raw[:8] = len(names).to_bytes(8, 'little')
                                    for i, handle in enumerate(names): raw[16+i*40:24+i*40] = handle.to_bytes(8, 'little')
                                    return ProcessQueryResult(0, 0, bytes(raw))
                                def query_object(self, rt, req):
                                    calls.append(('object', req.handle, req.information_class))
                                    value = ('Event' if req.handle == 5 else 'File') if req.information_class == 2 else names[req.handle]
                                    payload = value.encode('utf-16-le'); raw = bytearray(req.size)
                                    raw[:2] = len(payload).to_bytes(2, 'little'); raw[8:16] = (req.buffer+32).to_bytes(8, 'little'); raw[32:32+len(payload)] = payload
                                    return ObjectQueryResult(0, 0, bytes(raw))
                            r.notification_process_handle_observations = OS()
                            records_before = set(r._custom_allocator_backend.records)
                            write_start = len(m.writes)
                            with reg.operation(): collect(r, out)
                            value = _String.read(r, out)
                            expected = {'init': b'init error', 'exports': b'init error', 'fail': b'error status: -1073741823', 'retry': b'error status: -1073741820', 'wrap': b'error status: -1073741820', 'names': b'"a-long-file-path-value","b-long-file-path-value","z-long-file-path-value-end"', 'hit': b'"NaPcAt"'}
                            self.assertEqual(value.value(), expected[mode])
                            self.assertEqual(sum(x[0]=='query' for x in calls), 0 if mode in ('init','exports') else 2 if mode in ('retry','wrap') else 1)
                            self.assertEqual(sum(x[0]=='GetCurrentProcess' for x in calls), 0 if mode in ('init','exports') else 1)
                            if mode == 'exports': self.assertEqual(sum(x[0]=='GetProcAddress' for x in calls), 2)
                            query_calls = [x[1] for x in calls if x[0] == 'query']
                            if mode == 'wrap': self.assertEqual([q.size for q in query_calls], [0x4000, 0])
                            if mode == 'retry': self.assertEqual([q.size for q in query_calls], [0x4000, 24096])
                            if mode == 'hit':
                                updates = [row for row in m.writes[write_start:] if row[2] == '2DE8E75.material_control_seed']
                                self.assertEqual(len(updates), 1)
                                encoded = [row for row in m.writes[write_start:] if row[2] in ('2DE8F10.material_encoded_value', '2DE8F37.material_encoded_value')]
                                self.assertEqual(len(encoded), 32)
                            value.destroy()
                            self.assertEqual(set(r._custom_allocator_backend.records), records_before)
                            from qq_nt_replica.primary_custom_allocator import dispose_model_allocator
                            dispose_model_allocator(r)
        finally:
            core.close()


    def test_paired_reference(self):
        core = load_core()
        try:
            with core.activate():
                import importlib
                import test_provider_cache_upper_delete as upper_fixtures
                import test_primary_notification_parent_complete as parent_fixtures
                importlib.reload(upper_fixtures)
                parent_fixture = importlib.reload(parent_fixtures).parent_fixture
                from qq_nt_replica.primary_notification_process_handles import HandleAPIResult, ProcessQueryResult
                from qq_nt_replica.primary_notification_environment_values import ModelEnvironmentValues, EnvironmentReply, NAMES
                from qq_nt_replica.primary_worker_consumer import _invoke
                for empty in (True, False):
                    with self.subTest(empty=empty):
                        r, reg, frames, command, command_pointer = parent_fixture(False)
                        self.assertEqual(r.memory.read(r.image_base + 0x6D891D0, 16), bytes(16))
                        class OS:
                            def api(self, rt, req): return HandleAPIResult(100 if empty else 0)
                            def query_process(self, rt, req): return ProcessQueryResult(0, 0, bytes(req.size))
                        r.notification_process_handle_observations = OS()
                        r.notification_environment_values_observations = ModelEnvironmentValues([((name, 'probe', 0), EnvironmentReply(0)) for name in NAMES])
                        with reg.operation():
                            _invoke(r, 0x2E09FD0)
                        self.assertTrue(r.notification_environment_values_observations.closed)
                        accepted = [event for event in r.events if event[0] == 'request.audit_accepted']
                        self.assertEqual(len(accepted), 0 if empty else 1)
                        if not empty:
                            self.assertEqual(r.memory.read(r.image_base + 0x6D86864, 11), b'env_detect'+bytes(1))
                            from qq_nt_replica.primary_logger import _String
                            cached = r.memory.load(r.image_base + 0x67519B8 + 8, 8)
                            self.assertEqual(_String.read(r, cached + 8).value(), b'env_detect')
                            columns = r.memory.load(cached + 200, 8)
                            self.assertEqual([_String.read(r, columns + 24*i).value() for i in range(3)], [b'1020', b'init error', b'null'])
                            guards = [w for w in r.memory.writes if w[2] == 'BCE5C5.telemetry_owner_guard']
                            self.assertEqual(len(guards), 1)


        finally:
            core.close()


    def test_capture_failure_cleanup(self):
        core = load_core()
        try:
            with core.activate():
                import importlib
                import test_provider_cache_upper_delete as upper_fixtures
                import test_primary_notification_parent_complete as parent_fixtures
                importlib.reload(upper_fixtures)
                parent_fixture = importlib.reload(parent_fixtures).parent_fixture
                from qq_nt_replica.primary_notification_process_handles import collect, HandleAPIResult, ProcessQueryResult, ObjectQueryResult, _object_name
                from qq_nt_replica.primary_notification_environment_values import ModelEnvironmentValues
                from qq_nt_replica.primary_worker_consumer import _invoke
                from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
                for mode in ('process', 'secondary', 'name', 'paired', 'audit', 'effects'):
                    with self.subTest(mode=mode):
                        r, reg, frames, command, command_pointer = parent_fixture(False)
                        memory = r.memory
                        for offset in (0x6D891D0,0x6D891D8):
                            memory.store(r.image_base+offset,100,8,source='MODEL target')
                        out = r._operator_new(24)
                        if mode=='audit':
                            from qq_nt_replica.primary_worker_response import _owner, _image
                            from qq_nt_replica.primary_request_audit import _metadata
                            with reg.operation():
                                _owner(r,_image())
                                _metadata(r)
                            memory.store(r.image_base+0x677DE28,123,8,source='explicit unavailable metadata callback')
                        records = set(r._custom_allocator_backend.records)
                        regions = {region.address for region in memory._region_snapshot()}
                        primary = RuntimeError('unique capture boundary failure: '+mode)
                        def sink(): raise primary
                        class OS:
                            def api(self, rt, req): return HandleAPIResult(100)
                            def query_process(self, rt, req):
                                raw=bytearray(req.size);raw[:8]=(2).to_bytes(8,'little')
                                raw[16:24]=(1).to_bytes(8,'little');raw[56:64]=(2).to_bytes(8,'little')
                                result=ProcessQueryResult(0,0,bytes(raw))
                                if mode in ('process','secondary'):sink()
                                return result
                            def query_object(self, rt, req):
                                value='File' if req.information_class==2 else 'long-file-path-value-for-tree'
                                payload=value.encode('utf-16-le');raw=bytearray(req.size)
                                raw[:2]=len(payload).to_bytes(2,'little');raw[8:16]=(req.buffer+32).to_bytes(8,'little');raw[32:32+len(payload)]=payload
                                result=ObjectQueryResult(0,0,bytes(raw))
                                if mode=='name' and req.handle==2 and req.information_class==1:sink()
                                if mode=='effects':return ObjectQueryResult(0,0,bytes(raw),((out,b'x'),))
                                return result
                        r.notification_process_handle_observations=OS()
                        if mode in ('paired','audit'):
                            def environment_events():
                                if mode=='paired':sink()
                                from qq_nt_replica.primary_notification_environment_values import NAMES, EnvironmentReply
                                for name in NAMES:yield ((name,'probe',0),EnvironmentReply(0))
                            r.notification_environment_values_observations=ModelEnvironmentValues(environment_events())
                        secondary = RuntimeError('unique free failure')
                        from contextlib import nullcontext
                        failing_free = patch.object(r._custom_allocator_backend.storage.hooks, 'before_free', side_effect=secondary) if mode=='secondary' else nullcontext()
                        try:
                            with failing_free, reg.operation():
                                if mode in ('paired','audit'):_invoke(r,0x2E09FD0)
                                elif mode=='effects':_object_name(r,out,1)
                                else:collect(r,out)
                        except BaseException as error:
                            if mode in ('effects','audit'):self.assertIsInstance(error,PrimarySemanticUnavailable)
                            else:self.assertIs(error,primary)
                            if mode=='secondary':self.assertIs(error.__cause__,secondary)
                        else:self.fail('expected real query-boundary failure')
                        if mode=='secondary':
                            retained = set(r._custom_allocator_backend.records)-records
                            self.assertEqual(len(retained),1)
                            for pointer in retained:_invoke(r,0xB75029,pointer)
                        self.assertEqual(set(r._custom_allocator_backend.records),records)
                        self.assertEqual({region.address for region in memory._region_snapshot()},regions)
        finally:
            core.close()


if __name__ == '__main__':
    unittest.main()
