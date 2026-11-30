"""MODEL worker ports; real batch-created device owner and refusal boundaries.

Full device encode/fingerprint positives require the original completed request
stage and remain NOT_COVERED by this bounded fixture. No owner validator is mocked.
"""
import threading
import unittest
from unittest.mock import patch

import test_primary_worker_core_pid as worker_model
from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
from qq_nt_replica.primary_device_request import _DeviceDrainGrant, _activate_drain
from qq_nt_replica.primary_worker_batch import run_mode2_batch
from qq_nt_replica.primary_windows_threads import _LIVE_SERVICES


class DeviceEncodeProgram(unittest.TestCase):
    def device_call(self, operation):
        r, reg, core, caller, api, events, service, row, state = worker_model.WorkerCorePID.fixture(self)
        original = r.invoke
        errors, observed = [], []
        def invoke(vm, rva, cells, **kwargs):
            if rva == 0x3E81800:
                entry = state['entry']
                grant = _DeviceDrainGrant((7, threading.get_native_id(), 'drain'), entry,
                    service._park_signature(entry), r._main_generation, None)
                row['_device_drain_grant'] = grant
                _activate_drain(service, row, grant.ticket)
                entry.iterations += 1
                run_mode2_batch(r, row['task'], state['local'])
                raise AssertionError('MODEL callback did not run')
            if rva != 0xBD6170:
                return original(vm, rva, cells, **kwargs)
            scope = r._primary_direct_scope
            self.assertIs(scope.device_owner, r._primary_device_request_owner)
            self.assertTrue(scope.device_owner.valid())
            scope._require_live()
            operation(r, reg, scope)
            observed.append(True)
            raise worker_model.ModelStop('MODEL stopped at original device callback boundary')
        def run():
            row['thread_id'] = threading.get_native_id()
            try:
                service._secondary_entry(row)
            except BaseException as error:
                errors.append(error)
        _LIVE_SERVICES.add(service)
        try:
            with patch.object(r, 'invoke', side_effect=invoke):
                thread = threading.Thread(target=run)
                thread.start()
                thread.join(5)
                self.assertFalse(thread.is_alive(), 'MODEL worker remains live')
        finally:
            _LIVE_SERVICES.discard(service)
        self.assertEqual(observed, [True])
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], worker_model.ModelStop)
        self.assertEqual(api.calls, [])
        self.assertEqual(state['process'].backend.calls, [])
        self.assertNotIn('_primary_direct_scope', r.__dict__)
        self.assertNotIn('_primary_device_request_owner', r.__dict__)

    def test_actual_device_owner_does_not_authorize_bare_encoding_readers(self):
        def check(r, reg, scope):
            for name in ('sdk-table-init', 'request-fingerprint', 'request-fingerprint-nested'):
                with self.subTest(program=name):
                    with self.assertRaisesRegex(PrimarySemanticUnavailable, 'actual Source request chain'):
                        scope._require_device_encoding_program(name)
            for name in ('entry-prepare', 'main', 'source2581', 'device-records'):
                with self.subTest(program=name):
                    with self.assertRaisesRegex(PrimarySemanticUnavailable, 'original live callback'):
                        scope._require_device_encoding_program(name)
            self.assertTrue(scope.device_owner.valid())
            self.assertEqual(r._program_calls, [])
        self.device_call(check)

    def test_foreign_scope_generation_grant_and_lease_reject_before_program(self):
        def check(r, reg, scope):
            owner = scope.device_owner
            for obj, key, value in ((r, '_primary_direct_scope', object()),
                    (r, '_main_generation', r._main_generation + 1),
                    (owner.grant, 'active', False), (owner.state, 'call_pending', False),
                    (owner.lease, 'closing', True), (owner.lease, 'suspended', True)):
                with self.subTest(field=key), patch.object(obj, key, value):
                    with self.assertRaises((InputError, PrimarySemanticUnavailable)):
                        scope._require_device_encoding_program('sdk-table-init')
            self.assertTrue(owner.valid())
        self.device_call(check)


if __name__ == '__main__':
    unittest.main()
