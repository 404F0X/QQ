"""Pure supplied factory/statics/destructor integration, without signing or Native."""
from contextlib import contextmanager
from dataclasses import replace
import hashlib
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from signature_core import load_core


@contextmanager
def model_core():
    core = load_core()
    try:
        with core.activate():
            yield
    finally:
        core.close()


def inputs(*, initial=b'\0\0'):
    from qq_nt_replica.primary_signer import SigningEnvironment, CallerProfile, VirtualAddressSpace
    from qq_nt_replica.primary_host_services import GuestExitRegistrar
    from qq_nt_replica.primary_notification_files import FileSelectorMaterial
    registrar = GuestExitRegistrar()
    def unexpected_random(count):
        raise AssertionError('statics must not consume random bytes')
    environment = SigningEnvironment(cursor=(17, 29), process_id=4242,
        process_path=b'C:/math-fixture/process.exe', module_path=b'C:/math-fixture/wrapper.node',
        stack_modules=(), loaded_modules=(), exit_registration=registrar,
        filetime=iter(()).__next__, qpc=iter(()).__next__, random_bytes=unexpected_random,
        bcrypt=iter(()).__next__, request_transport=None)
    stack = bytes(range(16, 32))
    addresses = VirtualAddressSpace(initial_stack=stack)
    raw, pointer = b'explicit-supplied-model-custom\0', 0x7600000000
    material = FileSelectorMaterial(initial, pointer, raw, 'synthetic-test-input',
        'supplied-model-allocator-test', hashlib.sha256(initial + pointer.to_bytes(8, 'little') + raw).hexdigest())
    return dict(environment=environment, registrar=registrar,
        profile=CallerProfile(b'explicit-model-device', b'explicit-model-host', device_factory=None),
        initial_stack=stack, addresses=addresses, image_base=0x180000000,
        construction_setup=None, model_allocator_material=material)


class SuppliedModelAllocator(unittest.TestCase):
    def test_public_statics_allocate_guest_dtors_then_model_retirement(self):
        with model_core():
            from qq_nt_replica.primary_windows_signer import open_supplied_signer
            from qq_nt_replica.primary_signer import VirtualAddressSpace
            from qq_nt_replica.primary_custom_allocator import ModelAllocatorIssuer
            values = inputs()
            owner = open_supplied_signer(**values)
            runtime = owner.signer.runtime
            backend = runtime._custom_allocator_backend
            issuer = runtime._primary_allocator_issuer
            try:
                self.assertIs(type(issuer), ModelAllocatorIssuer)
                self.assertIs(issuer.runtime, runtime)
                self.assertEqual(issuer.calls, 1)
                self.assertEqual(runtime._primary_allocator_selector.origin, 'synthetic')
                supplier = backend.storage.supplier.supplier
                self.assertIs(supplier.__self__, values['addresses'])
                self.assertIs(supplier.__func__, VirtualAddressSpace.allocation)
                self.assertEqual(runtime.notification_static_initializers[1], 'complete')
                self.assertEqual(runtime.notification_module_names_initializer_state[1], 'complete')
                self.assertGreater(len(backend.records), 0)
                self.assertGreater(len(backend.storage.live), 0)
                self.assertGreater(len(backend.storage.source_free_seen), 0)
                for pointer, record in backend.records.items():
                    self.assertIs(runtime.memory._span(pointer, record[1])[0], record[0])
                callbacks = values['registrar']._records
                self.assertGreater(len(callbacks), 0)
                self.assertTrue(all(record.status == 'pending' for record in callbacks))
            finally:
                owner.close()
            self.assertEqual(owner._state, 'closed')
            self.assertTrue(all(record.status == 'completed' for record in callbacks))
            self.assertEqual(runtime.notification_module_names_initializer_state[1], 'destroyed')
            self.assertEqual(runtime.notification_process_names_initializer_state[1], 'destroyed')
            self.assertTrue(issuer.closed)
            self.assertIsNone(issuer.material)
            self.assertTrue(backend.closed)
            self.assertTrue(backend.storage.closed)
            self.assertFalse(backend.records)
            self.assertFalse(backend.storage.live)
            self.assertEqual(values['registrar'].snapshot()['lifecycle'], 'closed')
            owner.close()

    def test_invalid_material_rejected_before_owner_claim(self):
        with model_core():
            from qq_nt_replica.primary_windows_signer import open_supplied_signer
            from qq_nt_replica.errors import InputError
            values = inputs()
            material = values['model_allocator_material']
            invalid = [object(), SimpleNamespace(**material.__dict__),
                       replace(material, source_kind='captured-raw-input')]
            for value in invalid:
                values['model_allocator_material'] = value
                with self.assertRaises(InputError):
                    open_supplied_signer(**values)
                self.assertIsNone(values['registrar']._fresh_owner)
            values['model_allocator_material'] = material
            object.__setattr__(material, 'input_sha256', '0' * 64)
            with self.assertRaisesRegex(InputError, 'input binding'):
                open_supplied_signer(**values)
            self.assertIsNone(values['registrar']._fresh_owner)

    def test_material_from_another_core_is_rejected(self):
        with model_core():
            foreign_material = inputs()['model_allocator_material']
        with model_core():
            from qq_nt_replica.primary_windows_signer import open_supplied_signer
            from qq_nt_replica.errors import InputError
            values = inputs()
            values['model_allocator_material'] = foreign_material
            with self.assertRaisesRegex(InputError, 'SUPPLIED_SIGNER_MODEL_ALLOCATOR_MATERIAL'):
                open_supplied_signer(**values)
            self.assertIsNone(values['registrar']._fresh_owner)

    def test_absent_material_does_not_install_model_issuer(self):
        with model_core():
            from qq_nt_replica.primary_windows_signer import open_supplied_signer
            from qq_nt_replica.primary_custom_allocator import CustomDomainUnsupported
            values = inputs()
            values.pop('model_allocator_material')
            with self.assertRaisesRegex(CustomDomainUnsupported, 'missing explicit allocator selector issuer') as caught:
                open_supplied_signer(**values)
            owner = caught.exception.supplied_signer_owner
            self.assertNotIn('_primary_allocator_issuer', owner.signer.runtime.__dict__)
            self.assertEqual(owner._state, 'closed')

    def test_installer_failure_preserves_freshness_error_and_factory_closes(self):
        with model_core():
            from qq_nt_replica.primary_windows_signer import open_supplied_signer
            from qq_nt_replica.errors import InputError
            values = inputs(initial=b'\0\1')
            with self.assertRaisesRegex(InputError, 'actual fresh source') as caught:
                open_supplied_signer(**values)
            owner = caught.exception.supplied_signer_owner
            self.assertEqual(owner._state, 'closed')
            self.assertFalse(owner.signer.runtime._custom_allocator_backend.storage.live)
            self.assertEqual(values['registrar'].snapshot()['lifecycle'], 'closed')

    def test_partial_statics_failure_keeps_original_error_and_cleans_registered_objects(self):
        with model_core():
            from qq_nt_replica.primary_windows_signer import open_supplied_signer
            from qq_nt_replica import primary_notification_static_initializers as statics
            values = inputs()
            failure = ValueError('controlled partial static initializer failure')
            # Module-name startup has really completed and registered its dtors
            # before this later initializer is reached. Only this failure is injected.
            with patch.object(statics, 'construct_integrity', side_effect=failure):
                with self.assertRaises(ValueError) as caught:
                    open_supplied_signer(**values)
            self.assertIs(caught.exception, failure)
            owner = failure.supplied_signer_owner
            runtime = owner.signer.runtime
            self.assertEqual(owner._state, 'closed')
            self.assertTrue(owner.signer.failed)
            self.assertEqual(runtime.notification_static_initializers[1], 'failed')
            self.assertEqual(runtime.notification_module_names_initializer_state[1], 'destroyed')
            self.assertEqual(runtime.notification_module_libraries_initializer_state[1], 'destroyed')
            self.assertTrue(all(r.status == 'completed' for r in values['registrar']._records))
            self.assertTrue(runtime._primary_allocator_issuer.closed)
            self.assertTrue(runtime._custom_allocator_backend.closed)
            self.assertFalse(runtime._custom_allocator_backend.storage.live)

    def test_callback_failure_retains_issuer_storage_and_original_failure(self):
        with model_core():
            from qq_nt_replica.primary_windows_signer import open_supplied_signer, _RETAINED_SUPPLIED_OWNERS
            from qq_nt_replica.primary_memory import PrimaryMemoryLimit
            values = inputs()
            owner = open_supplied_signer(**values)
            runtime = owner.signer.runtime
            issuer = runtime._primary_allocator_issuer
            backend = runtime._custom_allocator_backend
            original_live = dict(backend.storage.live)
            # Corrupt the first node of the actual registered process-name set.
            # Its real guest destructor will encounter an unmapped input node.
            runtime.memory.store(runtime.image_base + 0x6D890C0 + 16, 0x7E00000000, 8,
                                 source='controlled model callback-failure input')
            with self.assertRaises(BaseExceptionGroup) as caught:
                owner.close()
            self.assertEqual(owner._state, 'cleanup_failed')
            self.assertIn(owner, _RETAINED_SUPPLIED_OWNERS)
            self.assertIs(owner._cleanup_failure, caught.exception)
            self.assertIsInstance(values['registrar']._failure, PrimaryMemoryLimit)
            self.assertIs(caught.exception.exceptions[0], values['registrar']._failure)
            self.assertEqual(values['registrar'].snapshot()['lifecycle'], 'cleanup_failed')
            self.assertTrue(values['registrar'].snapshot()['owns_runtime'])
            self.assertEqual(values['registrar']._records[-1].status, 'failed')
            self.assertFalse(issuer.closed)
            self.assertFalse(backend.closed)
            self.assertFalse(backend.storage.closed)
            self.assertEqual(backend.storage.live, original_live)
            with self.assertRaises(BaseExceptionGroup) as repeated:
                owner.close()
            self.assertIs(repeated.exception, caught.exception)
            self.assertEqual(backend.storage.live, original_live)
            # Intentionally retain pure-model cleanup debt until this isolated
            # core is released; never replace guest teardown by direct disposal.


if __name__ == '__main__':
    unittest.main()
