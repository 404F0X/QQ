"""MODEL host/CRT boundaries; original factory birth, stage and read validators."""
from contextlib import ExitStack
import ctypes as C
from pathlib import Path
import sys
import threading
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / 'src'), str(Path(__file__).resolve().parent)]
from qq_nt_replica import primary_module_sync as sync, primary_crt_stdio_options as options
from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable


class CompletedOptionsWorker(unittest.TestCase):
    def fixture(self):
        from qq_nt_replica import primary_windows_signer as windows
        from qq_nt_replica.primary_sign import PrimaryRuntime
        from qq_nt_replica.primary_windows_allocator_issuer import WindowsAllocatorIssuer
        from qq_nt_replica import primary_login_model_attach as attach
        from test_primary_creator_domain import PhysicalKernel
        owners = []
        def allocator(owner):
            owners.append(owner)
            issuer = WindowsAllocatorIssuer.__new__(WindowsAllocatorIssuer)
            issuer.owner, issuer.epoch = owner, object()
            issuer.source = NS(_borrow=None)
            owner.signer.runtime._primary_allocator_issuer = issuer
        def crt_thread(runtime):
            runtime.crt_thread_address = 0x7980000000
            return runtime.crt_thread_address
        # Existing AttachPhase host boundaries, with the real thread service and
        # grant_creator. Stop after run_model_stage, before PTD/login consumers.
        constructors = ('WindowsCallerAPIBackend', 'WindowsCallerBridge',
            'WindowsCallerObservations', 'WindowsProviderObservations', 'WindowsWorkerObservations',
            'WindowsDeviceFileObservations', 'WindowsCoreObservations', 'WindowsCRTObservations')
        with ExitStack() as stack:
            stack.enter_context(patch.object(windows, '_validated_paths', return_value=(Path('controlled.dll'), Path('controlled'))))
            for name in constructors:
                stack.enter_context(patch.object(windows, name))
            stack.enter_context(patch.object(C, 'WinDLL', return_value=PhysicalKernel()))
            stack.enter_context(patch.object(C, 'CDLL', side_effect=AssertionError('no actual DLL')))
            stack.enter_context(patch.object(windows.DeviceFactory, 'windows'))
            stack.enter_context(patch.object(windows.WindowsSigner, '_host_environment', return_value=(b'C:/explicit/p.exe', None, ())))
            stack.enter_context(patch.object(windows.WindowsSigner, '_initialize_notification_statics'))
            stack.enter_context(patch('qq_nt_replica.primary_windows_allocator_issuer.install_early_allocator', side_effect=allocator))
            stack.enter_context(patch.object(WindowsAllocatorIssuer, 'validate'))
            stack.enter_context(patch.object(PrimaryRuntime, '_crt_call', return_value=1))
            stack.enter_context(patch.object(PrimaryRuntime, '_crt_thread', crt_thread))
            stack.enter_context(patch.object(attach, '_run_login_model_attach', side_effect=RuntimeError('MODEL stop after options')))
            stack.enter_context(patch.object(windows.WindowsSigner, 'close'))
            stack.enter_context(patch.object(windows.WindowsSigner, 'diagnostics', new=property(lambda owner: {})))
            with self.assertRaisesRegex(RuntimeError, 'MODEL stop after options'):
                windows.open_windows_signer(bridge_path='controlled.dll', storage_root='controlled',
                    host_profile_string=b'explicit-model-profile', primary_backend='direct',
                    outer_login_config={}, outer_sync_permit=lambda owner, operation: True)
        owner = owners[0]
        runtime = owner.signer.runtime
        self.assertEqual(options._PHASES[id(runtime)]['state'], 'complete')
        self.assertTrue(owner.signer._module_sync_image.sealed)
        return owner, runtime

    def worker(self, owner, operation):
        values, errors = [], []
        def run():
            try:
                # Original registrar serializes the read against terminal close.
                with owner._registrar.operation():
                    values.append(operation())
            except BaseException as error:
                errors.append(error)
        thread = threading.Thread(target=run)
        thread.start(); thread.join(5)
        self.assertFalse(thread.is_alive())
        return values, errors

    def test_worker_reads_current_completed_global_without_acquiring_lock(self):
        owner, runtime = self.fixture()
        resource = owner.signer._module_sync_image
        phase = options._PHASES[id(runtime)]
        birth = options._BIRTHS[id(runtime.memory)]
        identity = resource.thread, resource.epoch, resource.locale_epoch, phase.copy()
        port = resource.port
        self.assertIsNone(port)
        self.assertEqual(options.read_options(runtime), 0x24)
        for current in (0, 0x24, 0x10000000124):
            with self.subTest(current=current):
                runtime.memory.store(runtime.image_base + 0x6749CC0, current, 8, source='MODEL changed mapped global')
                self.assertEqual(self.worker(owner, lambda: options.read_options(runtime)), ([current], []))
                self.assertEqual(runtime.memory.load(runtime.image_base + 0x6749CC0, 8), current)
        self.assertIs(resource.port, port)
        self.assertIs(options._BIRTHS[id(runtime.memory)], birth)
        self.assertEqual((resource.thread, resource.epoch, resource.locale_epoch, phase), identity)
        for operation in (lambda: sync.backend(runtime), lambda: sync.shared_acquire(runtime)):
            values, errors = self.worker(owner, operation)
            self.assertFalse(values); self.assertIsInstance(errors[0], InputError)
        self.assertIs(resource.port, port)
        # Creator native-lock adapter still works; only its OS call is replaced.
        with patch('qq_nt_replica.primary_windows_msf_once.WindowsModuleSync._api', return_value=None) as api:
            self.assertEqual(sync.backend(runtime), sync.MODEL_NATIVE)
            sync.shared_acquire(runtime); sync.shared_release(runtime)
            self.assertEqual([call.args[0] for call in api.call_args_list],
                             ['AcquireSRWLockExclusive', 'ReleaseSRWLockExclusive'])
            owner._state = 'closing'
            sync.dispose_terminal(owner)
        self.assertTrue(resource.port.closed)
        with self.assertRaises(InputError):
            options.read_options(runtime)

    def test_incomplete_foreign_epoch_owner_profile_and_backing_reject(self):
        owner, runtime = self.fixture()
        resource = owner.signer._module_sync_image
        phase = options._PHASES[id(runtime)]
        issuer = runtime._primary_allocator_issuer
        mutations = ((phase, 'state', 'running'), (phase, 'state', 'failed'), (phase, 'state', 'terminal'),
                     (phase, 'runtime', object()), (phase, 'owner', NS(_signer=owner._signer, _pid=owner._pid, _thread=owner._thread, _state=owner._state)),
                     (issuer, 'epoch', object()), (issuer, 'owner', object()),
                     (resource, 'epoch', object()), (resource, 'locale_epoch', object()),
                     (owner, '_profile_hash', 'foreign'), (owner, '_state', 'closed'),
                     (owner, '_pid', -1), (owner, '_thread', -1), (resource, 'thread', (-1, resource.thread[1])))
        for obj, key, value in mutations:
            with self.subTest(key=key, value=type(value).__name__):
                original = obj[key] if type(obj) is dict else getattr(obj, key)
                try:
                    if type(obj) is dict: obj[key] = value
                    else: setattr(obj, key, value)
                    values, errors = self.worker(owner, lambda: options.read_options(runtime))
                    self.assertFalse(values)
                    self.assertIsInstance(errors[0], (InputError, PrimarySemanticUnavailable))
                finally:
                    if type(obj) is dict: obj[key] = original
                    else: setattr(obj, key, original)
        # Re-map with identical bytes still loses the original birth backing.
        for rva in (0x6749CC0, 0x674D4D0):
            owner, runtime = self.fixture()
            address = runtime.image_base + rva
            raw = runtime.memory.read(address, 8)
            runtime.memory.unmap(address)
            runtime.memory.map(address, bytearray(raw), name='MODEL replacement', initialized=True)
            values, errors = self.worker(owner, lambda: options.read_options(runtime))
            self.assertFalse(values); self.assertIsInstance(errors[0], InputError)


if __name__ == '__main__':
    unittest.main()
