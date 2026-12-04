"""Pure MODEL fixtures; no native Windows service execution is claimed."""
import os
import threading
import unittest
from unittest.mock import patch
import test_primary_module_sync as fixtures
from qq_nt_replica import primary_module_sync as sync
from qq_nt_replica.primary_windows_threads import WindowsSDKThreadService
from qq_nt_replica.primary_host_services import GuestExitRegistrar
from qq_nt_replica.primary_shared_locale import FACETS
from qq_nt_replica.errors import InputError


class NotificationSync(unittest.TestCase):
    def setUp(self):
        self.signer = fixtures.ModuleSync().signer()
        self.runtime = self.signer.runtime
        self.resource = self.signer._module_sync_image
        self.registrar = GuestExitRegistrar()
        self.registrar.bind(self.runtime)
        self.service = WindowsSDKThreadService.__new__(WindowsSDKThreadService)
        self.service._owner = (os.getpid(), threading.get_native_id())
        self.service._runtime = None
        self.service._closed = False
        self.service._close_token = object()
        self.service._execution = threading.Lock()
        self.service._execution_tid = threading.get_native_id()
        with patch('qq_nt_replica.primary_client_configuration_scope.bind_service'):
            self.service.bind(self.runtime, self.registrar, lambda: None)
        self.service._execution.acquire()

    def test_identifier_completion_and_repeat(self):
        identifier = FACETS[0][3]
        with self.registrar.operation():
            self.signer._shared_locale_image.initialize_identifier(self.runtime, identifier)
            count = self.runtime.memory.load(self.runtime.image_base + 0x674DE1C, 4)
            self.signer._shared_locale_image.initialize_identifier(self.runtime, identifier)
            self.assertEqual(self.runtime.memory.load(self.runtime.image_base + 0x674DE1C, 4), count)
            self.assertFalse(self.resource.held)
            self.assertIsNone(self.resource.holder)
        self.service._execution.release()

    def test_no_lease_and_changed_birth_refused(self):
        with self.assertRaises(InputError):
            sync.shared_acquire(self.runtime)
        with self.registrar.operation():
            epoch = self.resource.locale_epoch
            self.resource.locale_epoch = object()
            with self.assertRaises(InputError):
                sync.shared_acquire(self.runtime)
            self.resource.locale_epoch = epoch
        self.service._execution.release()

    def test_foreign_thread_has_no_notification_owner(self):
        errors = []
        def worker():
            self.service._execution_tid = threading.get_native_id()
            with self.registrar.operation():
                try:
                    sync.shared_acquire(self.runtime)
                except InputError as error:
                    errors.append(error)
        thread = threading.Thread(target=worker)
        thread.start(); thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(errors), 1)
        self.assertFalse(self.resource.held)
        self.service._execution.release()

    def test_held_suspend_and_exit_retain_debt_and_primary(self):
        lease = self.registrar.operation().__enter__()
        sync.shared_acquire(self.runtime)
        with self.assertRaises(InputError):
            with lease.suspend():
                self.fail('suspended held lease')
        primary = RuntimeError('original business failure')
        self.assertFalse(lease.__exit__(RuntimeError, primary, None))
        self.assertTrue(any('module synchronization debt' in note for note in primary.__notes__))
        self.assertTrue(lease.active)
        self.assertFalse(lease.suspended)
        self.assertTrue(self.resource.held)
        self.assertTrue(self.resource.poisoned)
        self.assertTrue(self.service._execution.locked())
        # Deliberately retained local fixture debt; no OS/native resources exist.

    def test_wrong_current_lease_cannot_release(self):
        outer = self.registrar.operation().__enter__()
        sync.shared_acquire(self.runtime)
        inner = self.registrar.operation().__enter__()
        with self.assertRaises(InputError):
            sync.shared_release(self.runtime)
        self.assertTrue(self.resource.held)
        # Nested lease and debt deliberately retained inside this isolated fixture.

    def test_binding_cannot_downgrade_and_dispose_rejects_held(self):
        from qq_nt_replica.primary_windows_signer import WindowsSigner
        owner = WindowsSigner.__new__(WindowsSigner)
        owner._state, owner._busy, owner._signer = 'closing', False, self.signer
        with self.registrar.operation():
            self.resource.service = None
            with self.assertRaises(InputError):
                sync.shared_acquire(self.runtime)
            self.resource.service = self.service
            sync.shared_acquire(self.runtime)
            with self.assertRaises(InputError):
                sync.dispose_terminal(owner)
            sync.shared_release(self.runtime)
        sync.dispose_terminal(owner)
        self.assertTrue(self.resource.terminal)
        self.service._execution.release()

    def test_execution_scope_preserves_physical_lock_on_primary_failure(self):
        self.service._execution.release()
        primary = RuntimeError('business original')
        with self.assertRaises(RuntimeError) as caught:
            with self.service._execution_scope():
                with self.registrar.operation():
                    sync.shared_acquire(self.runtime)
                    raise primary
        self.assertIs(caught.exception, primary)
        self.assertTrue(self.resource.held)
        self.assertTrue(self.service._execution.locked())
        self.assertEqual(self.service._execution_tid, threading.get_native_id())
        self.assertTrue(self.registrar.current_lease().active)

    def test_held_exit_without_primary_explicit_failure(self):
        lease = self.registrar.operation().__enter__()
        sync.shared_acquire(self.runtime)
        with self.assertRaisesRegex(InputError, 'debt'):
            lease.__exit__(None, None, None)
        self.assertTrue(lease.active)
        self.assertTrue(self.resource.held)
