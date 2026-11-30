"""Bounded MODEL refusals; no completed device/CAPI ticket is issued.

The options fixture stops before login/PTD/request initialization. Device
positive and published-resource-debt behaviour remain NOT_COVERED here.
"""
import ctypes
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path[:0] = [str(Path(__file__).resolve().parent),
                str(Path(__file__).resolve().parents[1] / 'src')]
import test_primary_completed_options_worker as completed_options
from qq_nt_replica import primary_windows_request_capi as capi
from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable


class DeviceRequestCapi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Reuse the existing birth/options boundary once; no client_factory.
        cls.owner, cls.runtime = completed_options.CompletedOptionsWorker().fixture()

    def setUp(self):
        self.dll = patch.object(ctypes, 'WinDLL', side_effect=AssertionError('no actual OS port'))
        self.dll_call = self.dll.start()
        self.addCleanup(self.dll.stop)
        self.addCleanup(lambda: self.dll_call.assert_not_called())

    def test_completed_options_do_not_imply_request_stage_or_capi_binding(self):
        from qq_nt_replica.primary_client_configuration_startup import require_request_stage
        from qq_nt_replica import primary_crt_stdio_options as options
        r = self.runtime
        self.assertEqual(options._PHASES[id(r)]['state'], 'complete')
        with self.assertRaisesRegex(PrimarySemanticUnavailable, 'completed MODEL source-selected'):
            require_request_stage(r)
        self.assertNotIn(self.owner, capi._OWNERS)
        self.assertNotIn(r, capi._RUNTIMES)
        self.assertIsNone(r.request_capi)

    def test_missing_foreign_unpaired_and_inactive_device_owner_are_refused(self):
        from qq_nt_replica.primary_device_request import _DeviceRequestOwner
        from qq_nt_replica.primary_direct_scopes import PrimaryDirectScope
        r = self.runtime
        # Deliberately invalid negative inputs; no grant, live frame or lease.
        inactive = _DeviceRequestOwner.__new__(_DeviceRequestOwner)
        inactive.runtime, inactive.active = r, False
        inactive.service = inactive.row = inactive.state = None
        paired = PrimaryDirectScope.__new__(PrimaryDirectScope)
        paired.runtime, paired.device_owner = r, inactive
        foreign = _DeviceRequestOwner.__new__(_DeviceRequestOwner)
        foreign.runtime = object()
        self.assertFalse(inactive.valid())
        for owner, scope in ((None, None), (object(), None), (foreign, paired),
                             (inactive, None), (inactive, object()), (inactive, paired)):
            with self.subTest(owner=type(owner).__name__, scope=type(scope).__name__):
                with patch.dict(r.__dict__, _primary_device_request_owner=owner,
                                _primary_direct_scope=scope):
                    with self.assertRaisesRegex(InputError, 'original running device callback'):
                        capi._device_request_owner(r)
        self.assertNotIn('_primary_device_request_owner', r.__dict__)
        self.assertNotIn('_primary_direct_scope', r.__dict__)

    def test_bare_device_callback_cannot_issue_owner_or_scope(self):
        from qq_nt_replica.primary_device_request import device_request_call
        r = self.runtime
        state = SimpleNamespace(task=r.image_base + 0x6751C58)
        with self.assertRaisesRegex(PrimarySemanticUnavailable, 'actual resolved mode2 callback'):
            with device_request_call(r, state):
                self.fail('bare caller entered device callback')
        self.assertNotIn('_primary_device_request_owner', r.__dict__)
        self.assertNotIn('_primary_direct_scope', r.__dict__)

    def test_unissued_provider_prepublication_refusal_preserves_prior_state(self):
        from qq_nt_replica.primary_client_configuration_scope import _OWNERS as clients
        # Unregistered negative provider; never installed in either registry.
        # Original validate fails before owner lookup or physical construction.
        p = capi._Provider(self.owner, clients[self.owner], None, capi._TOKEN)
        prior = RuntimeError('MODEL prior unresolved state')
        for dirty in (False, True):
            with self.subTest(prior_state=dirty):
                p.first_error = prior if dirty else None
                p.tickets[:] = [object()] if dirty else []
                p.operations[:] = [dict(recorded=False)] if dirty else []
                p.handles[:] = [dict(live=True, recorded=False)] if dirty else []
                p.physical = object() if dirty else None
                before = (tuple(p.tickets), tuple(p.operations), tuple(p.handles),
                          p.physical, p.first_error)
                registries = (dict(capi._OWNERS), dict(capi._RUNTIMES), dict(capi._PHYSICAL))
                original = p.validate
                errors = []
                def observed_validation():
                    try:
                        return original()
                    except BaseException as error:
                        errors.append(error)
                        raise
                # Observe the real failing validator, never replace it by success.
                with patch.object(p, 'validate', side_effect=observed_validation):
                    with self.assertRaisesRegex(InputError, 'original factory owner/runtime') as denied:
                        p.begin(object())
                self.assertEqual(len(errors), 1)
                self.assertIs(denied.exception, errors[0])
                self.assertEqual((tuple(p.tickets), tuple(p.operations), tuple(p.handles),
                                  p.physical, p.first_error), before)
                self.assertEqual((capi._OWNERS, capi._RUNTIMES, capi._PHYSICAL), registries)
                self.assertNotIn(p, capi._PHYSICAL)


if __name__ == '__main__':
    unittest.main()
