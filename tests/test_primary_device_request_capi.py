"""Bounded MODEL refusals; no completed device/CAPI ticket is issued.

The options fixture stops before login/PTD/request initialization. Device
positive and published-resource-debt behaviour remain NOT_COVERED here.
"""
import ctypes
from contextlib import contextmanager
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


@contextmanager
def completed_sender_trace():
    # Finished Source traces are MODEL inputs; no send admission is fabricated.
    from test_primary_device_pending_transport import parked_trace
    with parked_trace() as values:
        yield values


def advance_sender_batch(producer,row,entry):
    from qq_nt_replica.primary_worker_batch import PhysicalWorkerBatch,FunctionListCleanup
    # A later legitimate drain replaces the latest-batch index and checkpoint.
    entry.iterations+=1
    producer.runtime._main_generation+=1
    row['consumed_ticket']+=1
    row['continuation_kind']='drain'
    row['_park_witness']=entry,producer.service._park_signature(entry),row['consumed_ticket']
    latest=PhysicalWorkerBatch(row['task'],entry.local_list,phase='complete',
        cleanup=FunctionListCleanup(entry.local_list,phase='complete'))
    producer.runtime.worker_batch_states[row['task']]=latest
    return latest


class CompletedSenderLifetime(unittest.TestCase):
    def test_original_completed_batch_survives_later_drain(self):
        from qq_nt_replica.primary_device_request import _completed_sender
        with completed_sender_trace() as (owner,producer,row,entry,batch):
            _completed_sender(producer,owner)
            latest=advance_sender_batch(producer,row,entry)
            _completed_sender(producer,owner)
            self.assertIs(producer.state,batch)
            self.assertIs(producer.runtime.worker_batch_states[row['task']],latest)

    def test_later_batch_does_not_hide_invalid_original_completion(self):
        from qq_nt_replica.primary_device_request import _completed_sender
        changes=(lambda p,b:setattr(b,'phase','cleanup'),
            lambda p,b:setattr(b,'failure',RuntimeError('MODEL original failed')),
            lambda p,b:setattr(b,'call_pending',True),
            lambda p,b:b.invoked_nodes.clear(),
            lambda p,b:setattr(b,'task',b.task+8),
            lambda p,b:setattr(b.cleanup,'failure',RuntimeError('MODEL cleanup failed')),
            lambda p,b:setattr(b.cleanup,'call_pending',True),
            lambda p,b:setattr(b.transfer,'failure',RuntimeError('MODEL transfer failed')),
            lambda p,b:setattr(b.transfer,'lock_acquired',True),
            lambda p,b:setattr(b.transfer.move,'phase','moving'),
            lambda p,b:setattr(b.transfer.cleanup,'failure',RuntimeError('MODEL transfer cleanup failed')),
            lambda p,b:setattr(p.grant,'batch',object()),
            lambda p,b:setattr(p.grant,'entry',object()),
            lambda p,b:setattr(p.grant,'parked',p.grant.parked[:4]+(999,200)))
        for change in changes:
            with self.subTest(change=change), completed_sender_trace() as (owner,producer,row,entry,batch):
                advance_sender_batch(producer,row,entry)
                change(producer,batch)
                with self.assertRaises(PrimarySemanticUnavailable):_completed_sender(producer,owner)

    def test_original_request_pump_can_be_followed_by_drain(self):
        from qq_nt_replica.primary_device_request import _completed_sender,_DeviceRequestPumpReceipt
        with completed_sender_trace() as (owner,producer,row,entry,batch):
            producer.grant=None
            row.update(continuation_kind='request',_request_ticket=7,_request_node=producer.node,
                       _request_receipt=_DeviceRequestPumpReceipt(True,True,7))
            _completed_sender(producer,owner)
            advance_sender_batch(producer,row,entry)
            _completed_sender(producer,owner)

    def test_later_batch_keeps_real_snapshot_identity_and_pending_guards(self):
        import test_primary_device_pending_transport as pending_model
        original=pending_model.parked_trace
        @contextmanager
        def advanced():
            with original() as values:
                owner,producer,row,entry,batch=values
                advance_sender_batch(producer,row,entry)
                yield values
        with patch.object(pending_model,'parked_trace',advanced):
            pending_model.DeviceCheckpoint().check_pending_changes(
                ('foreign_owner','epoch','removed','callback_backing','selector'))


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
