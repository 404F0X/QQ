"""MODEL creator issuance/FLS bottom; real identity, queue and quiesce checks.

No factory, Owner constructor, native thread, DLL or SDK operation is executed.
Existing factory/journal/ordered-close tests cover actual model issuance.
"""
import ctypes
import os
import threading
import unittest
from contextlib import contextmanager
from types import SimpleNamespace as NS
from unittest.mock import patch

from test_primary_windows_close_quiesce import fixture as queue_fixture
from qq_nt_replica import primary_creator_domain as creators
from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
from qq_nt_replica.primary_windows_crt import WindowsCRTObservations
from qq_nt_replica.primary_windows_signer import WindowsSigner


@contextmanager
def model_creator():
    runtime, service, task, worker = queue_fixture()
    tid = threading.get_native_id()
    service._module_pending = {}
    service._gate = threading.Event()
    service._timeout_ms = 1
    service._ticket_sequence = 1
    worker.update(state='parked_at_BD4B60', _checkpoint=threading.Event(),
                  _resume=threading.Event(), consumed_ticket=1)
    worker['_checkpoint'].set()
    service._threads = [worker]

    def still_active(handle, output):
        ctypes.cast(output, ctypes.POINTER(ctypes.c_uint32))[0] = 259
        return 1
    service._kernel = NS(GetExitCodeThread=still_active)
    owner = object.__new__(WindowsSigner)
    owner._state, owner._busy = 'open', False
    owner._pid, owner._thread = os.getpid(), tid
    owner._signer, owner._threads, owner._registrar = NS(runtime=runtime), service, service._registrar
    service._observer_factory = WindowsSigner._worker_services.__get__(owner, WindowsSigner)
    # Explicit MODEL issuer identity only: bypass physical construction, never
    # validate/capture Windows allocation or claim an observed native issuer.
    from qq_nt_replica.primary_windows_allocator_issuer import WindowsAllocatorIssuer
    issuer = object.__new__(WindowsAllocatorIssuer)
    issuer.runtime, issuer.owner = runtime, owner
    runtime._primary_allocator_issuer = issuer
    runtime._shared_locale_source = NS(epoch=object(), source_kind=None,
                                        origin=('windows', issuer),
                                        validate_image=lambda actual: None)
    runtime._primary_allocator_selector = NS(epoch=object())
    tls, pointer = runtime._operator_new(0xd78), runtime._operator_new(0x3c8)
    runtime.memory.store(tls + 0xa8, 0x80000001, 4, source='MODEL creator TLS epoch')
    region, _ = runtime.memory._span(tls, 0xd78)
    ptd_region, _ = runtime.memory._span(pointer, 0x3c8)
    domain = dict(tls=tls, services_closed=False)
    service._crt_domains = {tid: domain, worker['thread_id']: dict(tls=task, services_closed=False)}
    crt = object.__new__(WindowsCRTObservations)
    crt._owner, crt._runtime, crt._closed = service._owner, runtime, False
    crt._callbacks_active, crt._callback_failure = 0, None
    slot, token, storage = 3, 7, object()
    native = storage, pointer, tid, slot
    crt._values, crt._tokens = {(tid, slot): token}, {token: native}
    crt.snapshot = lambda: dict(callbacks_active=crt._callbacks_active,
                                callback_failure=crt._callback_failure)
    owner._crt = runtime.crt_startup_observations = crt
    # Explicitly synthesize only the issued/FLS boundary; validation stays real.
    record = object.__new__(creators._Creator)
    record.owner, record.service, record.runtime = owner, service, runtime
    record.registrar, record.memory, record.base = service._registrar, runtime.memory, runtime.image_base
    record.source = runtime._shared_locale_source
    record.epoch, record.kind = record.source.epoch, record.source.origin
    record.allocator_epoch = runtime._primary_allocator_selector.epoch
    record.thread = os.getpid(), threading.get_ident(), tid
    record.state, record.failures, record.receipts = 'issued', [], {}
    record.domain = dict(value=domain, tls=tls, region=region, active=False,
                         retired=False, services_exit=False, failure=None)
    record.ptd = dict(state='initialized', initialized=True, consumed=False, cleanup=False,
        failure=None, pointer=pointer, slot=slot, allocation=(ptd_region, 0, 0x3c8),
        native_identity=(crt, token, native), fls=[dict(value=pointer, result=1,
            token=token, storage=storage, exception=None)])
    with patch.dict(creators._CREATORS, {id(runtime): record}):
        yield runtime, service, owner, record, worker


class CreatorOpenDrain(unittest.TestCase):
    def test_open_creator_and_parked_resident_survive_public_drain(self):
        with model_creator() as (runtime, service, owner, record, worker):
            domain, ptd = record.domain, record.ptd
            before = dict(runtime.allocations)
            service._draining = True  # MODEL prior timed-out host tail.
            owner.drain()
            self.assertFalse(service._draining)
            self.assertIsNone(service._failure)
            self.assertEqual(service._ticket_sequence, 1)
            self.assertEqual(worker['consumed_ticket'], 1)
            self.assertFalse(worker['_resume'].is_set())
            self.assertTrue(worker['native_still_active'])
            self.assertIs(record.domain, domain)
            self.assertIs(record.ptd, ptd)
            self.assertFalse(ptd['consumed'])
            self.assertEqual(runtime.allocations, before)
            service.before_public_operation()
            service.after_public_operation()

    def test_open_drain_rejects_unknown_partial_active_or_failed_creator(self):
        cases = {
            'foreign_record': lambda r, s, o, c: setattr(c, 'service', object()),
            'foreign_epoch': lambda r, s, o, c: setattr(r._primary_allocator_selector, 'epoch', object()),
            'foreign_owner_tid': lambda r, s, o, c: setattr(o, '_thread', 0),
            'replaced_domain': lambda r, s, o, c: s._crt_domains.__setitem__(o._thread, dict(c.domain['value'])),
            'changed_tls_alias': lambda r, s, o, c: c.domain['value'].__setitem__('tls', 0),
            'active_domain': lambda r, s, o, c: c.domain.__setitem__('active', True),
            'retired_domain': lambda r, s, o, c: c.domain.__setitem__('retired', True),
            'failed_domain': lambda r, s, o, c: c.domain.__setitem__('failure', RuntimeError('MODEL domain failure')),
            'partial_services': lambda r, s, o, c: setattr(c, 'pending_unpublished', object()),
            'partial_ptd': lambda r, s, o, c: c.ptd.__setitem__('state', 'published_partial'),
            'uninitialized_ptd': lambda r, s, o, c: c.ptd.__setitem__('initialized', False),
            'consumed_ptd': lambda r, s, o, c: c.ptd.__setitem__('consumed', True),
            'cleanup_started': lambda r, s, o, c: c.ptd.__setitem__('cleanup', True),
            'failed_ptd': lambda r, s, o, c: c.ptd.__setitem__('failure', RuntimeError('MODEL PTD failure')),
            'foreign_native_token': lambda r, s, o, c: o._crt._values.clear(),
            'active_callback': lambda r, s, o, c: setattr(o._crt, '_callbacks_active', 1),
            'callback_failure': lambda r, s, o, c: setattr(o._crt, '_callback_failure', RuntimeError('MODEL callback failure')),
            'creator_failure': lambda r, s, o, c: c.failures.append(RuntimeError('MODEL creator failure')),
            'extra_domain': lambda r, s, o, c: s._crt_domains.__setitem__(o._thread + 100, dict(tls=0, services_closed=False)),
        }
        for name, change in cases.items():
            with self.subTest(name=name), model_creator() as (runtime, service, owner, record, worker):
                before = dict(runtime.allocations)
                change(runtime, service, owner, record)
                with self.assertRaises((InputError, PrimarySemanticUnavailable)):
                    owner.drain()
                self.assertEqual(runtime.allocations, before)

    def test_open_does_not_allow_ordered_close_consumed_ptd_state(self):
        with model_creator() as (runtime, service, owner, record, worker):
            owner._state, service._closing = 'closing', True
            record.ptd.update(state='source_consumed', consumed=True, cleanup=True, callback_returned=True)
            owner._crt._values.clear()
            self.assertEqual(creators._closing_ids(service), {owner._thread})
            owner._state, service._closing = 'open', False
            with self.assertRaises(PrimarySemanticUnavailable):
                creators._open_ids(service)


if __name__ == '__main__':
    unittest.main()
