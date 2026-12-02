"""Explicit MODEL observations: never captured native descriptors or Windows APIs."""
import sys, unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'src'),str(Path(__file__).resolve().parent)]
import test_primary_logger_bare_hex as bare_hex
from qq_nt_replica import primary_shared_locale as shared, primary_device_identifiers as device
from qq_nt_replica.primary_worker_consumer import _invoke
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
from qq_nt_replica.errors import InputError

class Reuse(unittest.TestCase):
    def fixture(self):
        r=bare_hex.ColdRepair().fixture();m=r.memory;b=r.image_base
        # Complete the existing synthetic allocator through its normal entry.
        _invoke(r,0xB75000,8)
        current,tls,character=0x7900000000,0x7900010000,0x7900020000
        for address,size in ((current,0x3c8),(tls,0xd78),(character,16)):
            m.map(address,bytearray(size),name='explicit MODEL current locale input',initialized=True)
            r.allocations[address]=size
        r.crt_thread_address=current;r.tls_base_address=tls;r.tls_epoch_address=tls+0xa8
        m.store(current,b+0x45BCD00,8,source='MODEL CRT header')
        m.store(current+0x90,character,8,source='MODEL current locale')
        m.store(character,character+8,8,source='MODEL ctype table')
        m.store(b+0x6D8F120,character,8,source='MODEL global current locale')
        m.store(tls+0xa8,0x80000000,4,source='MODEL initial epoch')
        shared.install_model_shared_locale_source(r,current_crt_thread=current,tls_base=tls)
        self.calls=[];self.callbacks=[]
        descriptor=0x7900030000
        def take(runtime,name,args):
            self.calls.append(name)
            if name=='_wcreate_locale':return descriptor,bytes.fromhex('11000000000000002200000000000000')
            raise AssertionError(name)
        r.worker_observations=SimpleNamespace(take=take)
        original=shared._invoke
        def invoke(runtime,rva,*args):
            if rva==0x3E680B4:self.callbacks.append(args[0]);return 0
            return original(runtime,rva,*args)
        stack=self.enterContext(__import__('contextlib').ExitStack())
        stack.enter_context(patch.object(device,'_observe',return_value=(2,b'C\0\0\0')))
        stack.enter_context(patch.object(device,'_invoke',side_effect=invoke))
        stack.enter_context(patch.object(shared,'_invoke',side_effect=invoke))
        return r

    def test_basic_full_reuse_and_cleanup(self):
        r=self.fixture();m=r.memory;b=r.image_base;s=r._shared_locale_source
        device.ensure_classic_locale(r)
        pointer=m.load(b+0x674DDD0,8)
        view=shared.prepare_shared_locale(r)
        self.assertEqual(len(s.installed),30)
        self.assertEqual(m.load(view.implementation+8,4),1)
        for facet,_,_,_ in shared.FACETS:self.assertEqual(m.load(b+facet+8,4),1)
        self.assertEqual(shared.prepare_shared_locale(r).implementation,view.implementation)
        m.store(r.tls_epoch_address,0x80000000,4,source='MODEL another legal borrow epoch')
        device.ensure_classic_locale(r)
        self.assertEqual(m.load(b+0x674DDD0,8),pointer)
        self.assertEqual(self.calls,['_wcreate_locale'])
        self.assertEqual(self.callbacks,[b+0x77DFE0])
        from qq_nt_replica import primary_notification_files as files
        from qq_nt_replica.primary_worker_response import _frame
        from qq_nt_replica.primary_logger import _String
        files.install_observations(r,files.FileObservations(()))
        files.install_shared_model_allocator(r)
        frame,rbp=_frame(r,0x220,'MODEL notification digest frame')
        result=_invoke(r,0xB75000,24)
        digest=bytes(range(32))
        m.write(rbp-0x40,digest,source='MODEL SHA256 output')
        self.assertEqual(files._digest_stream_result(r,rbp,result),result)
        self.assertEqual(_String.read(r,result).value(),digest.hex().encode())
        self.assertEqual(m.load(view.implementation+8,4),1)
        self.assertFalse(r.notification_file_digest_locale_owner.wrappers)
        self.assertEqual(self.calls,['_wcreate_locale'])
        _String.read(r,result).destroy()
        _invoke(r,0xB75029,result)
        m.unmap(frame)
        shared.release_C_holder(r);device.destroy_classic_locale(r)
        self.assertEqual(m.read(pointer,16),s.holder_record[-1])

    def test_prefill_rejected(self):
        r=self.fixture();r.memory.store(r.image_base+0x674DDD0,123,8,source='MODEL foreign prefill')
        with self.assertRaises(PrimarySemanticUnavailable):device.ensure_classic_locale(r)
        self.assertFalse(self.calls)

    def test_tampering_rejected(self):
        for change in ('holder','descriptor','region','epoch'):
            with self.subTest(change=change):
                r=self.fixture();device.ensure_classic_locale(r);m=r.memory;s=r._shared_locale_source
                pointer=m.load(r.image_base+0x674DDD0,8)
                if change=='holder':m.store(r.image_base+0x674DDD8,0,8,source='MODEL tamper')
                elif change=='descriptor':m.store(pointer,0,8,source='MODEL tamper')
                elif change=='region':
                    raw=m.read(pointer,16);m.unmap(pointer);m.map(pointer,raw,name='MODEL replacement',initialized=True)
                else:r._shared_locale_source_epoch=object()
                with self.assertRaises((InputError,PrimarySemanticUnavailable)):shared.prepare_shared_locale(r)

    def test_creator_stable_origin_and_state_transition(self):
        from test_primary_creator_open_drain import model_creator
        with model_creator() as (r,service,owner,record,worker):
            source=r._shared_locale_source
            record.validate(lease=False)
            source.source_kind='captured-raw-input'
            record.validate(lease=False)
            original=source.origin
            source.origin=('windows',object())
            try:
                with self.assertRaises(InputError):record.validate(lease=False)
            finally:source.origin=original
            source.source_kind='synthetic-test-input'
            try:
                with self.assertRaises(InputError):record.validate(lease=False)
            finally:source.source_kind='captured-raw-input'

    def test_failure_is_terminal(self):
        r=self.fixture();s=r._shared_locale_source
        with patch.object(device,'_invoke',side_effect=RuntimeError('MODEL callback failed')):
            with self.assertRaises(RuntimeError):device.ensure_classic_locale(r)
        self.assertEqual(s.holder_state,'failed')
        with self.assertRaises(PrimarySemanticUnavailable):device.ensure_classic_locale(r)
        self.assertEqual(self.calls,['_wcreate_locale'])

if __name__=='__main__':unittest.main()
