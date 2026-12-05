"""Synthetic seam/association checks; no factory, Native code or network."""
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import importlib.util
import threading
import time
from types import ModuleType, SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch

from qq_nt_replica.primary_signature_result import PrimarySignatureResult, SignInputMetadata
from qq_nt_replica.primary_material import request_context_digest

spec = importlib.util.spec_from_file_location('registration_control_test_subject',
    Path(__file__).resolve().parents[1] / 'registration_control_diagnostic.py')
subject = importlib.util.module_from_spec(spec)
spec.loader.exec_module(subject)


class CarrierChecks(unittest.TestCase):
    def carrier(self, responses):
        c = subject.DiagnosticCarrier(None, routing_number=0, connection_index=1,
                                      deadline=time.monotonic()+30, clock=time.monotonic)
        c._published = True
        c._send = Mock()
        c._frame = Mock(side_effect=responses)
        return c

    def test_single_send_push_preserved_before_next_receive(self):
        c = self.carrier([b'push', b'reply'])
        order = []
        c._frame.side_effect = lambda: (order.append('read') or
                                        (b'push' if len(order)==1 else b'reply'))
        sink = lambda frame, **kw: (order.append('saved') or {'event_index': 1})
        old = c._deadline
        self.assertEqual(c.exchange(b'\0\0\0\4', response_selector=lambda f:f==b'reply',
            on_unmatched=sink, deadline=time.monotonic()+10), b'reply')
        self.assertEqual(order, ['read','saved','read'])
        c._send.assert_called_once()
        self.assertEqual((c.exchanges,c._selecting,c._deadline), (1,False,old))

    def test_bad_decode_and_failed_capture_stop_receiving(self):
        for decode_error in (False, True):
            with self.subTest(decode_error=decode_error):
                c = self.carrier([b'bad', b'never'])
                def select(frame):
                    if decode_error: raise ValueError('decode')
                    return False
                sink = Mock(side_effect=OSError('capture'))
                with self.assertRaises(BaseExceptionGroup if decode_error else OSError):
                    c.exchange(b'\0\0\0\4', response_selector=select, on_unmatched=sink)
                self.assertEqual(c._frame.call_count, 1)
                self.assertFalse(c._selecting)
                if decode_error:self.assertIsInstance(sink.call_args.kwargs['error'], ValueError)

    def test_budget_and_inflight(self):
        c = self.carrier([b'reply'])
        for count,busy in ((11,False),(0,True)):
            c.exchanges,c._selecting=count,busy
            with self.assertRaises(subject.RegistrationControlError):c.exchange(b'\0\0\0\4')
        c._send.assert_not_called()


def phase():
    s = object.__new__(subject.RegistrationControlSession)
    s._registration_attempted=False
    s._normal=NS(_lock=threading.RLock(),_queue=[])
    s._record=Mock()
    s._deadline=time.monotonic()+60
    s._live=lambda: 60
    s.diagnostics={'verified_install':True,'next_sign_consumed':True,
                   'registration_control':{'sdk_refresh':'not_run'}}
    return s


class SeamChecks(unittest.TestCase):
    def test_no_pending_no_control_or_sdk_work(self):
        s=phase();s._register=Mock()
        with patch.object(subject.FreshNormalSdkSession,'_exchange_refresh_batch') as batch:
            s._exchange_refresh_batch()
        batch.assert_not_called();s._register.assert_not_called()
        self.assertFalse(s._registration_attempted)

    def test_one_control_then_original_batch(self):
        s=phase();item=NS(snapshot=object(),started=False,completion_attempted=False,wire_sequence=None)
        s._normal._queue=[item];calls=[]
        s._register=lambda pending:calls.append('register')
        with patch.object(subject.FreshNormalSdkSession,'_exchange_refresh_batch',
                          side_effect=lambda:calls.append('batch')):
            s._exchange_refresh_batch()
            with self.assertRaises(subject.RegistrationControlError):s._exchange_refresh_batch()
        self.assertEqual(calls,['register','batch'])
        self.assertIs(s._normal._queue[0],item)

    def test_rejected_control_or_pending_mutation_never_runs_batch(self):
        for kind in ('reject','append','replace_snapshot','consume'):
            with self.subTest(kind=kind):
                s=phase();item=NS(snapshot=object(),started=False,completion_attempted=False,wire_sequence=None)
                s._normal._queue=[item]
                def register(pending):
                    if kind=='reject':raise ValueError('server rejected')
                    if kind=='append':s._normal._queue.append(NS(**vars(item)))
                    if kind=='replace_snapshot':item.snapshot=object()
                    if kind=='consume':s._normal._queue.pop()
                s._register=register
                with patch.object(subject.FreshNormalSdkSession,'_exchange_refresh_batch') as batch:
                    with self.assertRaises((ValueError,subject.RegistrationControlError)):
                        s._exchange_refresh_batch()
                batch.assert_not_called()
                self.assertEqual(s.diagnostics['registration_control']['sdk_refresh'],'not_run')


class ProviderChecks(unittest.TestCase):
    def fixture(self):
        s=phase();runtime=object();cache=NS(runtime=runtime,value=b'new-cache')
        signer=NS(runtime=runtime,response_cache=cache,_last_request_completion=object())
        s._runtime=runtime;s._owner=NS(signer=signer,
            own_business_identity=lambda:(b'123',(b'g'*16).hex().encode('ascii')))
        s._registration_material=NS(provenance=NS(device=NS(guid=b'g'*16)),uin=123,uid='uid')
        request=NS(epoch=object(),sequence=51,command=b'InfoSync',payload=b'body',
            guid=b'g'*16,uin=123,uid='uid',deadline_monotonic=time.monotonic()+30)
        meta=SignInputMetadata(id(runtime),sha256(cache.value).hexdigest(),len(cache.value),
            sha256(request.command).hexdigest(),sha256(request.payload).hexdigest(),
            sha256(request_context_digest(cache.value,b'token',request.payload)).hexdigest(),True)
        s._owner.sign_result=Mock(return_value=PrimarySignatureResult(b'sign',cache.value,b'token',meta))
        return s,request

    def test_same_owner_full_triplet_and_request_identity(self):
        s,r=self.fixture()
        g=ModuleType('independent_login_account_registration');g.common=NS(SigningReply=lambda *a:a)
        reg=ModuleType('independent_login_account_registration.registration');reg.REGISTER_COMMAND=r.command
        policy=ModuleType('host129_policy_overlay');scope=[]
        @contextmanager
        def policy_domain(runtime):
            self.assertIs(runtime,s._owner.signer.runtime)
            scope.append('enter')
            try:yield
            finally:scope.append('exit')
        policy.policy_domain=policy_domain
        result=s._owner.sign_result.return_value
        def sign(command,payload):
            self.assertEqual(scope,['enter'])
            return result
        s._owner.sign_result.side_effect=sign
        @contextmanager
        def observed(*args):yield {'available':True,'returned':True}
        with patch.dict('sys.modules',{'independent_login_account_registration':g,
                'independent_login_account_registration.registration':reg,
                'host129_policy_overlay':policy}),patch.object(
                    subject,'_observe_cache_consumer',observed):
            provider=s._provider(r,r.epoch,())
            self.assertEqual(provider(r),(r,b'sign',b'new-cache',b'token'))
            self.assertEqual(scope,['enter','exit'])
            s._owner.sign_result.assert_called_once_with(r.command,r.payload)
            for field,value in (('sequence',0),('uid','foreign'),('guid',b'x'*16),
                                ('epoch',object()),('deadline_monotonic',0)):
                old=getattr(r,field);setattr(r,field,value)
                with self.assertRaises(subject.RegistrationControlError):provider(r)
                setattr(r,field,old)
            with self.assertRaises(subject.RegistrationControlError):provider(NS(**vars(r)))
        self.assertEqual(s._owner.sign_result.call_count,1)


class RegistrationChecks(unittest.TestCase):
    def test_actual_sequence_command_selection_nonzero_status_and_parser_rule(self):
        for status in (-10003,0):
            with self.subTest(status=status):
                s=phase();s._registration_material=NS(provenance=NS(device=NS(guid=b'g'*16)),uin=123,uid='uid')
                s._registration_profile=object();s._reply=object();s._runtime=object();s._owner=object()
                s._encoder=NS(counter=NS(next=Mock(return_value=57)))
                s._provider=lambda request,epoch,pending:lambda value:NS(request=value,sign=b's',extra=b'e',token=b't')
                @dataclass
                class Profile:
                    current_version:str;kernel:str;system_kernel:str;vendor_os:str;source_ref:str
                def outbound(*args):
                    return NS(**dict(zip(('epoch','sequence','command','payload','guid','uin','uid',
                                          'unix_seconds','qua','deadline_monotonic'),args)))
                common=NS(OutboundInput=outbound,sign_request=lambda req,provider:NS(request=req,reply=provider(req)))
                g=ModuleType('independent_login_account_registration');g.common=common
                reg=ModuleType('independent_login_account_registration.registration')
                reg.RegistrationProfile=Profile;reg.REGISTER_COMMAND=b'InfoSync'
                reg.build_registration_body=Mock(return_value=b'body')
                reg.classify_registration_response=Mock(side_effect=lambda req,**kw:NS(ret_code=kw['ret_code']))
                env=NS(build=Mock(return_value=b'frame'),decode=Mock(return_value=(b'opaque',status)))
                em=ModuleType('envelope');em.Envelope=Mock(return_value=env)
                parser=ModuleType('registration_overlay.message');parser.message=Mock(return_value=None)
                q=ModuleType('independent_qr_login')
                views=[NS(wire_sequence=56,command=b'InfoSync',status=0,first_string=b''),
                       NS(wire_sequence=57,command=b'push',status=0,first_string=b''),
                       NS(wire_sequence=57,command=b'InfoSync',status=status,first_string=b'server hint')]
                s._preserve_unmatched=Mock(return_value={'event_index':1})
                def exchange(frame,*,response_selector,on_unmatched,deadline):
                    self.assertLessEqual(deadline,time.monotonic()+10)
                    for raw in (b'old',b'push',b'matched'):
                        if response_selector(raw):return raw
                        on_unmatched(raw,error=None)
                s._carrier=NS(exchange=Mock(side_effect=exchange))
                with patch.dict('sys.modules',{'independent_login_account_registration':g,
                    'independent_login_account_registration.registration':reg,'envelope':em,
                    'registration_overlay.message':parser,'independent_qr_login':q}),patch(
                    'qq_nt_replica.primary_source_cold12_reply.decode_source_cold12_header',side_effect=views):
                    if status:
                        with self.assertRaisesRegex(subject.RegistrationControlError,'-10003'):s._register(())
                    else:s._register(())
                self.assertEqual(s._preserve_unmatched.call_count,2)
                s._encoder.counter.next.assert_called_once()
                self.assertEqual(env.build.call_args.args[0].request.sequence,57)
                self.assertIs(env.build.call_args.kwargs['session'],s._registration_material)
                self.assertEqual(env.decode.call_count,int(status==0))
                if status==0:
                    self.assertEqual(reg.classify_registration_response.call_args.kwargs['payload'],b'')
                else:
                    reg.classify_registration_response.assert_not_called()
                self.assertEqual(parser.message.call_count,int(status==0))
                self.assertEqual(s.diagnostics['registration_control']['registration_original_parser_accepted'],status==0)


if __name__=='__main__':unittest.main()
