"""Offline normal adapter checks; no SDK service, socket, or authentication claim."""
from collections import deque
from contextlib import contextmanager
import os
from types import SimpleNamespace
from unittest.mock import patch
import threading
import unittest

from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
from qq_nt_replica.primary_normal_sdk_transport import NormalSdkTransport
from qq_nt_replica.primary_source_cold12 import SourceCold12Encoder, SourceCold12Options, SourceCold12Reserve
from test_primary_source_cold12 import Inputs
from test_primary_client_configuration_request import client_factory


class OfflineCarrier:
    def __init__(self):
        self.frames = []
        self.closed = 0
        self.reply = None

    def exchange(self, frame):
        self.frames.append(frame)
        if self.reply is None:
            raise AssertionError('offline replay response was not supplied')
        return self.reply(frame)

    def close(self):
        self.closed += 1


def adapter():
    return NormalSdkTransport(image_base=0x180000000, receiver_context=0,
        encoder=SourceCold12Encoder(Inputs(), routing_number=0, own_inputs=False),
        options=SourceCold12Options(123, b'', b'explicit-model-machine',
            SourceCold12Reserve(None, None, False, (), 101, b'')), carrier=OfflineCarrier())


@contextmanager
def constructed(transport):
    with client_factory(request_transport=transport.binding,
                        construction_setup=transport.construction_setup) as values:
        yield values


class NormalAdapter(unittest.TestCase):
    def close_fixture(self, owner):
        # client_factory's mock bridge deliberately cannot prove native unload.
        with self.assertRaises(ExceptionGroup) as caught:
            owner.close()
        def leaves(error):
            if isinstance(error, BaseExceptionGroup):
                return [leaf for child in error.exceptions for leaf in leaves(child)]
            return [str(error)]
        self.assertEqual(leaves(caught.exception), ['Windows signer bridge unload is not confirmed complete'])

    def test_actual_constructor_publishes_source_receiver_and_idle_close_is_once(self):
        transport = adapter()
        with constructed(transport) as (owner, kernel, physical):
            runtime, base = owner.signer.runtime, owner.signer.runtime.image_base
            receiver = runtime.memory.load(base + 0x6751AC0, 8)
            control = runtime.memory.load(base + 0x6751AC8, 8)
            self.assertEqual((receiver, receiver - control), (transport._receiver, 24))
            self.assertEqual(runtime.memory.load(receiver, 8), base + 0x41486F8)
            self.assertIs(transport._owner, owner)
            self.assertEqual(transport.binding.type(receiver), 0)
            self.assertIsNone(transport.step_once())
            self.assertEqual(transport._carrier.frames, [])
            transport.close(); transport.close()
            self.assertEqual(transport._carrier.closed, 1)
            self.assertEqual(transport.unsettled_count, 0)
            with self.assertRaises(InputError):
                transport.step_once()
            self.close_fixture(owner)
        self.assertTrue(all(not row['thread'].is_alive() for row in physical.rows.values()))

    def test_direct_callback_cannot_forge_actual_pending(self):
        transport = adapter()
        with constructed(transport) as (owner, kernel, physical):
            with self.assertRaisesRegex(PrimarySemanticUnavailable, 'actual running worker owner'):
                transport.binding.send_callback(transport._receiver,
                    b'trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey', b'MODEL', 7)
            self.assertEqual(transport.unsettled_count, 0)
            self.assertEqual(transport._carrier.frames, [])
            transport.close(); self.close_fixture(owner)

    def test_unbound_and_foreign_thread_do_not_exchange(self):
        transport = adapter()
        with self.assertRaises(InputError):
            transport.step_once()
        errors = []
        def foreign():
            try:
                transport.close()
            except BaseException as error:
                errors.append(error)
        thread = threading.Thread(target=foreign)
        thread.start(); thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], InputError)
        self.assertEqual(transport._carrier.closed, 0)
        transport.close()
        self.assertEqual(transport._carrier.frames, [])

    def test_carrier_close_failure_retains_original_debt_without_retry(self):
        transport = adapter()
        failure = RuntimeError('offline close outcome unknown')
        def failed_close():
            transport._carrier.closed += 1
            raise failure
        transport._carrier.close = failed_close
        for _ in range(2):
            with self.assertRaises(ExceptionGroup) as caught:
                transport.close()
            self.assertEqual(caught.exception.exceptions, (failure,))
        self.assertEqual(transport._carrier.closed, 1)
        self.assertEqual(transport._carrier.frames, [])


class PostSignHandoff(unittest.TestCase):
    def test_original_device_completion_survives_sign_drain_next_batch_once(self):
        from test_primary_device_request_capi import completed_sender_trace,advance_sender_batch
        from qq_nt_replica.primary_device_request import _completed_sender
        from qq_nt_replica.primary_normal_sdk_transport import _Pending
        from qq_nt_replica.primary_signature_result import PrimarySignatureResult
        from qq_nt_replica.primary_source_cold12 import (_TYPE1_COMMANDS,SourceType1StoredPeer,
            SourceType1RequestInputs,SourceType1ReplyInputs)
        # The checkpoint/finished batch are MODEL inputs. Real Normal scheduling
        # and sender validation run; wire and original business callback are ports.
        with completed_sender_trace() as (owner,producer,row,entry,batch):
            transport=adapter()
            transport._owner,transport._runtime=owner,producer.runtime
            producer.runtime.request_transport=transport.binding
            command=_TYPE1_COMMANDS[0]
            peer=SourceType1StoredPeer(b'',b'',bytes(16))
            pair=dict(type1_request=SourceType1RequestInputs(b'MODEL-route',peer),
                      type1_reply=SourceType1ReplyInputs(b'MODEL-route',peer))
            def validate(actual):
                self.assertIs(actual,owner)
                _completed_sender(producer,actual)
            snapshot=SimpleNamespace(command=command,body=b'MODEL',sdk_sequence=81,validate=validate)
            item=_Pending(snapshot)
            tail=_Pending(SimpleNamespace(sdk_sequence=82))
            transport._queue.append(item)
            operations=[]
            def sign(c,b):
                self.assertEqual((c,b),(command,b'MODEL'))
                operations.append('sign')
                return PrimarySignatureResult(b'S',b'E',b'T')
            def drain(**kw):
                operations.append('drain')
                advance_sender_batch(producer,row,entry)
                transport._queue.append(tail)
            def complete(c,p,**kw):
                operations.append(('callback',c,p,kw))
                return 'dispatched'
            owner.sign_result,owner.drain,owner.complete_request=sign,drain,complete
            transport._carrier.reply=lambda frame:b'MODEL reply'
            def decode(frame,**kw):
                return SimpleNamespace(wire_sequence=item.wire_sequence,command=command,status=0,payload=b'MODEL payload')
            with patch('qq_nt_replica.primary_normal_sdk_transport.decode_source_cold12_reply',side_effect=decode):
                self.assertEqual(transport.step_once(**pair),'dispatched')
            self.assertEqual(operations,['sign','drain',('callback',command,b'MODEL payload',
                dict(success=1,sequence=81,error=0))])
            self.assertEqual(len(transport._carrier.frames),1)
            self.assertTrue(item.completion_attempted)
            self.assertIs(producer.state,batch)
            self.assertIs(transport._queue[0],tail)
            self.assertFalse(tail.started or tail.completion_attempted)
            with self.assertRaisesRegex(Exception,'OUTCOME_UNCERTAIN'):
                transport._complete(item,b'no second completion',success=1,error=0)
            self.assertEqual(len(operations),3)
            # This fixture supplied the tail; it owns no Source pending resource.
            transport._queue.clear()
            transport.close()

    def test_sign_worker_handoff_preserves_original_request_and_failures(self):
        # MODEL boundaries only: no WindowsSigner factory, native thread or wire.
        for outcome, drain_timeout_ms, a2 in ((o, t, a) for o in ('returned', 'drain_failed', 'snapshot_stale') for t in (None, 60000) for a in (None, 0, 1)):
            with self.subTest(outcome=outcome):
                order = []
                worker_lock = threading.Lock()
                signature, prepared, frame = object(), SimpleNamespace(wire_sequence=23), b'MODEL_FRAME'
                command, body, payload = b'MODEL_COMMAND', b'MODEL_BODY', b'MODEL_REPLY'
                from qq_nt_replica.primary_source_cold12 import (_TYPE1_COMMANDS, SourceType1StoredPeer,
                    SourceType1RequestInputs, SourceType1ReplyInputs)
                pair = {}
                if a2 is not None:
                    command = _TYPE1_COMMANDS[a2]
                    peer = SourceType1StoredPeer(b'MODEL-inner', b'MODEL-outer', b'nonsecret-key-16')
                    pair = dict(type1_request=SourceType1RequestInputs(b'request-routing', peer),
                                type1_reply=SourceType1ReplyInputs(b'different-reply-routing', peer))
                failure = RuntimeError(outcome)
                transport = NormalSdkTransport.__new__(NormalSdkTransport)
                runtime = SimpleNamespace(_active_main=None, _active_failed=False,
                    _execute_depth=0, _program_calls=0)
                owner = SimpleNamespace(_state='open', _busy=False,
                    _check_owner=lambda: None, signer=SimpleNamespace(failed=False, runtime=runtime),
                    _threads=SimpleNamespace(_execution=worker_lock, _active_owner=False))

                def validate(actual_owner):
                    self.assertIs(actual_owner, owner)
                    order.append('validate')
                    if outcome == 'snapshot_stale' and 'drain' in order:
                        raise failure

                snapshot = SimpleNamespace(command=command, body=body, sdk_sequence=41, validate=validate)
                item = SimpleNamespace(snapshot=snapshot, wire_sequence=None,
                    started=False, completion_attempted=False)

                def prepare(actual_command, actual_body, **kwargs):
                    self.assertEqual(kwargs, {} if not pair else dict(type1=pair["type1_request"]))
                    self.assertEqual((actual_command, actual_body), (command, body))
                    order.append('prepare')
                    return prepared

                def sign(actual_command, actual_body):
                    self.assertEqual((actual_command, actual_body), (command, body))
                    order.append('sign')
                    worker_lock.acquire()
                    return signature

                def drain(**kwargs):
                    self.assertEqual(kwargs, {} if drain_timeout_ms is None else {"timeout_ms":60000})
                    order.append('drain')
                    self.assertTrue(worker_lock.locked())
                    self.assertIs(transport._queue[0], item)
                    self.assertIs(item.snapshot, snapshot)
                    self.assertEqual(item.wire_sequence, prepared.wire_sequence)
                    if outcome == 'drain_failed':
                        raise failure
                    worker_lock.release()

                def encode(actual_prepared, *, options, signature_result):
                    self.assertIs(actual_prepared, prepared)
                    self.assertIs(signature_result, signature)
                    self.assertIs(options, transport._options)
                    self.assertFalse(worker_lock.locked())
                    order.append('encode')
                    return frame

                def exchange(actual_frame):
                    self.assertIs(actual_frame, frame)
                    order.append('exchange')
                    return b'MODEL_WIRE_REPLY'

                def complete(actual_command, actual_payload, *, success, sequence, error):
                    self.assertEqual((actual_command, actual_payload, success, sequence, error),
                                     (command, payload, 1, snapshot.sdk_sequence, 0))
                    order.append('complete')
                    return 'dispatched'

                owner.sign_result, owner.drain, owner.complete_request = sign, drain, complete
                transport._identity = os.getpid(), threading.get_native_id()
                transport._owner, transport._runtime = owner, runtime
                transport.binding = runtime.request_transport = object()
                transport._closed = transport._stepping = False
                transport._lock, transport._queue = threading.RLock(), deque([item])
                transport._encoder = SimpleNamespace(prepare=prepare, encode_signed=encode)
                transport._options = object()
                transport._carrier = SimpleNamespace(exchange=exchange)
                reply = SimpleNamespace(wire_sequence=prepared.wire_sequence,
                    command=command, status=0, payload=payload)
                try:
                    with patch('qq_nt_replica.primary_normal_sdk_transport.decode_source_cold12_reply',
                               return_value=reply) as decoder:
                        if outcome == 'returned':
                            self.assertEqual(transport.step_once(drain_timeout_ms=drain_timeout_ms, **pair), 'dispatched')
                            self.assertEqual(order, ['validate', 'prepare', 'sign', 'drain',
                                'validate', 'encode', 'exchange', 'validate', 'complete'])
                            self.assertEqual(transport.unsettled_count, 0)
                            decoder.assert_called_once_with(b'MODEL_WIRE_REPLY', **({} if not pair else dict(type1=pair['type1_reply'])))
                            self.assertIs(item.type1_request, pair.get('type1_request'))
                            self.assertIs(item.type1_reply, pair.get('type1_reply'))
                        else:
                            with self.assertRaises(ExceptionGroup) as caught:
                                transport.step_once(drain_timeout_ms=drain_timeout_ms, **pair)
                            self.assertIs(caught.exception.exceptions[0], failure)
                            if outcome == 'drain_failed':
                                self.assertIsInstance(caught.exception.exceptions[1], InputError)
                                self.assertEqual(str(caught.exception.exceptions[1]), 'NORMAL_SDK_WORKER_NOT_IDLE')
                            else:
                                self.assertIs(caught.exception.exceptions[1], failure)
                            self.assertNotIn('encode', order)
                            self.assertNotIn('exchange', order)
                            self.assertEqual(transport.unsettled_count, 1)
                            self.assertIs(transport._queue[0], item)
                            self.assertFalse(item.completion_attempted)
                            decoder.assert_not_called()
                    self.assertEqual(order.count('sign'), 1)
                    self.assertEqual(order.count('drain'), 1)
                    self.assertEqual(order.count('prepare'), 1)
                    self.assertFalse(transport._stepping)
                finally:
                    if worker_lock.locked():
                        worker_lock.release()


class Type1Admission(unittest.TestCase):
    def test_bad_pair_fails_before_prepare_and_sign_and_settles_once(self):
        from unittest.mock import Mock
        from qq_nt_replica.primary_normal_sdk_transport import _Pending
        from qq_nt_replica.primary_source_cold12 import _TYPE1_COMMANDS, SourceType1StoredPeer, SourceType1RequestInputs
        peer = SourceType1StoredPeer(b'', b'', b'nonsecret-key-16')
        request = SourceType1RequestInputs(b'request', peer)
        for command, pair in ((_TYPE1_COMMANDS[0], {}), (_TYPE1_COMMANDS[1], dict(type1_request=request)),
                              (_TYPE1_COMMANDS[0], dict(type1_request=request, type1_reply=object())),
                              (b'trpc.o3.ecdh_access.EcdhAccess.SsoSecureAccess', dict(type1_request=request))):
            transport = adapter()
            owner = SimpleNamespace(sign_result=Mock())
            transport._owner = owner
            transport._idle = lambda: None  # adapter-only scheduling boundary
            snapshot = SimpleNamespace(command=command, body=b'MODEL', sdk_sequence=2**40,
                                       validate=lambda actual: self.assertIs(actual, owner))
            item = _Pending(snapshot)
            transport._queue.append(item)
            completed = []
            def complete(actual, payload, **kw):
                self.assertIs(actual, item)
                completed.append((payload, kw))
                actual.completion_attempted = True
                transport._queue.popleft()
            transport._complete = complete
            with patch.object(transport._encoder, 'prepare') as prepare:
                with self.assertRaises(InputError): transport.step_once(**pair)
                prepare.assert_not_called()
            owner.sign_result.assert_not_called()
            self.assertEqual(completed, [(b'', dict(success=0, error=2))])
            self.assertEqual(transport.unsettled_count, 0)
            self.assertEqual(transport._carrier.frames, [])
            transport.close()


    def test_real_type1_codec_same_sdk64_and_independent_reply_route(self):
        from qq_nt_replica.primary_normal_sdk_transport import _Pending
        from qq_nt_replica.primary_source_cold12 import (_TYPE1_COMMANDS, SourceType1StoredPeer,
            SourceType1RequestInputs, SourceType1ReplyInputs)
        from qq_nt_replica.primary_signature_result import PrimarySignatureResult
        from qq_nt_replica.primary_sso_tea import tea_encrypt
        from test_primary_source_cold12_reply import frame, word, string
        peer = SourceType1StoredPeer(b'', b'', bytes(16))
        for command in _TYPE1_COMMANDS:
            transport = adapter()
            transport._idle = lambda: None  # adapter MODEL; no facade qualification
            completed = []
            owner = SimpleNamespace(sign_result=lambda c,b: PrimarySignatureResult(b'S',b'E',b'T'), drain=lambda: None)
            transport._owner = owner
            snapshot = SimpleNamespace(command=command, body=b'MODEL', sdk_sequence=2**40+7,
                validate=lambda actual: self.assertIs(actual, owner))
            item = _Pending(snapshot)
            transport._queue.append(item)
            def complete(c,p,**kw):
                completed.append((c,p,kw)); return 'dispatched'
            owner.complete_request = complete
            def exchange(sent):
                self.assertEqual(sent[8], 1)
                plain = frame(command=command, sequence=item.wire_sequence, status=0, payload=b'MODEL')[19:]
                encrypted = tea_encrypt(plain, b'\xef'*16, random_padding=bytes(10-((len(plain)+1)&7)))
                outer = word(12)+b'\x01\0'+string(b'independent-reply')+encrypted
                return word(len(outer)+4)+outer
            transport._carrier.reply = exchange
            request = SourceType1RequestInputs(b'request-route', peer)
            reply = SourceType1ReplyInputs(b'independent-reply', peer)
            self.assertEqual(transport.step_once(type1_request=request,type1_reply=reply), 'dispatched')
            self.assertEqual(completed, [(command,b'MODEL',dict(success=1,sequence=2**40+7,error=0))])
            self.assertTrue(item.completion_attempted)
            self.assertEqual(transport.unsettled_count, 0)
            transport.close()
