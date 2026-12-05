"""MODEL only: real framing/codec/adapter/capture, fake socket and SDK owner."""
from collections import deque
from contextlib import contextmanager
import json
from pathlib import Path
import runpy
import sys
import tempfile
import threading
from types import SimpleNamespace, ModuleType
import unittest
from unittest.mock import Mock, patch

import resident_sdk_transport
import run_authenticated_sdk_session as entry
import trusted_login_capture as captures
from qq_nt_replica.primary_authenticated_sdk_session import FreshNormalSdkSession
from qq_nt_replica.primary_normal_sdk_transport import NormalSdkTransport
from qq_nt_replica.primary_signature_result import PrimarySignatureResult
from qq_nt_replica.primary_source_cold12 import (SourceCold12Encoder, SourceCold12Options,
    SourceCold12Reserve, SourceType1ReplyInputs, store_own_type1_peer)
from qq_nt_replica.primary_source_cold12_reply import decode_source_cold12_reply, decode_source_cold12_header
from qq_nt_replica.primary_sso_tea import tea_encrypt, tea_decrypt
from test_primary_source_cold12 import Inputs

L=Path('G:/Hackergame/.codex-workflow/reports/pmhq-analysis-20261010/replica-primary-sign-core-20261019/main96-independent-qr-resident-login-20261119')
COMMAND=b'trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey'
PUSH=b'trpc.msg.register_proxy.RegisterProxy.PushParams'
KEY=b'K'*16
UNKNOWN_EXTENSION=b'\x08\x01'*23+b'\0'


def word(x):return (x&0xffffffff).to_bytes(4,'big')
def string(x):return word(len(x)+4)+x
def reply(sequence,command=COMMAND,*,route=b'1234',extension=b'',status=0):
    head=word(sequence)+word(status)+string(b'')+string(command)+string(b'')+word(0)+string(extension)+word(7)
    plain=string(head)+string(b'MODEL SDK payload')
    cipher=tea_encrypt(plain,KEY,random_padding=bytes(10-((len(plain)+1)&7)))
    return string(word(12)+b'\x01\0'+string(route)+cipher)


class QrError(RuntimeError):
    code='QR_SSO_CORRELATION'


class Demux(unittest.TestCase):
    @contextmanager
    def fixture(self,mode='push',*,heartbeat=False,sink_failure=False):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); inputs=root/'inputs.json';inputs.write_text('{}')
            with patch.object(captures,'CAPTURE_ROOT',root):
                capture=captures.LoginCapture(root,login_root=L,inputs=inputs,parameters={})
            phase=FreshNormalSdkSession.__new__(FreshNormalSdkSession)
            phase._capture_lock=threading.RLock();phase._capture=capture
            clock=[0.0];events=[]
            def heartbeat_decode(frame,*,sequence):
                if frame!=word(8)+b'HB00':raise QrError()
            Q=SimpleNamespace(QrError=QrError,decode_startup_heartbeat=heartbeat_decode)
            W=SimpleNamespace(**runpy.run_path(str(L/'W/candidate.py'),init_globals={'_qr_api':Q}))
            resident=ModuleType('resident');resident.ResidentError=RuntimeError
            guard=SimpleNamespace(resolve=Mock(side_effect=AssertionError('DNS')),socket=Mock(side_effect=AssertionError('SOCKET')),stop=Mock())
            with patch.dict(sys.modules,{'resident':resident}):
                raw=resident_sdk_transport.resident_transport(W,Q,None,clock=lambda:clock[0],guard=guard,capture=capture)
            raw.exchanges=10
            raw._heartbeat_pending=heartbeat;raw._heartbeat_sequence=99
            class Socket:
                data=bytearray();sent=[];sequence=None
                def settimeout(self,value):events.append(('timeout',value))
                def sendall(self,frame):
                    self.sent.append(frame)
                    # Actual mode2 request layout produced by SourceCold12Encoder.
                    assert frame[8]==2
                    offset=9+int.from_bytes(frame[9:13],'big')+1
                    offset+=int.from_bytes(frame[offset:offset+4],'big')
                    plain=tea_decrypt(frame[offset:],bytes(16))
                    self.sequence=int.from_bytes(plain[4:8],'big')
                    packets=[]
                    if heartbeat:packets.append(word(8)+b'HB00')
                    if mode in ('push','endless'):
                        packets.append(reply(0x90000005,PUSH,extension=UNKNOWN_EXTENSION))
                    if mode=='wrong_route':packets.append(reply(self.sequence,route=b'other'))
                    elif mode=='truncated':packets.append(string(word(12)+b'\0\0'+string(b'1234')+word(5)+b'x'))
                    elif mode=='same_seq_wrong_command':packets.append(reply(self.sequence,b'MODEL.unknown'))
                    elif mode=='match_extension':packets.append(reply(self.sequence,extension=UNKNOWN_EXTENSION))
                    elif mode=='foreign':
                        packets.extend((reply(0x90000005,PUSH,extension=UNKNOWN_EXTENSION),
                            reply(0xD0000006,b'trpc.msg.register_proxy.RegisterProxy.InfoSyncPush'),
                            reply(self.sequence^1,b'MODEL.arbitrary',status=-77),
                            reply(self.sequence^1,COMMAND),reply(self.sequence)))
                    else:packets.append(reply(self.sequence))
                    self.data.extend(b''.join(packets))
                def recv(self,count):
                    self_outer.assertTrue(raw.inflight)
                    self_outer.assertEqual(raw.exchanges,11)
                    clock[0]+=.01
                    if mode=='endless' and not self.data:
                        self.data.extend(reply(0x90000005,PUSH,extension=UNKNOWN_EXTENSION))
                    result=bytes(self.data[:count]);del self.data[:count]
                    return result
                def close(self):pass
            self_outer=self
            socket=Socket();raw._socket=socket
            network=SimpleNamespace(deadline=.2 if mode=='endless' else 100,close_login=Mock())
            carrier=entry._ResidentSdkCarrier(network,capture)
            with patch.object(entry.time,'monotonic',side_effect=lambda:clock[0]):
                carrier.attach(raw);m,p=object(),object();carrier.accept(m,p);carrier.login_view.close()
                carrier.login_complete();carrier.bind(m,p,network.deadline);carrier.start()
                transport=NormalSdkTransport.__new__(NormalSdkTransport)
                transport._idle=lambda:None;transport._closed=transport._stepping=False
                snapshot=SimpleNamespace(command=COMMAND,body=b'MODEL request',sdk_sequence=2**40+1)
                snapshot.validate=lambda owner:snapshot
                item=SimpleNamespace(snapshot=snapshot,started=False,completion_attempted=False)
                transport._queue=deque([item]);transport._lock=threading.RLock()
                transport._encoder=SourceCold12Encoder(Inputs(),routing_number=0,own_inputs=False)
                transport._options=SourceCold12Options(123,b'',b'MODEL',SourceCold12Reserve(None,None,False,(),101,b''))
                complete=Mock(return_value='dispatched')
                transport._owner=SimpleNamespace(sign_result=Mock(return_value=PrimarySignatureResult(b'S',b'E',b'T')),
                                                drain=Mock(),complete_request=complete)
                transport._carrier=carrier
                peer=store_own_type1_peer(b'TGT',b'D2',KEY,lookup_key=b'1234')
                reply_inputs=SourceType1ReplyInputs(b'1234',peer)
                original_events=capture._events
                if sink_failure:
                    original_record=capture.record
                    def fail_record(label,**values):
                        if label=='fresh_normal.unmatched_frame':
                            class FailedFlush:
                                def write(self,value):return original_events.write(value)
                                def flush(self):raise OSError('MODEL disk flush failure')
                                def close(self):return original_events.close()
                            capture._events=FailedFlush()
                        return original_record(label,**values)
                    capture.record=fail_record
                try:
                    yield SimpleNamespace(call=lambda:transport.step_once(type1_reply=reply_inputs,on_unmatched=phase._preserve_unmatched),
                        raw=raw,socket=socket,complete=complete,capture=capture,clock=clock,carrier=carrier,item=item,
                        inputs=reply_inputs,transport=transport)
                finally:
                    carrier.finish();capture.close()

    def test_mode2_push_high_sequence_then_match(self):
        import qq_nt_replica.primary_normal_sdk_transport as normal
        with self.fixture() as f,patch.object(normal,'decode_source_cold12_reply',wraps=decode_source_cold12_reply) as full:
            self.assertEqual(f.call(),'dispatched')
            self.assertEqual(len(f.socket.sent),1);self.assertEqual(f.raw.exchanges,11)
            self.assertFalse(f.raw.inflight);self.assertTrue(f.complete.call_args.kwargs['success'])
            full.assert_called_once()
            rows=[json.loads(x) for x in (f.capture.path/'events.jsonl').read_text().splitlines()]
            saved=next(r for r in rows if r['label']=='fresh_normal.unmatched_frame')
            values=captures.decode_value(saved['values'],f.capture.path)
            self.assertEqual(values['wire_sequence'],0x90000005)
            self.assertEqual(values['disposition'],'pending_unhandled');self.assertEqual(values['ack_status'],'unknown')
            self.assertEqual(decode_source_cold12_header(values['frame'],type1=f.inputs).extension,UNKNOWN_EXTENSION)

    def test_invalid_unknown_and_full_decoder_failure_never_succeed(self):
        for mode in ('wrong_route','truncated','same_seq_wrong_command','match_extension'):
            with self.subTest(mode=mode),self.fixture(mode) as f:
                with self.assertRaises(Exception):f.call()
                self.assertEqual(len(f.socket.sent),1);self.assertEqual(f.raw.exchanges,11)
                self.assertFalse(f.raw.inflight)
                self.assertEqual(f.complete.call_count,1)
                self.assertEqual(f.complete.call_args.kwargs['success'],0)
                labels=[json.loads(x)['label'] for x in (f.capture.path/'events.jsonl').read_text().splitlines()]
                self.assertEqual(labels.count('fresh_normal.unmatched_frame'),int(mode!='match_extension'))

    def test_different_sequences_preserved_until_real_match(self):
        import qq_nt_replica.primary_normal_sdk_transport as normal
        with self.fixture('foreign') as f,patch.object(normal,'decode_source_cold12_reply',wraps=decode_source_cold12_reply) as full:
            self.assertEqual(f.call(),'dispatched')
            full.assert_called_once()
            self.assertEqual(len(f.socket.sent),1);self.assertEqual(f.raw.exchanges,11)
            self.assertFalse(f.raw.inflight)
            saved=[json.loads(x) for x in (f.capture.path/'events.jsonl').read_text().splitlines()
                   if json.loads(x)['label']=='fresh_normal.unmatched_frame']
            self.assertEqual(len(saved),4)
            views=[]
            for row in saved:
                values=captures.decode_value(row['values'],f.capture.path)
                self.assertEqual(values['disposition'],'pending_unhandled')
                self.assertEqual(values['ack_status'],'unknown')
                view=decode_source_cold12_header(values['frame'],type1=f.inputs)
                self.assertNotEqual(view.wire_sequence,f.socket.sequence)
                views.append(view)
            self.assertEqual([v.command for v in views],[PUSH,b'trpc.msg.register_proxy.RegisterProxy.InfoSyncPush',b'MODEL.arbitrary',COMMAND])
            self.assertEqual(views[2].status,-77)
            self.assertEqual(f.complete.call_count,1)
            self.assertEqual(f.complete.call_args.kwargs['success'],1)

    def test_sink_failure_does_not_continue(self):
        with self.fixture(sink_failure=True) as f:
            with self.assertRaises(Exception):f.call()
            self.assertEqual(f.raw.status()['frames_received'],1)
            self.assertTrue(f.socket.data)
            self.assertEqual(f.complete.call_args.kwargs['success'],0)

    def test_heartbeat_push_reply_and_original_deadline(self):
        with self.fixture(heartbeat=True) as f:
            self.assertEqual(f.call(),'dispatched')
            self.assertFalse(f.raw._heartbeat_pending)
            self.assertEqual(f.raw.status()['frames_received'],3)
            self.assertEqual(len(f.socket.sent),1);self.assertEqual(f.raw.exchanges,11)
        with self.fixture('endless') as f:
            # Remove the one matching response, leaving an endless push stream.
            original_send=f.socket.sendall
            def send(frame):
                original_send(frame)
                size=int.from_bytes(f.socket.data[:4],'big');del f.socket.data[size:]
            f.socket.sendall=send
            with self.assertRaises(Exception):f.call()
            self.assertGreaterEqual(f.clock[0],.2)
            self.assertEqual(f.carrier.deadline,.2)
            self.assertEqual(f.complete.call_args.kwargs['success'],0)
            self.assertEqual(len(f.socket.sent),1);self.assertEqual(f.raw.exchanges,11)
            self.assertFalse(f.raw.inflight)


class CaptureReceipt(unittest.TestCase):
    def test_two_writers_and_close_share_one_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);inputs=root/'inputs.json';inputs.write_text('{}')
            with patch.object(captures,'CAPTURE_ROOT',root):
                c=captures.LoginCapture(root,login_root=L,inputs=inputs,parameters={})
            barrier=threading.Barrier(3);ready=threading.Barrier(3);receipts=[];lock=threading.Lock()
            def writer():
                first=c.record('MODEL.concurrent',frame=b'MODEL')
                with lock:receipts.append(first)
                ready.wait()
                barrier.wait()
                for i in range(50):
                    receipt=c.record('MODEL.concurrent',frame=b'MODEL')
                    with lock:receipts.append(receipt)
            threads=[threading.Thread(target=writer) for _ in range(2)]
            for t in threads:t.start()
            ready.wait()
            barrier.wait()
            # The same lock makes close serialize with either writing thread.
            c.close()
            for t in threads:t.join(5);self.assertFalse(t.is_alive())
            rows=[json.loads(x) for x in (c.path/'events.jsonl').read_text().splitlines()]
            successful=[r for r in receipts if r is not None]
            self.assertGreaterEqual(len(successful),2)
            self.assertEqual(sorted(r['event_index'] for r in successful),list(range(1,len(rows)+1)))
            self.assertEqual(len({r['index'] for r in rows}),len(rows))
            self.assertIsNone(c.record('after.close'))

    def test_flush_failure_returns_no_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);inputs=root/'inputs.json';inputs.write_text('{}')
            with patch.object(captures,'CAPTURE_ROOT',root):
                c=captures.LoginCapture(root,login_root=L,inputs=inputs,parameters={})
            actual=c._events;c._events=Mock();c._events.flush.side_effect=OSError('MODEL disk failure')
            self.assertIsNone(c.record('failure',frame=b'MODEL'))
            self.assertFalse(c.available)
            c._events=actual;c.close()
