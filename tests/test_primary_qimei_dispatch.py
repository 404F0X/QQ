import base64,json,unittest
from types import SimpleNamespace as NS
from qq_nt_replica.primary_qimei_dispatch import QimeiSourceDispatch,QimeiDispatchState,QimeiCarrierPort,CarrierOutcome
from qq_nt_replica.primary_qimei_request_pipeline import QimeiRequestPipeline
from qq_nt_replica.primary_qimei_kind2_request import QimeiKind2Request
from qq_nt_replica.primary_qimei_request_state import QimeiModuleRequestState
from qq_nt_replica.primary_qimei_cache import _cbc
from qq_nt_replica.primary_qimei_request import QimeiRequestBoundary
class Carrier(QimeiCarrierPort):
    def __init__(self,fn):self.fn=fn
    def perform(self,request):return self.fn(request)
class Dispatch(unittest.TestCase):
    def fixture(self,state=None):
        events=[];requests=[]
        def produce(owner,kind,seq):events.append(('material',owner,kind,seq));return NS(serialize=lambda:b'header')
        def envelope(header,payload,**kw):events.append(('envelope',header,payload));return b'envelope'
        def transport(value,**kw):
            events.append(('transport',value,kw));n=len(requests)+1
            req=NS(body=b'body'+bytes([n]),key=bytes([n])*16,iv=bytes([9])*16);requests.append(req);return req
        d=QimeiSourceDispatch(QimeiDispatchState(0) if state is None else state,NS(produce=produce),envelope=NS(encode=envelope),configuration=object(),transport=NS(encode=transport),carrier=None,sign_enabled=False)
        return d,events,requests
    def reply(self,req,body=b'\x10\x01'):
        padding=16-len(body)%16;cipher=_cbc(body+bytes([padding])*padding,req.key,req.iv,decrypt=False)
        return json.dumps({'code':'0','data':base64.b64encode(cipher).decode()}).encode()
    def request(self,d):
        ticks=iter([0,1,2])
        return QimeiKind2Request(b'owner',NS(populate=lambda owner,state:state.set_u32(1,7)),convert_ansi=lambda b:b,allocate_slots=lambda n:True,dispatch=d,module_state=QimeiModuleRequestState(0),clock_milliseconds=lambda:next(ticks),allocate_response=lambda *a:True)
    def test_provenance_actual_carrier_and_secondary_failure(self):
        d,events,requests=self.fixture(); seen=[]; calls=[]
        original_encode=d.transport.encode
        d.material_producer.produce=lambda *a,**kw:NS(serialize=lambda:b'header')
        d.transport.encode=lambda *a,**kw:original_encode(*a,**{k:v for k,v in kw.items() if k!='io'})
        carrier=Carrier(lambda http:(calls.append(http),CarrierOutcome(b'',503))[1])
        io=NS(carrier=carrier,provenance=lambda e,p:seen.append((e,p)))
        completed=[]
        d.dispatch(b'o',1,b'p',lambda *a:completed.append(a),None,io=io)
        self.assertEqual(len(calls),1)
        self.assertEqual([e for e,p in seen],['carrier-call','carrier-return','transport-decoded'])
        self.assertEqual(seen[0][1]['body'],calls[0].body)
        self.assertEqual(seen[1][1]['http_status_observation'],'NOT_OBSERVED')
        self.assertEqual(completed[0][:3],(b'',8,503))
        failure=RuntimeError('carrier failure')
        def fail(request):raise failure
        carrier.fn=fail
        error_payloads=[]
        def observe(event,payload):
            if event=='carrier-error':
                error_payloads.append(payload)
                raise ValueError('sink failure')
        io.provenance=observe
        with self.assertRaises(RuntimeError) as raised:
            d.dispatch(b'o',1,b'p',lambda *a:None,None,io=io)
        self.assertIs(raised.exception,failure)
        self.assertIs(error_payloads[0]['exception'],failure)
        self.assertEqual(error_payloads[0]['exception_type'],'RuntimeError')
        self.assertIn('sink failure',failure.__notes__[0])

    def test_io_borrowed_sink_close_and_store_snapshots(self):
        import threading
        from qq_nt_replica.primary_windows_qimei_module_io import WindowsQimeiModuleIO
        io=object.__new__(WindowsQimeiModuleIO); runtime=object(); epoch=object()
        io.factory=NS(runtime=runtime,epoch=epoch,current_epoch=lambda r:epoch,
                      permit=lambda r,e:True,provenance_observer=None)
        io.thread=threading.get_native_id();io.closed=False;io.resources=[];io.appid=b'owner'
        io.provenance('unused',{})
        captured=[];io.factory.provenance_observer=lambda e,p:captured.append((e,p))
        value=bytearray(b'old');store=NS(name='main',read_path=lambda:b'logical',get=lambda i:value)
        io.cold_observe('update',store,NS(id=1));value[:]=b'new'
        self.assertEqual(captured[0][1]['record1'],b'old')
        io.close()
        with self.assertRaises(QimeiRequestBoundary):io.provenance('late',{})
        self.assertEqual(len(captured),1)

    def test_provenance_nonempty_decode_failure_and_sink_failure(self):
        d,events,requests=self.fixture();calls=[];seen=[]
        original=d.transport.encode
        d.material_producer.produce=lambda *a,**kw:NS(serialize=lambda:b'header')
        d.transport.encode=lambda *a,**kw:original(*a,**{k:v for k,v in kw.items() if k!='io'})
        carrier=Carrier(lambda request:(calls.append(request),CarrierOutcome(b'invalid',599))[1])
        io=NS(carrier=carrier,provenance=lambda e,p:seen.append((e,p)))
        completed=[]
        d.dispatch(b'o',1,b'p',lambda *a:completed.append(a),None,io=io)
        self.assertEqual(len(calls),1)
        self.assertNotEqual(completed[0][1],0)
        self.assertEqual(seen[1][1]['body'],b'invalid')
        self.assertEqual(seen[1][1]['completion_status_origin'],'BODY_NONEMPTY_ADAPTER')
        failure=ValueError('observer failed')
        def sink(event,payload):raise failure
        io.provenance=sink
        with self.assertRaises(ValueError) as raised:
            d.dispatch(b'o',1,b'p',lambda *a:None,None,io=io)
        self.assertIs(raised.exception,failure)
        self.assertEqual(len(calls),1)

    def test_persist_original_previous_read_and_snapshots(self):
        import threading
        from unittest.mock import patch
        from qq_nt_replica.primary_windows_qimei_module_io import WindowsQimeiModuleIO
        from qq_nt_replica.primary_qimei_cache import PayloadDecodeResult
        io=object.__new__(WindowsQimeiModuleIO);epoch=object();seen=[];reads=[]
        raw=bytearray(b'ciphertext')
        physical=NS(read_bytes=lambda:(reads.append(True),bytes(raw))[1])
        io.factory=NS(runtime=object(),epoch=epoch,current_epoch=lambda r:epoch,
            permit=lambda r,e:True,provenance_observer=lambda e,p:seen.append((e,p)),
            cache_codec=NS(decode_payload=lambda *a,**kw:'decoded'),
            context_producer=NS(produce=lambda o:'context'))
        io.thread=threading.get_native_id();io.closed=False;io.appid=b'o';io.context_observations=object()
        store=NS(name='identity1',read_path=lambda:b'logical',get=lambda i:b'record1')
        writer=object();io._writer=lambda s:(writer,NS(_main=lambda p:physical))
        def persist(s,w,previous):
            self.assertIs(s,store);self.assertIs(w,writer)
            self.assertEqual(previous(b'logical'),'decoded');return 0
        with patch('qq_nt_replica.primary_windows_qimei_module_io.persist_store',persist):
            self.assertTrue(io.persist(store))
        raw[:]=b'changed'
        self.assertEqual(len(reads),1)
        previous=next(p for e,p in seen if e=='persist-previous')
        self.assertEqual(previous['ciphertext'],b'ciphertext')
        self.assertFalse(previous['missing'])
        self.assertEqual(seen[-1][1]['status'],0)

    def test_cached_route_has_no_cold_and_preserves_primary_error(self):
        from qq_nt_replica.primary_qimei_module_backend import OwnQimeiModuleBackend
        seen=[];selector=object();deps={'codec':object(),'context_producer':object()}
        settings=object();startup=NS(main=NS(get=lambda i:b'cached'))
        io=NS(startup=startup,settings=settings,selector=selector,settings_dependencies=deps,
              provenance=lambda e,p:seen.append((e,p)),close=lambda:None)
        backend=NS(worker_io_factory=lambda a:io,_check=lambda:None,startup=startup,
            creator_io=NS(selector=selector,settings_dependencies=deps),io_debt=[],
            ipc=NS(publish=lambda *a:'published'))
        app=NS(settings=settings,appid=b'o')
        self.assertEqual(OwnQimeiModuleBackend._run(backend,app,'6A923'),'published')
        self.assertEqual([e for e,p in seen],['material-route'])
        self.assertEqual(seen[0][1]['route'],'main-cached-ipc')
        primary=ValueError('sink')
        def fail(*a):raise primary
        def cleanup():raise RuntimeError('close')
        io.provenance=fail;io.close=cleanup
        with self.assertRaises(ValueError) as caught:
            OwnQimeiModuleBackend._run(backend,app,'6A923')
        self.assertIs(caught.exception,primary)
        self.assertIn('close',primary.__notes__[0])

    def test_persist_actual_merge_missing_and_default_none(self):
        import threading
        from qq_nt_replica.primary_windows_qimei_module_io import WindowsQimeiModuleIO
        from qq_nt_replica.primary_qimei_records import Store,Record
        from qq_nt_replica.primary_qimei_cache import PayloadDecodeResult
        for missing in (False,True):
            outputs=[]
            for observed in (False,True):
                reads=[];writes=[];seen=[];epoch=object()
                def read():
                    reads.append(1)
                    if missing:raise FileNotFoundError()
                    return b'old-cipher'
                store=Store('identity1',1,b'logical',[Record(1,32,b'new')])
                io=object.__new__(WindowsQimeiModuleIO)
                io.thread=threading.get_native_id();io.closed=False;io.appid=b'o'
                io.context_observations=object()
                plain=b'{"0":"old"}'
                io.factory=NS(runtime=object(),epoch=epoch,current_epoch=lambda r:epoch,
                    permit=lambda r,e:True,provenance_observer=(lambda e,p:seen.append((e,p))) if observed else None,
                    cache_codec=NS(decode_payload=lambda *a,**kw:PayloadDecodeResult('accepted-payload',0,True,len(plain),plain)),
                    context_producer=NS(produce=lambda o:'context'))
                io._writer=lambda s:(lambda p,b:(writes.append((p,b)),0)[1],NS(_main=lambda p:NS(read_bytes=read)))
                if not observed:
                    store.get=lambda i:(_ for _ in ()).throw(AssertionError('trace-only get'))
                self.assertTrue(io.persist(store))
                self.assertEqual(len(reads),1)
                outputs.append(writes)
            self.assertEqual(outputs[0],outputs[1])
            self.assertEqual(outputs[0][0][1],b'{"1":"new"}' if missing else b'{"0":"old","1":"new"}')

    def test_persist_status_failure_preserves_business_error_when_observer_fails(self):
        import threading
        from unittest.mock import patch
        from qq_nt_replica.primary_windows_qimei_module_io import WindowsQimeiModuleIO
        for status in (7,None):
            io=object.__new__(WindowsQimeiModuleIO);epoch=object();created=[]
            io.thread=threading.get_native_id();io.closed=False;io.appid=b'o'
            def observe(event,payload):
                if event=='persist-return':raise ValueError('observer failed')
            io.factory=NS(runtime=object(),epoch=epoch,current_epoch=lambda r:epoch,
                permit=lambda r,e:True,provenance_observer=observe)
            store=NS(name='identity1',read_path=lambda:b'logical',get=lambda i:b'value')
            io._writer=lambda s:(object(),NS(_main=lambda p:'physical'))
            def boundary(message):
                error=QimeiRequestBoundary(message);created.append(error);return error
            with patch('qq_nt_replica.primary_windows_qimei_module_io.persist_store',return_value=status), patch('qq_nt_replica.primary_windows_qimei_module_io.QimeiRequestBoundary',side_effect=boundary):
                with self.assertRaises(QimeiRequestBoundary) as caught:io.persist(store)
            self.assertIs(caught.exception,created[0])
            self.assertEqual(str(caught.exception),'Store persistence failed with status '+str(status))
            self.assertIn('observer failed',caught.exception.__notes__[0])

    def test_actual_run_encode_projection_completion(self):
        d,e,reqs=self.fixture();d.carrier=Carrier(lambda http:CarrierOutcome(self.reply(reqs[-1]),999))
        r=self.request(d);self.assertTrue(r.run());self.assertEqual(r.module_state.read_mask(),4)
        self.assertEqual(e[0],('material',b'owner',2,0));self.assertEqual(e[1],('envelope',b'header',b'\x08\x07'))
        kw=e[2][2];self.assertEqual((kw['mode'],kw['long_names'],kw['extra'].values),(1,False,{b'app_key':b'owner'}));self.assertEqual(d.state.pending,{})
    def test_shared_counter_wrap_nested_request_owned_key_context(self):
        state=QimeiDispatchState(0xFFFFFFFFFFFFFFFF);d,e,reqs=self.fixture(state);seen=[]
        def perform(http):
            current=reqs[-1]
            if len(reqs)==1:
                self.assertEqual(len(state.pending),1)
                d.dispatch(b'inner',2,b'inner',lambda *a:seen.append(a),'inner-context')
            return CarrierOutcome(self.reply(current),500)
        d.carrier=Carrier(perform)
        d.dispatch(b'outer',2,b'outer',lambda *a:seen.append(a),'outer-context')
        self.assertEqual([x[3] for x in e if x[0]=='material'],[-1,0]);self.assertEqual(state.sequence,1)
        self.assertEqual([x[-1] for x in seen],['inner-context','outer-context']);self.assertTrue(all(x[:4]==(b'\x10\x01',0,200,0) for x in seen));self.assertEqual(state.pending,{})
    def test_empty_raw_status_errors_and_missing_backend(self):
        d,e,reqs=self.fixture()
        with self.assertRaises(QimeiRequestBoundary):self.request(d).run()
        self.assertEqual(e,[]);self.assertEqual(d.state.sequence,0)
        seen=[];d.carrier=Carrier(lambda http:CarrierOutcome(b'',503));d.dispatch(b'o',2,b'p',lambda *a:seen.append(a),None)
        self.assertEqual(seen,[(b'',8,503,0,None)])
        error=RuntimeError('controlled carrier')
        def fail(http):raise error
        d.carrier=Carrier(fail)
        with self.assertRaises(RuntimeError) as raised:d.dispatch(b'o',2,b'p',lambda *a:None,None)
        self.assertIs(raised.exception,error);self.assertEqual(len(d.state.pending),1)
    def test_generic_prepare_compatibility_controlled_existing_method(self):
        d,e,reqs=self.fixture();producer=NS(owner=b'o',populate=lambda:NS(encode=lambda **kw:b'generic51'))
        fixture=NS(request_producer=producer,material_producer=d.material_producer,envelope=d.envelope,configuration=d.configuration,transport=d.transport,sign_enabled=False,convert_ansi=lambda b:b)
        got=QimeiRequestPipeline.prepare(fixture,b'o',4,-1)
        self.assertEqual(e[0],('material',b'o',4,0xFFFFFFFF));self.assertEqual(e[1],('envelope',b'header',b'generic51'));self.assertEqual(e[2][2]['mode'],2);self.assertEqual(got.sequence,0xFFFFFFFF)

        from qq_nt_replica.primary_qimei_extras import QimeiRequestExtras
        extra=QimeiRequestExtras({b'x':b'old'})
        def populate():
            extra.values[b'x']=b'changed'
            return NS(encode=lambda **kw:b'generic51')
        producer.populate=populate
        QimeiRequestPipeline.prepare(fixture,b'o',4,1,extra=extra)
        self.assertEqual(e[-1][2]['extra'].values,{b'x':b'old'})
