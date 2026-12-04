import ctypes
from types import SimpleNamespace
import pytest
from qq_nt_replica.primary_windows_notification_mandatory import WindowsNotificationMandatoryService
from qq_nt_replica.primary_notification_mandatory_maps import initialize
from qq_nt_replica.primary_device_integrity import _api, _loaded, _IMPORTS

class Done(Exception): pass

class Model:
    def __init__(self, close=1): self.calls=[]; self.close=close
    def call(self, name, *args):
        self.calls.append(name)
        if name == 'GetModuleHandleA': return 0x100000
        if name == 'GetModuleFileNameA': args[1].value=b'model'; return 5
        if name == 'CreateFileA': return 17
        if name == 'CloseHandle':
            if isinstance(self.close, Exception): raise self.close
            return self.close
        return 0
    def read_loaded(self, address, size): return bytes(size)

def run(scenario, sink=None, backend=None):
    runtime=SimpleNamespace(_main_generation=1, primary_backend='model', image_base=0, events=[])
    runtime.worker_imports={name: index+1 for index,name in enumerate(_IMPORTS)}
    owner=SimpleNamespace(runtime=runtime, valid=lambda: True)
    runtime._primary_direct_scope=SimpleNamespace(notification_owner=owner)
    observer=SimpleNamespace(_session=1,_binding=1,_closed=False,_runtime=runtime)
    view=SimpleNamespace(check=lambda runtime: None, close=lambda: None)
    service=WindowsNotificationMandatoryService(observer,owner,view,backend or Model(),capture_sink=sink)
    runtime.device_integrity_observations=service
    class Memory:
        entered=False
        def load(self, address, size):
            for base, raw in ((0x300,b'QQNT.dll\0'),(0x400,b'model\0')):
                if base <= address < base+len(raw): return raw[address-base]
            return runtime.worker_imports[next(name for name,rva in _IMPORTS.items() if rva==address)]
        def write(self, *args, **kwargs):
            if self.entered: return
            self.entered=True
            scenario(runtime,service)
            raise Done()
    runtime.memory=Memory()
    try: initialize(runtime,0x100)
    except BaseException as error: return service,error
    raise AssertionError('producer must terminate')

def opened(runtime):
    _api(runtime,'GetModuleHandleA',(0x300,))
    _api(runtime,'GetModuleFileNameA',(0x100000,0x200,260),((0x200,260),))
    _api(runtime,'CreateFileA',(0x400,0x80000000,1,0,3,0x80,0))

def test_large_scan_and_loaded_boundary():
    def scenario(r,s):
        _api(r,'GetModuleHandleA',(0x300,))
        s.read_count=(1<<20)
        for index in range(65758):
            _api(r,'IsBadReadPtr',(0x100000,1000))
            _loaded(r,0x100000,1000)
            _api(r,'IsBadReadPtr',(0x100000,1000))
    s,error=run(scenario)
    assert isinstance(error,Done)
    assert s.total_api_calls==131517 and s.total_loaded_reads==65758
    assert len(s.records)==8192
    assert s.diagnostics['capture_status']=='not_full'
    assert s.diagnostics['dropped_count']==131517+65758-8192

@pytest.mark.parametrize('fail_at',[3,4])
def test_capture_failure_after_create_or_close(fail_at):
    first=RuntimeError('sink failure')
    def sink(event):
        assert type(event['arguments']) is tuple
        if event['seq']==fail_at: raise first
    def scenario(r,s):
        opened(r)
        _api(r,'CloseHandle',(17,))
    backend=Model();s,error=run(scenario,sink,backend)
    assert error is first and not s.files
    assert backend.calls.count('CloseHandle')==1
    assert s.capture_failure_seq==fail_at
    assert s.diagnostics['capture_status']=='failed'

@pytest.mark.parametrize('close',[0,RuntimeError('close unknown'),1<<32])
def test_cleanup_failure_preserves_primary_and_handle(close):
    # The output write callback enters its scenario only once.
    def scenario(r,s):
        _api(r,'GetModuleHandleA',(0x300,))
        s.files[17]=s.stack[-1]['claim']
        raise Done('business')
    backend=Model(close);s,error=run(scenario,backend=backend)
    assert isinstance(error,Done) and 17 in s.files
    assert error.mandatory_cleanup_failure is not None
    assert backend.calls.count('CloseHandle')==1

def test_full_capture_and_foreign_call_rejected():
    events=[]
    def scenario(r,s):
        with pytest.raises(Exception): s.take(r,'GetModuleHandleA',(0x300,))
        _api(r,'GetModuleHandleA',(0x300,))
        with pytest.raises(Exception): _loaded(r,0x100000+0x10000000,1)
        with pytest.raises(Exception): _loaded(r,0x100000,1001)
    s,error=run(scenario,events.append)
    assert isinstance(error,Done) and s.diagnostics['capture_status']=='full'
    assert len(events)==1
    with pytest.raises(TypeError): events[0]['seq']=2

@pytest.mark.parametrize('mode',['raise','width','short','loaded_raise','close_zero'])
def test_failed_attempts_are_captured(mode):
    original=RuntimeError('MODEL backend failure')
    class Failing(Model):
        def call(self,name,*args):
            if name=='GetModuleHandleA' and mode=='raise': raise original
            if name=='GetModuleHandleA' and mode=='width': return 1<<64
            return super().call(name,*args)
        def read_loaded(self,address,size):
            if mode=='loaded_raise': raise original
            return b''
    events=[]
    def scenario(r,s):
        if mode=='close_zero':
            opened(r)
            raise Done('primary')
        _api(r,'GetModuleHandleA',(0x300,))
        if mode in ('short','loaded_raise'): _loaded(r,0x100000,4)
    s,error=run(scenario,events.append,Failing(close=0))
    assert s.diagnostics['capture_status']=='full'
    assert s.diagnostics['business_status']=='failed'
    event=events[-1]
    assert event['business_status']=='failed' and event['error_type']
    if mode in ('raise','loaded_raise'): assert error is original
    if mode in ('short','loaded_raise'):
        assert s.total_loaded_reads==1 and s.failed_loaded_reads==1
        assert event['data']==(b'' if mode=='short' else None)
    else:
        assert s.failed_api_calls==1
    if mode=='close_zero':
        assert event['result']==0 and 17 in s.files
        assert isinstance(error,Done)

def test_backend_error_remains_primary_when_sink_fails():
    primary=RuntimeError('backend'); secondary=RuntimeError('capture')
    class Failing(Model):
        def call(self,*args): raise primary
    def sink(event): raise secondary
    def scenario(r,s): _api(r,'GetModuleHandleA',(0x300,))
    s,error=run(scenario,sink,Failing())
    assert error is primary and error.mandatory_capture_failure is secondary
    assert s.total_api_calls==1 and s.failed_api_calls==1
    assert s.diagnostics['capture_status']=='failed'

def test_released_summary_is_bounded_and_not_double_counted():
    from qq_nt_replica.primary_windows_notification_environment import WindowsNotificationEnvironmentObservations
    environment=WindowsNotificationEnvironmentObservations()
    for index in range(20):
        def scenario(r,s): _api(r,'GetModuleHandleA',(0x300,))
        service,error=run(scenario)
        assert isinstance(error,Done)
        environment._mandatory_delegates.add(service)
        assert environment.diagnostics['mandatory_capture']['total_api_calls']==index+1
        environment.release_notification_mandatory(service)
        summary=environment.diagnostics['mandatory_capture']
        assert summary['total_api_calls']==index+1
        assert summary['retained_count']==0 and summary['dropped_count']==index+1
        assert summary['released_count']==index+1 and summary['capture_status']=='not_full'
        assert not environment._mandatory_delegates
        assert len(environment._mandatory_released)==9
        with pytest.raises(Exception): environment.release_notification_mandatory(service)
