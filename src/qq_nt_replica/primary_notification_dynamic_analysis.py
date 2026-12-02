"""1D2CE60/1D2D770 source; unknown nonzero native callback is never invoked."""
from dataclasses import dataclass
from .errors import InputError
from .primary_vm import PrimarySemanticUnavailable
from .primary_logger import _String,_cstring,log
from .primary_worker_consumer import _invoke,_append
from .primary_worker_response import _frame
from .primary_notification_process_handles import _cleanup_scope

_CELL=0x677E2C8
_PATTERNS=(b'liteloader',b'llone',b'lltwo',b'napcat',b'llrobot',b'qqbot',b'llbot')


def install_image(memory,base):
    # Fixed52230 .data virtual tail [677E2C8,677E2D0), with no overlapping DIR64 relocation.
    from .primary_signer import PrimarySigner,_SOURCE
    import sys
    caller=sys._getframe(1)
    signer=caller.f_locals.get('self')
    if (_SOURCE!='63112ab9161e127f5f7e17998a7196e143808923fb54cbbf7b4e21426187a5f0' or
            caller.f_code is not PrimarySigner._initialize_image.__code__ or type(signer) is not PrimarySigner or
            signer.memory is not memory or signer.image_base!=base):
        raise InputError('dynamic fresh cell requires original fixed52230 image installer')
    address=base+_CELL
    if any(r.address<address+8 and address<r.address+len(r.data) for r in memory._region_snapshot()):
        raise InputError('dynamic callback fresh cell overlaps an existing region')
    memory.map(address,bytearray(8),name='fixed52230 callback .data virtual zero tail',initialized=True)


@dataclass(frozen=True)
class DynamicCallbackRequest:
    target: int
    buffer: int
    preimage: bytes


@dataclass(frozen=True)
class DynamicCallbackResult:
    afterbytes: bytes


def _setting(runtime,bit):
    # The physical nonzero callback path remains unqualified and cannot reach this MODEL path.
    _invoke(runtime,0x1BF75A0,1,bit,1,0)
    _invoke(runtime,0x1BF8090,1,bit,1,0)


def analyze(runtime,out):
    _require_source(runtime)
    memory=runtime.memory
    target=memory.load(runtime.image_base+_CELL,8)
    if not target:
        _String.construct(runtime,b'').write_to(out)
        return out
    if runtime.primary_backend!='reference':
        raise PrimarySemanticUnavailable('dynamic callback target has no qualified native registration binding')
    observer=getattr(runtime,'notification_dynamic_analysis_observations',None)
    if observer is None:raise PrimarySemanticUnavailable('dynamic callback raw memory observations are missing')
    frame,_=_frame(runtime,0x10002,'1D2D770.callback_buffer')
    with _cleanup_scope() as cleanup:
        cleanup.callback(memory.unmap,frame)
        memory.write(frame,bytes(0x10002),source='1D2D770.zero_callback_buffer')
        request=DynamicCallbackRequest(target,frame,memory.read(frame,0x10002))
        result=observer.callback(runtime,request)
        if type(result) is not DynamicCallbackResult or type(result.afterbytes) is not bytes or len(result.afterbytes)!=0x10002:
            raise InputError('dynamic callback must return its complete raw buffer')
        memory.write(frame,result.afterbytes,source='dynamic_callback.raw_afterbytes')
        count=memory.load(frame,2)
        if count>=31:_setting(runtime,18)
        aggregate=_String.construct(runtime,b'[')
        aggregate_cleanup=cleanup.enter_context(_cleanup_scope())
        aggregate_cleanup.callback(aggregate.destroy)
        for index in range(count):
            pointer=frame+2+index*256
            if pointer>=frame+0x10002:raise PrimarySemanticUnavailable('callback count exceeds covered record storage')
            raw=_cstring(runtime,pointer)
            with _cleanup_scope() as record_cleanup:
                original=_String.construct(runtime,raw)
                record_cleanup.callback(original.destroy)
                analysis=original.clone()
                record_cleanup.callback(analysis.destroy)
                from .primary_notification_vectors import _lower_string
                _lower_string(runtime,analysis)
                if any(pattern in analysis.value() for pattern in _PATTERNS):_setting(runtime,16)
                if index:_append(aggregate,b',')
                _append(aggregate,b'"'+original.value()+b'"')
        _append(aggregate,b']')
        value=aggregate.value()
        pointer=aggregate.get(16,8) if aggregate.get(0,1)&1 else None
        if pointer:
            for index,byte in enumerate(value):
                if byte==124:memory.store(pointer+index,45,1,source='1D2D770.pipe_to_dash')
        else:
            aggregate.set(1,value.replace(b'|',b'-')+bytes(1))
        aggregate.write_to(out)
        aggregate_cleanup.pop_all()
        return out


def report(runtime):
    _require_source(runtime)
    log(runtime,b'R:\\devops\\workspace\\p-824b74756ad64e12838601ccde6ecefb\\platforms\\NT\\CheckNTIntegrity\\nt_js_detect.cpp',0x10,b'rjs',b'[FGESDK]',1)
    if not runtime.memory.load(runtime.image_base+_CELL,8):return
    raise PrimarySemanticUnavailable('nonzero dynamic callback registration and report metadata are not qualified')


def invoke(runtime,rva,values):
    if rva==0x1D2CE60 and not values:return report(runtime)
    if rva==0x1D2D770 and len(values)==1:return analyze(runtime,values[0])
    raise InputError('dynamic source argument count mismatch')


def _require_source(runtime):
    if runtime.primary_backend=='direct':
        from .primary_device_notification_worker import _first_prefix
        import sys
        scope=runtime.__dict__.get('_primary_direct_scope');frame=sys._getframe(1)
        while frame is not None and frame.f_code is not _first_prefix.__code__:frame=frame.f_back
        if scope is None or not scope._valid_notification() or frame is None or frame.f_locals.get('runtime') is not runtime:
            raise PrimarySemanticUnavailable('dynamic report requires original current notification source')
