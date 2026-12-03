"""Source-bounded upper allocator with independent CUSTOM guest storage.

These are exact fresh PE fields, not a warm-state default or empty hook table.
"""
import sys
import threading
from dataclasses import dataclass
from .errors import InputError
from .primary_vm import PrimarySemanticUnavailable

_SOURCE='63112ab9161e127f5f7e17998a7196e143808923fb54cbbf7b4e21426187a5f0'
_INITIAL_HOOKS=((0x6181C60,0x1B3AE0E),(0x6181CA8,0x1B3AE3E),(0x6181CF0,0x1B3AE80))
_FRESH_ZERO_FIELDS=((0x6777BB8,8),(0x6777BB0,4),(0x6777C00,4),(0x6D8306C,4))

def install_fresh_image(signer):
    from .primary_signer import PrimarySigner,_SOURCE as profile_source
    frame=sys._getframe(1)
    if (type(signer) is not PrimarySigner or profile_source!=_SOURCE or
            frame.f_code is not PrimarySigner._initialize_image.__code__ or frame.f_locals.get('self') is not signer):
        raise InputError('custom hook source requires its original fresh image initializer')
    for rva,callback in _INITIAL_HOOKS:
        # Count and callback slot are QWORDs; callback is the source DIR64 relocation.
        raw=(1).to_bytes(8,'little')+(signer.image_base+callback).to_bytes(8,'little')
        signer.memory.map(signer.image_base+rva,bytearray(raw),name='fixed source initial custom hook table',initialized=True)
    for rva,size in _FRESH_ZERO_FIELDS:
        signer.memory.map(signer.image_base+rva,bytearray(size),name='fixed source custom virtual-tail field',initialized=True)
    return _HookState(signer.memory,signer.image_base)


class CustomDomainUnsupported(PrimarySemanticUnavailable):
    def __init__(self, reason, mode=None):
        super().__init__('custom allocation domain not implemented: '+reason)
        self.mode, self.reason = mode, reason


class _HookState:
    def __init__(self, memory, base):
        self.memory, self.base = memory, base
        spans=tuple((rva,16) for rva,_ in _INITIAL_HOOKS)+_FRESH_ZERO_FIELDS
        self.regions={rva:(memory._span(base+rva,size)[0],size) for rva,size in spans}
        self.complete=False; self.poisoned=False; self.steps=[]
        self.lock=threading.Lock()

    def _current(self):
        if self.poisoned:raise CustomDomainUnsupported('failed hook initialization')
        for rva,(region,size) in self.regions.items():
            actual,offset=self.memory._span(self.base+rva,size)
            if actual is not region or offset or len(region.data)!=size:raise CustomDomainUnsupported('hook source region replaced')
        if self.memory.load(self.base+0x6D8306C,4)!=0:raise CustomDomainUnsupported('nondefault hook logging level')
        if self.memory.load(self.base+0x6777BB8,8)!=0:raise CustomDomainUnsupported('dynamic free hook table')
        if self.memory.load(self.base+0x6777BB0,4)!=0:raise CustomDomainUnsupported('hook mutex contention/state')

    def before_allocate(self):
        if not self.lock.acquire(False):raise CustomDomainUnsupported('concurrent hook initialization')
        try:
            self._current()
            memory,base=self.memory,self.base
            once=memory.load(base+0x6777C00,4)
            if self.complete:
                if once!=1 or any(memory.load(base+rva,8) or memory.load(base+rva+8,8) for rva,_ in _INITIAL_HOOKS):
                    raise CustomDomainUnsupported('completed hook state changed')
                self.steps.append('B75544.empty_redispatch');return
            if once!=0:raise CustomDomainUnsupported('unproved once state')
            for rva,callback in _INITIAL_HOOKS:
                if (memory.load(base+rva,8),memory.load(base+rva+8,8))!=(1,base+callback):
                    raise CustomDomainUnsupported('nonfresh callback table')
            self.steps.append('B75544.callback')
            memory.store(base+0x6777C00,2,4,source='1B3B373.once_claim');self.steps.append('once2')
            for rva,callback in _INITIAL_HOOKS:
                memory.store(base+0x6777BB0,1,4,source='1B3AD2C.mutex_claim')
                memory.store(base+rva+8,0,8,source='1B3AD2C.remove_matching_callback')
                memory.store(base+rva,0,8,source='1B3AD10.trim_empty_tail')
                memory.store(base+0x6777BB0,0,4,source='1B3AD2C.mutex_release')
                self.steps.append('remove_'+hex(callback))
            memory.store(base+0x6777C00,1,4,source='1B3B373.once_complete')
            self.complete=True;self.steps.extend(('once1','B75544.empty_redispatch'))
        except BaseException:
            self.poisoned=True
            raise
        finally:self.lock.release()

    def before_free(self):
        self._current()
        if not self.complete:raise CustomDomainUnsupported('free before established hook initialization')


class _BoundGuestSupplier:
    def __init__(self, signer):
        self.signer=signer;self.runtime=signer.runtime;self.addresses=signer.addresses
        self.supplier=self.addresses.allocation
        self.validate(self.runtime)

    def validate(self,runtime):
        from .primary_signer import VirtualAddressSpace
        if (runtime is not self.runtime or self.signer.runtime is not runtime or
                runtime._primary_entry_owner is not self.signer or self.signer.addresses is not self.addresses or
                type(self.addresses) is not VirtualAddressSpace):
            raise CustomDomainUnsupported('unsupported guest address source')
        for bound in (self.supplier,runtime._allocations,self.addresses.allocation):
            if (getattr(bound,'__self__',None) is not self.addresses or
                    getattr(bound,'__func__',None) is not VirtualAddressSpace.allocation):
                raise CustomDomainUnsupported('guest address binding changed')
        if (getattr(runtime,'_history_environment',None) is not None or
                getattr(runtime,'_policy3_binding',None) is not None):
            raise CustomDomainUnsupported('history/policy address domain')

    def take(self,runtime,size):
        self.validate(runtime)
        observed,zero,pointer=self.supplier(size,False)
        if observed!=size or zero is not False:raise InputError('custom guest supplier size/knownness mismatch')
        return pointer


@dataclass(frozen=True)
class _AdapterCacheLifetime:
    # A published source object outlives its allocating worker. Keep the original
    # records (including allocating thread) and backing identities unchanged.
    runtime: object
    selector: object
    epoch: object
    issuer: object
    owner: object
    registrar: object
    exit_record: object
    header: tuple
    backing: object
    upper_record: tuple
    storage_record: object


def _adapter_cache_free(runtime, pointer, upper_record):
    from .primary_device_adapters import destroy_cache, _destroy_cache_tree
    from .primary_host_services import GuestExitRegistrar, _ExecutionLease
    from .primary_sign_lifecycle import _CloseDirectOwner
    from .primary_windows_allocator_issuer import WindowsAllocatorIssuer
    from .primary_windows_signer import WindowsSigner
    backend=runtime._custom_allocator_backend
    region,size,epoch,thread,family=upper_record
    lifetime=getattr(region,'_adapter_cache_lifetime',None)
    issuer=getattr(runtime,'_primary_allocator_issuer',None)
    if (type(lifetime) is not _AdapterCacheLifetime or lifetime.runtime is not runtime or
            lifetime.selector is not backend.source or lifetime.epoch is not epoch or
            epoch is not backend.source.epoch or lifetime.upper_record is not upper_record or
            backend.records.get(pointer) is not upper_record or size!=72 or
            type(issuer) is not WindowsAllocatorIssuer or lifetime.issuer is not issuer or
            issuer.owner is not lifetime.owner or issuer.registrar is not lifetime.registrar):
        raise CustomDomainUnsupported('unproved global adapter cache lifetime')
    issuer.validate()
    owner,registrar=lifetime.owner,lifetime.registrar
    close=getattr(runtime,'_primary_close_direct_owner',None)
    lease=registrar.current_lease()
    if (type(owner) is not WindowsSigner or owner._thread!=threading.get_native_id() or
            type(registrar) is not GuestExitRegistrar or registrar._runtime is not runtime or
            registrar._lifecycle!='closing' or type(lease) is not _ExecutionLease or
            lease.registrar is not registrar or not lease.closing or not lease.active or
            lease.suspended or lease.thread_id!=owner._thread or
            type(close) is not _CloseDirectOwner or close.runtime is not runtime or
            close.signer is not backend.signer or close.windows is not owner or
            close.registrar is not registrar or not close.valid()):
        raise CustomDomainUnsupported('global adapter cache lacks its creator close lease')
    record=lifetime.exit_record
    if (record.address!=runtime.image_base+0x1BEA4E0 or record.status!='invoking' or
            sum(item is record for item in registrar._records)!=1):
        raise CustomDomainUnsupported('global adapter cache lacks its invoking exit record')
    # Use the actual registrar loop local and ordered source destructor frames;
    # an invoking flag or a direct call to B75029 alone does not grant ownership.
    frame=sys._getframe(1)
    for code,key,value in ((_destroy_cache_tree.__code__,'node',pointer),
                           (destroy_cache.__code__,'runtime',runtime),
                           (GuestExitRegistrar.close.__code__,'self',registrar)):
        while frame is not None and frame.f_code is not code:frame=frame.f_back
        if frame is None or (frame.f_locals.get(key)!=value if key=='node' else frame.f_locals.get(key) is not value):
            raise CustomDomainUnsupported('global adapter cache requires its source destructor')
        if code is _destroy_cache_tree.__code__ and frame.f_locals.get('runtime') is not runtime:
            raise CustomDomainUnsupported('global adapter cache destructor has another runtime')
        if code is GuestExitRegistrar.close.__code__ and frame.f_locals.get('record') is not record:
            raise CustomDomainUnsupported('global adapter cache has another exit invocation')
        frame=frame.f_back
    frame=sys._getframe(1)
    while frame is not None and frame.f_code is not _CustomBackend._dispatch.__code__:frame=frame.f_back
    if (frame is None or frame.f_locals.get('self') is not backend or
            frame.f_locals.get('rva')!=0xB75029 or tuple(frame.f_locals.get('values',()))!=(pointer,)):
        raise CustomDomainUnsupported('global adapter cache requires source upper delete')
    memory=runtime.memory;head=runtime.image_base+0x677BF68
    header,offset,backing=lifetime.header
    actual,observed=memory._span(head,24)
    if actual is not header or observed!=offset or header.data is not backing:
        raise InputError('global adapter cache header backing changed')
    actual,offset=memory._span(pointer,size)
    if (actual is not region or offset or region.address!=pointer or region.data is not lifetime.backing or
            len(region.data)!=size or memory.load(head,8)!=pointer or memory.load(head+8,8)!=pointer or
            memory.load(head+16,8)!=1 or memory.load(pointer,8) or memory.load(pointer+8,8) or
            memory.load(pointer+16,8)!=head+8 or memory.load(pointer+32,4)!=3):
        raise InputError('global adapter cache published node/backing changed')
    if family=='CUSTOM':
        lower=backend.storage.live.get(pointer)
        if (lower is not lifetime.storage_record or lower is None or lower[:4]!=upper_record[:4] or
                lower[4:]!=(0xB75000,0)):
            raise InputError('global adapter cache custom ownership changed')
        backend.storage._validate()
    elif family!='CRT' or lifetime.storage_record is not None:
        raise InputError('global adapter cache allocation family changed')
    memory._assert_no_native_pin(pointer,size)


@dataclass(frozen=True)
class _IntegrityKeyLifetime:
    # A published source object outlives its allocating worker. Keep the original
    # records (including allocating thread) and backing identities unchanged.
    runtime: object
    selector: object
    epoch: object
    issuer: object
    owner: object
    registrar: object
    exit_record: object
    header: tuple
    backing: object
    upper_record: tuple
    storage_record: object


def _integrity_key_free(runtime, pointer, upper_record):
    from .primary_notification_integrity_files import invoke
    from .primary_notification_integrity_codec import public_key
    from .primary_host_services import GuestExitRegistrar, _ExecutionLease
    from .primary_sign_lifecycle import _CloseDirectOwner
    from .primary_windows_allocator_issuer import WindowsAllocatorIssuer
    from .primary_windows_signer import WindowsSigner
    backend=runtime._custom_allocator_backend
    region,size,epoch,thread,family=upper_record
    lifetime=getattr(region,'_integrity_key_lifetime',None)
    issuer=getattr(runtime,'_primary_allocator_issuer',None)
    if (type(lifetime) is not _IntegrityKeyLifetime or lifetime.runtime is not runtime or
            lifetime.selector is not backend.source or lifetime.epoch is not epoch or
            epoch is not backend.source.epoch or lifetime.upper_record is not upper_record or
            backend.records.get(pointer) is not upper_record or size!=len(public_key()[0]) or
            type(issuer) is not WindowsAllocatorIssuer or lifetime.issuer is not issuer or
            issuer.owner is not lifetime.owner or issuer.registrar is not lifetime.registrar):
        raise CustomDomainUnsupported('unproved integrity key lifetime')
    issuer.validate()
    owner,registrar=lifetime.owner,lifetime.registrar
    close=getattr(runtime,'_primary_close_direct_owner',None)
    lease=registrar.current_lease()
    if (type(owner) is not WindowsSigner or owner._thread!=threading.get_native_id() or
            type(registrar) is not GuestExitRegistrar or registrar._runtime is not runtime or
            registrar._lifecycle!='closing' or type(lease) is not _ExecutionLease or
            lease.registrar is not registrar or not lease.closing or not lease.active or
            lease.suspended or lease.thread_id!=owner._thread or
            type(close) is not _CloseDirectOwner or close.runtime is not runtime or
            close.signer is not backend.signer or close.windows is not owner or
            close.registrar is not registrar or not close.valid()):
        raise CustomDomainUnsupported('integrity key lacks its creator close lease')
    record=lifetime.exit_record
    if (record.address!=runtime.image_base+0x35BDB60 or record.status!='invoking' or
            sum(item is record for item in registrar._records)!=1):
        raise CustomDomainUnsupported('integrity key lacks its invoking exit record')
    # Use the actual registrar loop local and ordered source destructor frames;
    # an invoking flag or a direct call to B75029 alone does not grant ownership.
    frame=sys._getframe(1)
    for code,key,value in ((invoke.__code__,'runtime',runtime),
                           (GuestExitRegistrar.close.__code__,'self',registrar)):
        while frame is not None and frame.f_code is not code:frame=frame.f_back
        if frame is None or (frame.f_locals.get(key)!=value if key=='node' else frame.f_locals.get(key) is not value):
            raise CustomDomainUnsupported('integrity key requires its source destructor')
        if code is invoke.__code__ and frame.f_locals.get('rva')!=0x35BDB60:
            raise CustomDomainUnsupported('integrity key requires its source callback')
        if code is GuestExitRegistrar.close.__code__ and frame.f_locals.get('record') is not record:
            raise CustomDomainUnsupported('integrity key has another exit invocation')
        frame=frame.f_back
    frame=sys._getframe(1)
    while frame is not None and frame.f_code is not _CustomBackend._dispatch.__code__:frame=frame.f_back
    if (frame is None or frame.f_locals.get('self') is not backend or
            frame.f_locals.get('rva')!=0xB75029 or tuple(frame.f_locals.get('values',()))!=(pointer,)):
        raise CustomDomainUnsupported('integrity key requires source upper delete')
    from .primary_notification_integrity_codec import public_key
    memory=runtime.memory;head=runtime.image_base+0x6D88EC8
    header,offset,backing=lifetime.header
    actual,observed=memory._span(head,24)
    if actual is not header or observed!=offset or header.data is not backing:
        raise InputError('integrity key descriptor backing changed')
    actual,offset=memory._span(pointer,size)
    if (actual is not region or offset or region.address!=pointer or region.data is not lifetime.backing or
            len(region.data)!=size or memory.load(head,8)!=pointer or memory.load(head+8,8)!=pointer or
            memory.load(head+16,8)!=pointer+size or not memory.load(runtime.image_base+0x6D88EE0,4)&1 or
            memory.read(pointer,size)!=public_key()[0]):
        raise InputError('integrity key published vector/backing changed')
    if family=='CUSTOM':
        lower=backend.storage.live.get(pointer)
        if (lower is not lifetime.storage_record or lower is None or lower[:4]!=upper_record[:4] or
                lower[4:]!=(0xB75000,0)):
            raise InputError('integrity key custom ownership changed')
        backend.storage._validate()
    elif family!='CRT' or lifetime.storage_record is not None:
        raise InputError('integrity key allocation family changed')
    memory._assert_no_native_pin(pointer,size)


@dataclass(frozen=True)
class _RecordTreeLifetime:
    runtime: object
    selector: object
    epoch: object
    issuer: object
    owner: object
    registrar: object
    exit_record: object
    header: tuple
    node: int
    node_region: object
    node_backing: object
    payload_backing: object
    descriptor: tuple
    upper_record: tuple
    storage_record: object


def _record_tree_membership(runtime,node,header):
    memory=runtime.memory;head=runtime.image_base+0x6751D98
    region,offset,backing=header
    actual,observed=memory._span(head,24)
    if actual is not region or observed!=offset or region.data is not backing:
        raise InputError('global record tree header backing changed')
    root,count=memory.load(head+8,8),memory.load(head+16,8)
    if not root or not 1<=count<=4096:raise InputError('global record tree has invalid root/count')
    # Parent links remain live during source postorder destruction. Children of
    # an ancestor may already be freed; never traverse those sibling subtrees.
    current=node;seen=set()
    for _ in range(count):
        if current in seen:raise InputError('global record tree parent cycle')
        seen.add(current)
        actual,observed=memory._span(current,64)
        if observed or actual.address!=current or len(actual.data)!=64 or runtime.allocations.get(current)!=64:
            raise InputError('global record tree node is not its live source allocation')
        parent=memory.load(current+16,8)
        if current==root:
            if parent!=head+8:raise InputError('global record tree root parent changed')
            return
        if parent==head+8:raise InputError('record node belongs to another root')
        actual,observed=memory._span(parent,64)
        if observed or runtime.allocations.get(parent)!=64:
            raise InputError('global record tree parent is not live')
        if int(memory.load(parent,8)==current)+int(memory.load(parent+8,8)==current)!=1:
            raise InputError('global record tree parent/child link changed')
        current=parent
    raise InputError('record node does not reach its bounded global tree root')


def _record_tree_payload_free(runtime,pointer,upper_record):
    from . import primary_device_records as records
    from .primary_logger import _String
    from .primary_host_services import GuestExitRegistrar,_ExecutionLease
    from .primary_sign_lifecycle import _CloseDirectOwner
    from .primary_windows_allocator_issuer import WindowsAllocatorIssuer
    from .primary_windows_signer import WindowsSigner
    backend=runtime._custom_allocator_backend
    region,size,epoch,thread,family=upper_record
    lifetime=getattr(region,'_record_tree_lifetime',None)
    issuer=getattr(runtime,'_primary_allocator_issuer',None)
    if (type(lifetime) is not _RecordTreeLifetime or lifetime.runtime is not runtime or
            lifetime.selector is not backend.source or lifetime.epoch is not epoch or epoch is not backend.source.epoch or
            lifetime.upper_record is not upper_record or backend.records.get(pointer) is not upper_record or
            type(issuer) is not WindowsAllocatorIssuer or lifetime.issuer is not issuer or
            issuer.owner is not lifetime.owner or issuer.registrar is not lifetime.registrar):
        raise CustomDomainUnsupported('unproved global record payload lifetime')
    issuer.validate()
    owner,registrar=lifetime.owner,lifetime.registrar
    lease=registrar.current_lease();close=getattr(runtime,'_primary_close_direct_owner',None)
    if (type(owner) is not WindowsSigner or owner._thread!=threading.get_native_id() or
            type(registrar) is not GuestExitRegistrar or registrar._runtime is not runtime or
            registrar._lifecycle!='closing' or type(lease) is not _ExecutionLease or
            lease.registrar is not registrar or not lease.closing or not lease.active or
            lease.suspended or lease.thread_id!=owner._thread or
            type(close) is not _CloseDirectOwner or close.runtime is not runtime or close.signer is not backend.signer or
            close.windows is not owner or close.registrar is not registrar or not close.valid()):
        raise CustomDomainUnsupported('global record payload lacks its creator close lease')
    exit_record=lifetime.exit_record
    if (exit_record.address!=runtime.image_base+0xBEE430 or exit_record.status!='invoking' or
            sum(item is exit_record for item in registrar._records)!=1 or
            sum(item.address==exit_record.address for item in registrar._records)!=1):
        raise CustomDomainUnsupported('global record payload lacks its original exit invocation')
    frame=sys._getframe(1)
    while frame is not None and frame.f_code is not _CustomBackend._dispatch.__code__:frame=frame.f_back
    if (frame is None or frame.f_locals.get('self') is not backend or frame.f_locals.get('rva')!=0xB75029 or
            tuple(frame.f_locals.get('values',()))!=(pointer,)):
        raise CustomDomainUnsupported('global record payload requires source upper delete')
    frame=frame.f_back
    for code in (_String.destroy.__code__,records._destroy_record_tree.__code__,records.invoke.__code__,GuestExitRegistrar.close.__code__):
        while frame is not None and frame.f_code is not code:frame=frame.f_back
        if frame is None:raise CustomDomainUnsupported('global record payload requires its source destructor chain')
        local=frame.f_locals
        if code is _String.destroy.__code__:
            value=local.get('self')
            if type(value) is not _String or value.runtime is not runtime or tuple(value.get(offset,8) for offset in (0,8,16))!=lifetime.descriptor:
                raise InputError('global record payload has another destroying String')
        elif code is records._destroy_record_tree.__code__:
            if local.get('runtime') is not runtime or local.get('node')!=lifetime.node:
                raise CustomDomainUnsupported('global record payload has another destroying node')
        elif code is records.invoke.__code__:
            if local.get('runtime') is not runtime or local.get('rva')!=0xBEE430 or tuple(local.get('values',())):
                raise CustomDomainUnsupported('global record payload has another source exit callee')
        elif local.get('self') is not registrar or local.get('record') is not exit_record:
            raise CustomDomainUnsupported('global record payload has another registrar loop record')
        frame=frame.f_back
    memory=runtime.memory;node=lifetime.node
    actual,offset=memory._span(node,64)
    if actual is not lifetime.node_region or offset or actual.data is not lifetime.node_backing:
        raise InputError('global record payload node backing changed')
    if tuple(memory.load(node+40+offset,8) for offset in (0,8,16))!=lifetime.descriptor:
        raise InputError('global record payload String descriptor changed')
    actual,offset=memory._span(pointer,size)
    if actual is not region or offset or region.address!=pointer or region.data is not lifetime.payload_backing or len(region.data)!=size:
        raise InputError('global record payload backing changed')
    _record_tree_membership(runtime,node,lifetime.header)
    if family=='CUSTOM':
        lower=backend.storage.live.get(pointer)
        if lower is not lifetime.storage_record or lower is None or lower[:4]!=upper_record[:4] or lower[4:]!=(0xB75000,0):
            raise InputError('global record payload custom ownership changed')
        backend.storage._validate()
    elif family!='CRT' or lifetime.storage_record is not None or runtime.allocations.get(pointer)!=size:
        raise InputError('global record payload allocation family changed')
    for address,extent in ((pointer,size),(node,64),(runtime.image_base+0x6751D98,24)):
        memory._assert_no_native_pin(address,extent)


@dataclass(frozen=True)
class _PendingPayloadLifetime:
    runtime: object
    selector: object
    epoch: object
    issuer: object
    owner: object
    registrar: object
    exit_record: object
    sequence: int
    header: tuple
    control: tuple
    node: tuple
    record: tuple
    callback: tuple
    string_address: int
    descriptor: tuple
    payload_backing: object
    upper_record: tuple
    storage_record: object
    online_node: tuple = ()
    online_vector: tuple = ()


def _pending_frame(code):
    frame=sys._getframe(1)
    while frame is not None:
        if frame.f_code is code:return frame
        frame=frame.f_back
    return None


def _pending_span(memory,address,size):
    region,offset=memory._span(address,size)
    return address,region,offset,size,region.data


def _check_pending_span(memory,saved):
    address,region,offset,size,backing=saved
    actual,current=memory._span(address,size)
    if actual is not region or current!=offset or region.data is not backing:
        raise InputError('pending request original backing changed')
    memory._assert_no_native_pin(address,size)


def _pending_membership(runtime,life):
    memory=runtime.memory;head=runtime.image_base+0x6751AD0
    _check_pending_span(memory,life.header);_check_pending_span(memory,life.node)
    node=life.node[0];root=memory.load(head+8,8);count=memory.load(head+16,8)
    if (not root or not 1<=count<=4096 or memory.load(node+32,8)!=life.sequence or
            memory.load(node+40,8)!=life.record[0]+24 or memory.load(node+48,8)!=life.record[0]):
        raise InputError('pending request node/record identity changed')
    seen=set();current=node
    for _ in range(count):
        if current in seen:raise InputError('pending request parent cycle')
        seen.add(current)
        region,offset=memory._span(current,56)
        if offset or region.address!=current or len(region.data)!=56 or runtime.allocations.get(current)!=56:
            raise InputError('pending request node is not its live source allocation')
        parent=memory.load(current+16,8)
        if current==root:
            if parent!=head+8:raise InputError('pending request root parent changed')
            return
        if parent==head+8 or int(memory.load(parent,8)==current)+int(memory.load(parent+8,8)==current)!=1:
            raise InputError('pending request parent link changed')
        current=parent
    raise InputError('pending request node has another receiver tree')


def _pending_payload_free(runtime,pointer,upper_record):
    from . import primary_request_transport as transport, primary_sdk as sdk
    from .primary_logger import _String
    from .primary_host_services import GuestExitRegistrar,_ExecutionLease
    from .primary_sign_lifecycle import _CloseDirectOwner,_PublicDirectOwner
    from .primary_windows_allocator_issuer import WindowsAllocatorIssuer
    from .primary_windows_signer import WindowsSigner
    from .primary_signer import PrimarySigner
    backend=runtime._custom_allocator_backend;memory=runtime.memory
    region,size,epoch,thread,family=upper_record
    life=getattr(region,'_pending_payload_lifetime',None);issuer=runtime._primary_allocator_issuer
    if (type(life) is not _PendingPayloadLifetime or life.runtime is not runtime or
            life.selector is not backend.source or life.epoch is not epoch or epoch is not backend.source.epoch or
            life.upper_record is not upper_record or backend.records.get(pointer) is not upper_record or
            type(issuer) is not WindowsAllocatorIssuer or issuer is not life.issuer or
            issuer.owner is not life.owner or issuer.registrar is not life.registrar):
        raise CustomDomainUnsupported('unproved pending request payload lifetime')
    issuer.validate();owner,registrar=life.owner,life.registrar;lease=registrar.current_lease()
    if (type(owner) is not WindowsSigner or owner._signer is not backend.signer or
            owner._registrar is not registrar or owner._thread!=threading.get_native_id() or
            type(registrar) is not GuestExitRegistrar or registrar._runtime is not runtime or
            type(lease) is not _ExecutionLease or lease.registrar is not registrar or
            not lease.active or lease.suspended or lease.thread_id!=owner._thread):
        raise CustomDomainUnsupported('pending payload lacks its original creator lease')
    exit_record=life.exit_record
    if (exit_record.address!=runtime.image_base+0xBCEDF0 or
            sum(item is exit_record for item in registrar._records)!=1 or
            sum(item.address==exit_record.address for item in registrar._records)!=1):
        raise InputError('pending payload source exit record changed')
    upper=_pending_frame(_CustomBackend._dispatch.__code__);destroy=_pending_frame(_String.destroy.__code__)
    if (upper is None or upper.f_locals.get('self') is not backend or upper.f_locals.get('rva')!=0xB75029 or
            tuple(upper.f_locals.get('values',()))!=(pointer,) or destroy is None):
        raise CustomDomainUnsupported('pending payload requires original source upper String delete')
    value=destroy.f_locals.get('self');record=life.record[0];callback=life.callback[0]
    if (type(value) is not _String or value.runtime is not runtime or
            tuple(value.get(offset,8) for offset in (0,8,16))!=life.descriptor or
            tuple(memory.load(life.string_address+offset,8) for offset in (0,8,16))!=life.descriptor):
        raise InputError('pending payload destroying String descriptor changed')
    parent=destroy.f_back
    if life.online_node:
        from . import primary_caller_queue as queue, primary_caller_diagnostics as diagnostics
        for saved in (life.callback,life.online_node,life.online_vector):_check_pending_span(memory,saved)
        node,vector=life.online_node[0],life.online_vector[0]
        clear=_pending_frame(queue.clear.__code__);function=_pending_frame(transport._destroy_function.__code__)
        columns=_pending_frame(diagnostics._Strings.destroy.__code__)
        if (clear is None or clear.f_locals.get('runtime') is not runtime or
                clear.f_locals.get('head')!=callback+16 or clear.f_locals.get('node')!=node or
                node not in clear.f_locals.get('nodes',()) or function is None or
                function.f_locals.get('runtime') is not runtime or function.f_locals.get('function')!=record+144 or
                function.f_locals.get('active')!=callback or memory.load(record+168,8)!=callback or
                memory.load(callback,8)!=runtime.image_base+0x414B5E8 or
                runtime.allocations.get(node)!=56 or runtime.allocations.get(vector)!=life.online_vector[3] or
                memory.load(node+24,8)!=vector or memory.load(node+32,8)!=vector or
                memory.load(node+40,8)!=vector+life.online_vector[3] or columns is None or
                columns.f_locals['self'].runtime is not runtime or columns.f_locals['self'].begin!=vector):
            raise InputError('online pending payload lost its original retained callback destructor')
        # The captured list is independent from the worker's consumed batch and
        # retry copies. Only its owning pending record's final release spends it.
        parent=function.f_back
    elif life.string_address==callback+16:
        _check_pending_span(memory,life.callback)
        if (parent.f_code is not transport._destroy_function.__code__ or
                parent.f_locals.get('runtime') is not runtime or parent.f_locals.get('function')!=record+144 or
                parent.f_locals.get('active')!=callback or memory.load(record+168,8)!=callback or
                memory.load(callback,8)!=runtime.image_base+0x3FD7188):
            raise InputError('pending callback payload lost its original clone destructor')
        parent=parent.f_back
    elif life.string_address not in (record+24,record+48,record+72):
        raise InputError('pending payload has another String role')
    if memory.load(record+8,4)!=0xFFFFFFFF:
        raise InputError('pending payload record is not at its final source owner release')
    if registrar._lifecycle=='closing':
        close=runtime.__dict__.get('_primary_close_direct_owner')
        tree=_pending_frame(sdk.destroy_receiver_tree.__code__);release=_pending_frame(sdk._release_owner.__code__)
        loop=_pending_frame(GuestExitRegistrar.close.__code__);shutdown=_pending_frame(sdk.destroy_receiver_state.__code__)
        if (not lease.closing or type(close) is not _CloseDirectOwner or close.runtime is not runtime or
                close.windows is not owner or close.signer is not backend.signer or close.registrar is not registrar or
                not close.valid() or exit_record.status!='invoking' or loop is None or
                loop.f_locals.get('self') is not registrar or loop.f_locals.get('record') is not exit_record or
                shutdown is None or shutdown.f_locals.get('runtime') is not runtime or tree is None or
                tree.f_locals.get('runtime') is not runtime or tree.f_locals.get('header')!=runtime.image_base+0x6751AD0 or
                tree.f_locals.get('node')!=life.node[0] or tree.f_locals.get('owned_payload') is not False or
                release is None or release.f_locals.get('control')!=record or release.f_locals.get('previous')!=0 or
                parent.f_code is not transport.invoke.__code__ or parent.f_locals.get('runtime') is not runtime or
                parent.f_locals.get('rva')!=0x1CF4110 or parent.f_locals.get('values')!=(record,)):
            raise CustomDomainUnsupported('pending payload lacks its original receiver exit invocation')
        _pending_membership(runtime,life)
    else:
        public=runtime.__dict__.get('_primary_public_direct_owner')
        completion=_pending_frame(transport._complete.__code__);operation=_pending_frame(WindowsSigner._operation.__code__)
        call=_pending_frame(PrimarySigner.complete_request.__code__)
        local={} if completion is None else completion.f_locals
        if (registrar._lifecycle!='open' or lease.closing or exit_record.status!='pending' or
                type(public) is not _PublicDirectOwner or public.signer is not backend.signer or not public.valid() or
                operation is None or operation.f_locals.get('self') is not owner or
                operation.f_locals.get('method')!='complete_request' or call is None or completion is None or
                call.f_locals.get('self') is not backend.signer or completion.f_back is not call or
                local.get('runtime') is not runtime or local.get('receiver')!=runtime.image_base+0x6751AB8 or
                local.get('record')!=record or local.get('node')!=life.node[0] or local.get('sequence')!=life.sequence or
                local.get('consume_command') is not False or
                parent.f_code is not transport.release_record.__code__ or parent.f_locals.get('record')!=record or
                parent.f_locals.get('previous')!=0 or parent.f_back is not completion or
                life.node[0] in runtime.allocations or
                transport._Map(runtime,runtime.image_base+0x6751AD0).find(local.get('signed'))):
            raise CustomDomainUnsupported('pending payload lacks its original completed source removal')
        # _complete's final release follows erase/free. Its node is already dead;
        # retain the original reference for identity, never read its freed data.
    for saved in (life.header,life.control,life.record):_check_pending_span(memory,saved)
    control=life.control[0];gate=runtime.image_base+0x6751AB8
    if (memory.load(gate+16,8)!=control or memory.load(gate+8,8)!=control+24 or
            memory.load(record,8)!=runtime.image_base+0x414B4C8 or memory.load(record+128,8)!=life.sequence or
            runtime.allocations.get(record)!=0xB8 or size!=(life.descriptor[0]&~1) or
            not 0<=life.descriptor[1]<size or life.descriptor[2]!=pointer):
        raise InputError('pending payload record/receiver/allocation identity changed')
    actual,offset=memory._span(pointer,size)
    if actual is not region or offset or region.data is not life.payload_backing or len(region.data)!=size:
        raise InputError('pending payload original storage changed')
    memory._assert_no_native_pin(pointer,size)
    if family=='CUSTOM':
        lower=backend.storage.live.get(pointer)
        if lower is not life.storage_record or lower is None or lower[:4]!=upper_record[:4] or lower[4:]!=(0xB75000,0):
            raise InputError('pending payload independent custom ownership changed')
        backend.storage._validate()
    elif family!='CRT' or life.storage_record is not None or runtime.allocations.get(pointer)!=size:
        raise InputError('pending payload original allocation family changed')


@dataclass
class _CallerQueueTransfer:
    backend: object
    epoch: object
    source: int
    node: tuple
    vector: tuple
    vector_header: tuple
    values: tuple
    destination: object = None
    consumer: object = None
    owner: object = None


def _caller_span(memory,address,size):
    region,offset=memory._span(address,size)
    return address,region,offset,size,region.data


def _caller_span_current(memory,saved):
    address,region,offset,size,backing=saved
    actual,current=memory._span(address,size)
    if actual is not region or current!=offset or region.data is not backing:
        raise InputError('caller queue original allocation backing changed')
    memory._assert_no_native_pin(address,size)


def _caller_queue_owner(runtime,source,destination):
    from .primary_windows_allocator_issuer import WindowsAllocatorIssuer
    issuer=runtime._primary_allocator_issuer
    issuer.validate()
    if type(issuer) is ModelAllocatorIssuer:
        return None  # Explicit host-memory tests carry no Windows eligibility.
    from .primary_direct_scopes import PrimaryDirectScope
    scope=runtime.__dict__.get('_primary_direct_scope')
    if type(issuer) is not WindowsAllocatorIssuer or type(scope) is not PrimaryDirectScope or not scope._valid_secondary():
        raise CustomDomainUnsupported('caller queue requires its live secondary source domain')
    owner=scope.secondary_owner;row=owner.row
    entry=runtime.worker_entry_states.get(row['task'])
    if (owner.service is not issuer.threads or row['task']+0x60!=source or
            entry is None or entry.local_list!=destination or entry.mode!=1 or
            entry.failure is not None or entry.phase not in ('vector_batch','vector_cleanup')):
        raise CustomDomainUnsupported('caller queue requires its original mode1 local batch')
    scope._require_live()
    return owner


def _caller_queue_free(runtime,pointer,upper_record):
    from .primary_task_exit import _string,_vector,clear_vector_queue
    backend=runtime._custom_allocator_backend;memory=runtime.memory
    region,size,epoch,thread,family=upper_record
    life,item=getattr(region,'_caller_queue_lifetime',(None,None))
    if (type(life) is not _CallerQueueTransfer or life.backend is not backend or life.epoch is not epoch or
            epoch is not backend.source.epoch or backend.records.get(pointer) is not upper_record or
            life.destination is None or life.consumer is not threading.current_thread() or not life.consumer.is_alive()):
        raise CustomDomainUnsupported('caller queue payload has no live transferred consumer')
    if _caller_queue_owner(runtime,life.source,life.destination[0]) is not life.owner:
        raise CustomDomainUnsupported('caller queue secondary owner changed')
    for span in (life.node,life.vector,life.destination):_caller_span_current(memory,span)
    address,descriptor,original,lower,backing=item
    if (original is not upper_record or region.data is not backing or size!=(descriptor[0]&~1) or
            descriptor[2]!=pointer or tuple(memory.load(address+n,8) for n in (0,8,16))!=descriptor or
            tuple(memory.load(life.node[0]+24+n,8) for n in (0,8,16))!=life.vector_header or
            runtime.allocations.get(life.vector[0])!=life.vector[3] or
            runtime.allocations.get(life.node[0])!=56):
        raise InputError('caller queue String/node allocation identity changed')
    # Only the real vector destructor of the node detached from this batch may
    # spend the handoff. A direct upper delete never acquires queue ownership.
    frame=sys._getframe(1)
    for code,key,value in ((_string.__code__,'pointer',address),(_vector.__code__,'pointer',life.node[0]+24),
                           (clear_vector_queue.__code__,'node',life.node[0])):
        while frame is not None and frame.f_code is not code:frame=frame.f_back
        if frame is None or frame.f_locals.get('runtime') is not runtime or frame.f_locals.get(key)!=value:
            raise CustomDomainUnsupported('caller queue payload requires its original vector destructor')
        if code is clear_vector_queue.__code__ and (frame.f_locals.get('queue')!=life.destination[0] or value not in frame.f_locals.get('seen',())):
            raise CustomDomainUnsupported('caller queue payload belongs to another detached batch')
        frame=frame.f_back
    if family=='CUSTOM':
        if backend.storage.live.get(pointer) is not lower or lower is None or lower[:4]!=upper_record[:4]:
            raise InputError('caller queue custom allocation ownership changed')
        backend.storage._validate()
    elif family!='CRT' or lower is not None or runtime.allocations.get(pointer)!=size:
        raise InputError('caller queue original allocation family changed')
    _caller_span_current(memory,(pointer,region,0,size,backing))


def _cross_thread_free(runtime,pointer,upper_record):
    region=upper_record[0]
    if getattr(region,'_caller_queue_lifetime',None) is not None:
        if any(getattr(region,name,None) is not None for name in ('_integrity_key_lifetime','_adapter_cache_lifetime','_record_tree_lifetime','_pending_payload_lifetime')):
            raise CustomDomainUnsupported('ambiguous caller queue lifetime')
        return _caller_queue_free(runtime,pointer,upper_record)
    if getattr(region,'_integrity_key_lifetime',None) is not None:
        if any(getattr(region,name,None) is not None for name in ('_adapter_cache_lifetime','_record_tree_lifetime','_pending_payload_lifetime')):
            raise CustomDomainUnsupported('ambiguous integrity key lifetime')
        return _integrity_key_free(runtime,pointer,upper_record)
    pending=getattr(region,'_pending_payload_lifetime',None)
    if pending is not None:
        if (type(pending) is not _PendingPayloadLifetime or
                getattr(region,'_record_tree_lifetime',None) is not None or
                getattr(region,'_adapter_cache_lifetime',None) is not None):
            raise CustomDomainUnsupported('ambiguous pending allocation lifetime')
        return _pending_payload_free(runtime,pointer,upper_record)
    record_lifetime=getattr(region,'_record_tree_lifetime',None)
    if record_lifetime is None:
        if getattr(region,'_adapter_cache_lifetime',None) is None:
            raise CustomDomainUnsupported('unproved cross-thread upper allocation lifetime')
        return _adapter_cache_free(runtime,pointer,upper_record)
    if type(record_lifetime) is not _RecordTreeLifetime or getattr(region,'_adapter_cache_lifetime',None) is not None:
        raise CustomDomainUnsupported('ambiguous global allocation lifetime')
    return _record_tree_payload_free(runtime,pointer,upper_record)


class _OwnedStorage:
    """Custom-family opaque storage; never calls or records source lower CRT."""
    def __init__(self,runtime,selector,hooks,supplier):
        self.runtime,self.selector,self.hooks,self.supplier=runtime,selector,hooks,supplier
        self.epoch=selector.epoch;self.base=runtime.image_base;self.live={};self.closed=False;self.source_free_seen=[];self.storage_disposed=[]

    def _validate(self):
        if self.closed:raise InputError('custom storage is retired')
        self.selector.validate(self.runtime)
        if self.selector.epoch is not self.epoch or self.runtime.image_base!=self.base:
            raise InputError('custom storage image epoch changed')
        self.supplier.validate(self.runtime)

    def allocate(self,size,mode,entry):
        self._validate()
        if type(mode) is not int or mode not in (0,1):raise InputError('custom allocation mode must be source0 or1')
        if type(size) is not int or not 1<=size<=0x1000000:
            raise CustomDomainUnsupported('size/OOM/retry/throw policy',mode)
        self.hooks.before_allocate()
        pointer=self.supplier.take(self.runtime,size)
        if type(pointer) is not int or not 0<pointer<=(1<<64)-1-size:
            raise CustomDomainUnsupported('guest address failure/OOM policy',mode)
        try:buffer=bytearray(size)
        except (MemoryError,OverflowError) as error:raise CustomDomainUnsupported('OOM handler/retry/throw',mode) from error
        self.runtime.memory.map(pointer,buffer,name='source custom owned storage',initialized=False)
        region,offset=self.runtime.memory._span(pointer,size)
        if offset or pointer in self.live:raise InputError('custom storage address overlaps live ownership')
        self.live[pointer]=(region,size,self.epoch,threading.get_ident(),entry,mode)
        return pointer

    def free(self,pointer):
        self._validate()
        if type(pointer) is not int:raise InputError('custom free needs an actual pointer')
        record=self.live.get(pointer)
        if record is None:raise InputError('custom free requires live custom-family ownership')
        region,size,epoch,thread,entry,mode=record
        if epoch is not self.epoch:raise CustomDomainUnsupported('unproved cross-thread free transfer',mode)
        if thread!=threading.get_ident():
            upper=self.runtime._custom_allocator_backend.records.get(pointer)
            if upper is None:raise CustomDomainUnsupported('unproved cross-thread free transfer',mode)
            _cross_thread_free(self.runtime,pointer,upper)
        actual,offset=self.runtime.memory._span(pointer,size)
        if actual is not region or offset:raise InputError('custom allocation region identity changed')
        self.runtime.memory._assert_no_native_pin(pointer,size)
        self.hooks.before_free()
        self.runtime.memory.forget(pointer,size,source='B74C19.custom_invalidated')
        self.runtime.memory.unmap(pointer);region.data.release();del self.live[pointer]
        self.source_free_seen.append(record)


class _CustomBackend:
    def __init__(self,signer):
        self.runtime=signer.runtime;self.signer=signer
        self.source=self.runtime._primary_allocator_selector
        self.storage=_OwnedStorage(self.runtime,self.source,signer._custom_hook_image,_BoundGuestSupplier(signer))
        self.records={};self.closed=False;self.operation=threading.Lock()

    def dispatch(self,rva,values):
        if not self.operation.acquire(False):
            raise CustomDomainUnsupported('concurrent/reentrant whole upper allocation')
        try:return self._dispatch(rva,values)
        finally:self.operation.release()

    def _dispatch(self,rva,values):
        if self.closed:raise InputError('upper allocator backend is retired')
        if rva not in (0xB75000,0xB75029,0xB7593F,0xB758C4,0xB758ED) or len(values)!=1:
            raise InputError('unsupported whole upper allocator entry/ABI')
        issuer=getattr(self.runtime,'_primary_allocator_issuer',None)
        from .primary_windows_allocator_issuer import WindowsAllocatorIssuer
        if type(issuer) not in (ModelAllocatorIssuer, WindowsAllocatorIssuer):raise CustomDomainUnsupported('missing explicit allocator selector issuer')
        crt=issuer.choose(self.runtime)
        from .primary_worker_consumer import _invoke
        if rva in (0xB75000,0xB758C4,0xB7593F):
            size=values[0];mode=1 if rva==0xB7593F else 0
            pointer=_invoke(self.runtime,0x3E97020,size) if crt else self.storage.allocate(size,mode,rva)
            if pointer in self.records:raise InputError('upper allocation repeats a live pointer')
            region,offset=self.runtime.memory._span(pointer,size)
            if offset:raise InputError('upper allocation is not an exact storage base')
            self.records[pointer]=(region,size,self.source.epoch,threading.get_ident(),'CRT' if crt else 'CUSTOM')
            return pointer
        pointer=values[0]
        record=self.records.get(pointer)
        if record is None:raise InputError('upper delete requires its actual upper allocation family')
        region,size,epoch,thread,family=record
        if epoch is not self.source.epoch:raise CustomDomainUnsupported('unproved upper free ownership transfer')
        if thread!=threading.get_ident():_cross_thread_free(self.runtime,pointer,record)
        actual,offset=self.runtime.memory._span(pointer,size)
        if actual is not region or offset or (family=='CRT') is not crt:raise InputError('upper free region/selection/family changed')
        self.runtime.memory._assert_no_native_pin(pointer,size)
        if crt:_invoke(self.runtime,0x3E94F90,pointer)
        else:self.storage.free(pointer)
        del self.records[pointer]

    def publish_caller_queue(self,head,node):
        from .primary_caller_queue import push
        memory=self.runtime.memory;frame=sys._getframe(1)
        if frame.f_code is not push.__code__ or frame.f_locals.get('runtime') is not self.runtime or frame.f_locals.get('head')!=head or frame.f_locals.get('node')!=node:
            raise InputError('caller queue publication requires its actual Source push')
        if memory.load(head-0x60+0xD8,4)!=1:return
        if (self.closed or self.runtime.allocations.get(node)!=56 or memory.load(head,8)!=node or
                memory.load(node+8,8)!=head):
            raise InputError('caller queue node is not its committed source publication')
        begin,end,capacity=(memory.load(node+24+n,8) for n in (0,8,16))
        if not begin:return
        if not begin<=end<=capacity or (end-begin)%24 or self.runtime.allocations.get(begin)!=capacity-begin:
            raise InputError('caller queue column vector allocation changed')
        values=[]
        for address in range(begin,end,24):
            if not memory.load(address,1)&1:continue
            descriptor=tuple(memory.load(address+n,8) for n in (0,8,16));pointer=descriptor[2]
            record=self.records.get(pointer)
            if record is None or record[3]!=threading.get_ident() or record[2] is not self.source.epoch:
                raise InputError('caller queue requires its newly cloned upper String')
            region,size,epoch,thread,family=record
            if (size!=(descriptor[0]&~1) or not 0<=descriptor[1]<size or
                    any(getattr(region,name,None) is not None for name in ('_caller_queue_lifetime','_integrity_key_lifetime','_adapter_cache_lifetime','_record_tree_lifetime','_pending_payload_lifetime'))):
                raise InputError('caller queue String ownership is ambiguous')
            _caller_span_current(memory,(pointer,region,0,size,region.data))
            lower=self.storage.live.get(pointer)
            if (family=='CUSTOM' and (lower is None or lower[:4]!=record[:4])) or (family=='CRT' and lower is not None):
                raise InputError('caller queue String allocation family changed')
            values.append((address,descriptor,record,lower,region.data))
        life=_CallerQueueTransfer(self,self.source.epoch,head,_caller_span(memory,node,56),
            _caller_span(memory,begin,capacity-begin),(begin,end,capacity),tuple(values))
        life.node[1]._caller_queue_transfer=life
        for item in values:item[2][0]._caller_queue_lifetime=(life,item)

    def transfer_caller_queue(self,source,destination,first,count):
        from .primary_worker_entry import _splice_vector
        frame=sys._getframe(1);memory=self.runtime.memory
        if frame.f_code is not _splice_vector.__code__ or frame.f_locals.get('runtime') is not self.runtime:
            raise InputError('caller queue transfer requires its actual Source splice')
        node=first
        for _ in range(count):
            region,offset=memory._span(node,1)
            life=getattr(region,'_caller_queue_transfer',None)
            if life is not None:
                if (type(life) is not _CallerQueueTransfer or life.backend is not self or life.source!=source or
                        life.destination is not None or life.node[0]!=node or offset):
                    raise InputError('caller queue splice has another original publication')
                _caller_span_current(memory,life.node);_caller_span_current(memory,life.vector)
                owner=_caller_queue_owner(self.runtime,source,destination)
                life.destination=_caller_span(memory,destination,24)
                life.consumer=threading.current_thread();life.owner=owner
            node=memory.load(node+8,8)

    def publish_pending_payloads(self,node,record):
        from .primary_request_transport import dispatch
        from .primary_device_request import _DeviceRequestOwner
        from .primary_direct_scopes import PrimaryDirectScope
        from .primary_windows_allocator_issuer import WindowsAllocatorIssuer
        from .primary_windows_signer import WindowsSigner
        from .primary_host_services import GuestExitRegistrar,_ExitRecord
        from .primary_logger import _String
        runtime=self.runtime;memory=runtime.memory;frame=sys._getframe(1)
        issuer=runtime._primary_allocator_issuer
        # The explicit offline allocator domain remains thread-bound.
        if type(issuer) is ModelAllocatorIssuer and type(issuer) is not WindowsAllocatorIssuer:return
        owner=runtime.__dict__.get('_primary_device_request_owner');scope=runtime.__dict__.get('_primary_direct_scope')
        online=runtime.__dict__.get('_primary_online_producer') is not None
        if online:
            from .primary_caller_queue import _online_producer
            producer=_online_producer(runtime)
            owner=producer['owner']
        if (frame.f_code is not dispatch.__code__ or frame.f_locals.get('runtime') is not runtime or
                frame.f_locals.get('node')!=node or frame.f_locals.get('inserted')!=node or
                frame.f_locals.get('record')!=record or frame.f_locals.get('receiver')!=runtime.image_base+0x6751AB8 or
                runtime._custom_allocator_backend is not self or type(issuer) is not WindowsAllocatorIssuer or
                type(scope) is not PrimaryDirectScope or scope.runtime is not runtime or
                (scope.secondary_owner is not owner or not scope._valid_secondary() if online else
                 type(owner) is not _DeviceRequestOwner or scope.device_owner is not owner or not owner.valid())):
            raise InputError('pending payload requires its original device or online source publication')
        scope._require_live()
        if not self.operation.acquire(False):raise CustomDomainUnsupported('concurrent pending payload publication')
        try:
            if self.closed:raise InputError('pending payload allocator is retired')
            issuer.validate();host,registrar=issuer.owner,issuer.registrar
            lease=registrar.current_lease()
            if (type(host) is not WindowsSigner or host._signer is not self.signer or host._registrar is not registrar or
                    owner.service is not host._threads or owner.service._registrar is not registrar or
                    owner.lease is not lease or type(registrar) is not GuestExitRegistrar or
                    registrar._runtime is not runtime or registrar._lifecycle!='open'):
                raise InputError('pending payload original Windows service/owner changed')
            matches=[item for item in registrar._records if item.address==runtime.image_base+0xBCEDF0]
            if len(matches)!=1 or type(matches[0]) is not _ExitRecord or matches[0].status!='pending':
                raise InputError('pending payload lacks its original receiver exit record')
            sequence=frame.f_locals['sequence'];gate=runtime.image_base+0x6751AB8
            control=memory.load(gate+16,8);callback=memory.load(record+168,8)
            if (not control or memory.load(gate+8,8)!=control+24 or
                    memory.load(record,8)!=runtime.image_base+0x414B4C8 or memory.load(record+128,8)!=sequence or
                    memory.load(record+8,4)!=1 or runtime.allocations.get(record)!=0xB8 or
                    runtime.allocations.get(callback)!=48 or
                    memory.load(callback,8)!=runtime.image_base+(0x414B5E8 if online else 0x3FD7188)):
                raise InputError('pending payload original published record/callback changed')
            common=(runtime,self.source,self.source.epoch,issuer,host,registrar,matches[0],sequence,
                _pending_span(memory,gate+24,24),_pending_span(memory,control,40),
                _pending_span(memory,node,56),_pending_span(memory,record,0xB8),_pending_span(memory,callback,48))
            pending=[]
            addresses={address:((),()) for address in (record+24,record+48,record+72)}
            if online:
                from .primary_caller_queue import _nodes
                from .primary_request_transport import _online_callback_state
                _online_callback_state(runtime,callback)
                for captured in _nodes(runtime,callback+16):
                    begin,end,capacity=(memory.load(captured+offset,8) for offset in (24,32,40))
                    for address in range(begin,end,24):
                        addresses[address]=(_pending_span(memory,captured,56),_pending_span(memory,begin,capacity-begin))
            else:addresses[callback+16]=((),())
            for address,(online_node,online_vector) in addresses.items():
                value=_String.read(runtime,address)
                if not value.get(0,1)&1:continue
                descriptor=tuple(value.get(offset,8) for offset in (0,8,16));pointer=descriptor[2]
                upper=self.records.get(pointer)
                if upper is None:raise InputError('pending payload lacks its original upper allocation')
                region,size,epoch,thread,family=upper;actual,offset=memory._span(pointer,size)
                lower=self.storage.live.get(pointer)
                if (actual is not region or offset or region.address!=pointer or len(region.data)!=size or
                        epoch is not self.source.epoch or thread!=threading.get_ident() or
                        size!=(descriptor[0]&~1) or not 0<=descriptor[1]<size or (family=='CRT') is not issuer.choose(runtime) or
                        any(getattr(region,key,None) is not None for key in
                            ('_pending_payload_lifetime','_record_tree_lifetime','_adapter_cache_lifetime','_caller_queue_lifetime'))):
                    raise InputError('pending payload original publication backing/family changed')
                if family=='CUSTOM':
                    self.storage._validate()
                    if lower is None or lower[:4]!=upper[:4] or lower[4:]!=(0xB75000,0):
                        raise InputError('pending payload lacks independent custom storage')
                elif family!='CRT' or lower is not None or runtime.allocations.get(pointer)!=size:
                    raise InputError('pending payload original allocation family changed')
                life=_PendingPayloadLifetime(*common,address,descriptor,region.data,upper,lower,online_node,online_vector)
                _pending_membership(runtime,life)
                for saved in (life.control,life.record,life.callback):_check_pending_span(memory,saved)
                memory._assert_no_native_pin(pointer,size)
                pending.append((region,life))
            if len({id(region) for region,life in pending})!=len(pending):
                raise InputError('pending payload String allocations alias')
            for region,life in pending:region._pending_payload_lifetime=life
        finally:self.operation.release()

    def publish_integrity_key(self,pointer):
        from .primary_notification_integrity_files import _key
        from .primary_notification_integrity_codec import public_key
        from .primary_windows_allocator_issuer import WindowsAllocatorIssuer
        from .primary_host_services import GuestExitRegistrar, _ExitRecord
        from .primary_windows_signer import WindowsSigner
        issuer=getattr(self.runtime,'_primary_allocator_issuer',None)
        # Synthetic allocator tests retain their original thread-bound ownership.
        if type(issuer) is not WindowsAllocatorIssuer:return
        frame=sys._getframe(1);runtime=self.runtime;memory=runtime.memory;head=runtime.image_base+0x6D88EC8
        if (frame.f_code is not _key.__code__ or frame.f_locals.get('runtime') is not runtime or
                frame.f_locals.get('pointer')!=pointer or frame.f_locals.get('registration')!=0 or
                runtime._custom_allocator_backend is not self):
            raise InputError('integrity key requires its actual new source publication')
        if not self.operation.acquire(False):raise CustomDomainUnsupported('concurrent adapter cache publication')
        try:
            if self.closed:raise InputError('upper allocator backend is retired')
            issuer.validate()
            owner,registrar=issuer.owner,issuer.registrar
            if (type(owner) is not WindowsSigner or owner._signer is not self.signer or
                    type(registrar) is not GuestExitRegistrar or registrar._runtime is not runtime or
                    not registrar._bound or registrar._lifecycle!='open'):
                raise InputError('integrity key lost its source owner')
            matches=[item for item in registrar._records if item.address==runtime.image_base+0x35BDB60]
            if len(matches)!=1 or type(matches[0]) is not _ExitRecord or matches[0].status!='pending':
                raise InputError('integrity key lacks its unique pending source destructor')
            record=self.records.get(pointer)
            if record is None:raise InputError('integrity key requires upper allocation ownership')
            region,size,epoch,thread,family=record
            actual,offset=memory._span(pointer,size)
            header,header_offset=memory._span(head,24)
            lease=registrar.current_lease()
            if (lease is None or not lease.active or lease.suspended or lease.closing or
                    lease.registrar is not registrar or lease.thread_id!=threading.get_native_id() or
                    size!=len(public_key()[0]) or actual is not region or offset or region.address!=pointer or
                    len(region.data)!=size or epoch is not self.source.epoch or thread!=threading.get_ident() or
                    getattr(region,'_integrity_key_lifetime',None) is not None or
                    memory.load(head,8)!=pointer or memory.load(head+8,8)!=pointer+size or
                    memory.load(head+16,8)!=pointer+size or memory.read(pointer,size)!=public_key()[0] or
                    not memory.load(runtime.image_base+0x6D88EE0,4)&1 or
                    (family=='CRT') is not issuer.choose(runtime)):
                raise InputError('integrity key publication/backing/family changed')
            lower=self.storage.live.get(pointer)
            if family=='CUSTOM':
                self.storage._validate()
                if lower is None or lower[:4]!=record[:4] or lower[4:]!=(0xB75000,0):
                    raise InputError('integrity key requires matching custom source allocation')
            elif family!='CRT' or lower is not None:raise InputError('integrity key allocation family changed')
            memory._assert_no_native_pin(pointer,size)
            # Both layers reference this same region; attach only after every
            # upper/lower publication check succeeds, without rewriting records.
            region._integrity_key_lifetime=_IntegrityKeyLifetime(runtime,self.source,epoch,issuer,owner,registrar,
                matches[0],(header,header_offset,header.data),region.data,record,lower)
        finally:self.operation.release()

    def publish_adapter_cache_node(self,pointer):
        from .primary_device_adapters import _cache_node
        from .primary_windows_allocator_issuer import WindowsAllocatorIssuer
        from .primary_host_services import GuestExitRegistrar, _ExitRecord
        from .primary_windows_signer import WindowsSigner
        issuer=getattr(self.runtime,'_primary_allocator_issuer',None)
        # Synthetic allocator tests retain their original thread-bound ownership.
        if type(issuer) is not WindowsAllocatorIssuer:return
        frame=sys._getframe(1);runtime=self.runtime;memory=runtime.memory;head=runtime.image_base+0x677BF68
        if (frame.f_code is not _cache_node.__code__ or frame.f_locals.get('runtime') is not runtime or
                frame.f_locals.get('flags')!=3 or frame.f_locals.get('created')!=[pointer] or
                frame.f_locals.get('node')!=pointer or frame.f_locals.get('count')!=0 or
                frame.f_locals.get('tree').address!=head or runtime._custom_allocator_backend is not self):
            raise InputError('global adapter cache requires its actual new source publication')
        if not self.operation.acquire(False):raise CustomDomainUnsupported('concurrent adapter cache publication')
        try:
            if self.closed:raise InputError('upper allocator backend is retired')
            issuer.validate()
            owner,registrar=issuer.owner,issuer.registrar
            if (type(owner) is not WindowsSigner or owner._signer is not self.signer or
                    type(registrar) is not GuestExitRegistrar or registrar._runtime is not runtime or
                    not registrar._bound or registrar._lifecycle!='open'):
                raise InputError('global adapter cache lost its source owner')
            matches=[item for item in registrar._records if item.address==runtime.image_base+0x1BEA4E0]
            if len(matches)!=1 or type(matches[0]) is not _ExitRecord or matches[0].status!='pending':
                raise InputError('global adapter cache lacks its unique pending source destructor')
            record=self.records.get(pointer)
            if record is None:raise InputError('global adapter cache requires upper allocation ownership')
            region,size,epoch,thread,family=record
            actual,offset=memory._span(pointer,size)
            header,header_offset=memory._span(head,24)
            original_header=frame.f_locals.get('header')
            if (size!=72 or actual is not region or offset or region.address!=pointer or len(region.data)!=size or
                    epoch is not self.source.epoch or thread!=threading.get_ident() or
                    getattr(region,'_adapter_cache_lifetime',None) is not None or
                    (original_header[0] is not header or original_header[1]!=header_offset or original_header[2] is not header.data) or
                    memory.load(head,8)!=pointer or memory.load(head+8,8)!=pointer or memory.load(head+16,8)!=1 or
                    memory.load(pointer,8) or memory.load(pointer+8,8) or memory.load(pointer+16,8)!=head+8 or
                    memory.load(pointer+32,4)!=3 or (family=='CRT') is not issuer.choose(runtime)):
                raise InputError('global adapter cache publication/backing/family changed')
            lower=self.storage.live.get(pointer)
            if family=='CUSTOM':
                self.storage._validate()
                if lower is None or lower[:4]!=record[:4] or lower[4:]!=(0xB75000,0):
                    raise InputError('global adapter cache requires matching custom source allocation')
            elif family!='CRT' or lower is not None:raise InputError('global adapter cache allocation family changed')
            memory._assert_no_native_pin(pointer,size)
            # Both layers reference this same region; attach only after every
            # upper/lower publication check succeeds, without rewriting records.
            region._adapter_cache_lifetime=_AdapterCacheLifetime(runtime,self.source,epoch,issuer,owner,registrar,
                matches[0],(header,header_offset,header.data),region.data,record,lower)
        finally:self.operation.release()

    def publish_record_tree_payload(self,node):
        from .primary_device_records import insert_record
        from .primary_windows_allocator_issuer import WindowsAllocatorIssuer
        from .primary_windows_signer import WindowsSigner
        from .primary_host_services import GuestExitRegistrar,_ExitRecord
        runtime=self.runtime;memory=runtime.memory;head=runtime.image_base+0x6751D98
        frame=sys._getframe(1);issuer=getattr(runtime,'_primary_allocator_issuer',None)
        if (frame.f_code is not insert_record.__code__ or frame.f_locals.get('runtime') is not runtime or
                frame.f_locals.get('address')!=head or frame.f_locals.get('node')!=node or
                frame.f_locals.get('pointer')!=node or frame.f_locals.get('inserted')!=1 or
                type(issuer) is not WindowsAllocatorIssuer or runtime._custom_allocator_backend is not self):
            raise InputError('global record payload requires its actual new source publication')
        if not self.operation.acquire(False):raise CustomDomainUnsupported('concurrent record payload publication')
        try:
            if self.closed:raise InputError('upper allocator backend is retired')
            issuer.validate();owner,registrar=issuer.owner,issuer.registrar
            if (type(owner) is not WindowsSigner or owner._signer is not self.signer or
                    type(registrar) is not GuestExitRegistrar or registrar._runtime is not runtime or
                    not registrar._bound or registrar._lifecycle!='open'):
                raise InputError('global record payload lost its source owner')
            matches=[item for item in registrar._records if item.address==runtime.image_base+0xBEE430]
            if len(matches)!=1 or type(matches[0]) is not _ExitRecord or matches[0].status!='pending':
                raise InputError('global record payload lacks its unique pending source destructor')
            header,header_offset=memory._span(head,24);header=(header,header_offset,header.data)
            _record_tree_membership(runtime,node,header)
            node_region,offset=memory._span(node,64)
            if offset or node_region.address!=node or len(node_region.data)!=64:
                raise InputError('global record payload requires exact source node backing')
            descriptor=tuple(memory.load(node+40+offset,8) for offset in (0,8,16))
            capacity,length,pointer=descriptor
            record=self.records.get(pointer)
            if not capacity&1 or record is None:raise InputError('global record payload requires its long upper String allocation')
            region,size,epoch,thread,family=record
            actual,offset=memory._span(pointer,size)
            if (actual is not region or offset or region.address!=pointer or len(region.data)!=size or
                    size!=(capacity&~1) or not 0<=length<size or epoch is not self.source.epoch or
                    thread!=threading.get_ident() or (family=='CRT') is not issuer.choose(runtime) or
                    getattr(region,'_record_tree_lifetime',None) is not None or getattr(region,'_adapter_cache_lifetime',None) is not None):
                raise InputError('global record payload publication/backing/family changed')
            lower=self.storage.live.get(pointer)
            if family=='CUSTOM':
                self.storage._validate()
                if lower is None or lower[:4]!=record[:4] or lower[4:]!=(0xB75000,0):
                    raise InputError('global record payload requires matching custom source allocation')
            elif family!='CRT' or lower is not None or runtime.allocations.get(pointer)!=size:
                raise InputError('global record payload allocation family changed')
            for address,extent in ((pointer,size),(node,64),(head,24)):
                memory._assert_no_native_pin(address,extent)
            # The original upper/lower records share this region and immutable
            # publication metadata; their allocating thread is never rewritten.
            region._record_tree_lifetime=_RecordTreeLifetime(runtime,self.source,epoch,issuer,owner,registrar,matches[0],
                header,node,node_region,node_region.data,region.data,descriptor,record,lower)
        finally:self.operation.release()

    def retire_storage(self):
        if self.closed:raise InputError('custom storage retirement is already complete')
        from .primary_windows_allocator_issuer import WindowsAllocatorIssuer
        frame=sys._getframe(1)
        if frame.f_code not in (WindowsAllocatorIssuer.retire.__code__,dispose_model_allocator.__code__):
            raise InputError('custom storage disposal requires its terminal source/model lifecycle')
        if not self.operation.acquire(False):
            raise CustomDomainUnsupported('custom storage disposal during active upper operation')
        try:
            # Preflight all records before any retirement effect.
            for pointer,record in self.storage.live.items():
                actual,offset=self.runtime.memory._span(pointer,record[1])
                if actual is not record[0] or offset:raise InputError('retired custom storage identity changed')
                self.runtime.memory._assert_no_native_pin(pointer,record[1])
            # Host-model teardown after guest dtors, never reported as source B74C19 frees.
            for pointer,record in tuple(self.storage.live.items()):
                region,size=record[:2]
                actual,offset=self.runtime.memory._span(pointer,size)
                if actual is not region or offset:raise InputError('retired custom storage identity changed')
                self.runtime.memory.forget(pointer,size,source='model.custom_storage_teardown')
                self.runtime.memory.unmap(pointer);region.data.release();del self.storage.live[pointer]
                self.storage.storage_disposed.append(record)
            self.records={pointer:record for pointer,record in self.records.items() if record[4]!='CUSTOM'}
            self.closed=True;self.storage.closed=True
        finally:
            self.operation.release()


def bind_runtime_core(signer):
    from .primary_signer import PrimarySigner
    frame=sys._getframe(1)
    if type(signer) is not PrimarySigner or frame.f_code is not PrimarySigner.__init__.__code__ or frame.f_locals.get('self') is not signer:
        raise InputError('custom core requires the original constructed signer runtime')
    runtime=signer.runtime
    if getattr(runtime,'_custom_allocator_backend',None) is not None:raise InputError('custom core cannot be rebound')
    runtime._custom_allocator_backend=_CustomBackend(signer)


class _AllocatorOwner:
    def __init__(self, issuer):
        from .primary_allocator_selector import _identity
        self.observer=issuer; self.runtime=issuer.runtime; self.source=issuer.source
        self.image_base=self.runtime.image_base; self.epoch=self.source.epoch
        self.heap=self.source.heap; self.origin=issuer.origin; self.identity=_identity()

    def _command_line(self):
        self.source.require_capture(self.runtime,self)
        pointer,raw,logical,release=self.observer.capture(self)
        try:
            self.observer.validate()
            self.source.accept_input(self.runtime,self,pointer,raw,logical,release)
        except BaseException:
            release(); raise
        return pointer


class _Issuer:
    def _owner(self):
        from .primary_allocator_selector import _identity
        self.validate()
        identity=_identity()
        owner=self.owners.get(identity)
        if owner is None:
            owner=_AllocatorOwner(self)
            self.source.register(owner,self.origin)
            self.owners[identity]=owner
        return owner

    def choose(self,runtime):
        if runtime is not self.runtime:raise InputError('allocator issuer has another runtime')
        owner=self._owner()
        result=self.source.choice(runtime,owner)
        self.validate()
        return result

    def validate(self):
        if self.closed or getattr(self.runtime,'_primary_allocator_issuer',None) is not self:
            raise InputError('allocator issuer is not its live installed source')
        self.source.validate(self.runtime)
        if self.source.epoch is not self.epoch:raise InputError('allocator issuer epoch changed')
        if self.source.phase=='complete':self.source.require_origin(self.runtime,self.origin)

    def close(self):
        self.validate()
        if self.source._borrow is not None:raise InputError('allocator issuer still owns a live source borrow')
        self.closed=True;self.owners.clear()


class ModelAllocatorIssuer(_Issuer):
    """Explicit synthetic source input, never a Windows receipt."""
    def __init__(self,runtime,material,supplier):
        if sys._getframe(1).f_code is not install_model_allocator.__code__:
            raise InputError('model allocator issuer requires its explicit installer')
        from .primary_notification_files import FileSelectorMaterial
        if type(material) is not FileSelectorMaterial or material.source_kind!='synthetic-test-input':
            raise InputError('model allocator requires complete explicit synthetic material')
        backend=runtime._custom_allocator_backend
        if (getattr(supplier,'__self__',None) is not backend.storage.supplier.addresses or
                getattr(supplier,'__func__',None) is not backend.storage.supplier.supplier.__func__):
            raise InputError('model custom supplier must be explicitly bound to this actual signer address source')
        backend.storage.supplier.validate(runtime)
        self.runtime=runtime;self.source=runtime._primary_allocator_selector;self.epoch=self.source.epoch
        if self.source.phase!='fresh' or material.initial_state!=self.source.cache:
            raise InputError('model input requires its actual fresh source')
        self.material=material;self.origin='synthetic';self.closed=False;self.owners={};self.calls=0

    def capture(self,owner):
        self.validate();self.source.require_capture(self.runtime,owner)
        if self.material is None or self.calls:raise InputError('model input is one-use')
        self.calls+=1;material=self.material;raw=bytearray(material.command_line_bytes)
        def release():
            raw[:]=bytes(len(raw));raw.clear();self.material=None
        return material.command_line_pointer,raw,raw.index(0)+1,release


def install_model_allocator(runtime,material,*,supplier):
    if getattr(runtime,'_primary_allocator_issuer',None) is not None:
        raise InputError('allocator issuer cannot be rebound')
    issuer=ModelAllocatorIssuer(runtime,material,supplier)
    runtime._primary_allocator_issuer=issuer
    return issuer


def dispose_model_allocator(runtime):
    issuer=getattr(runtime,'_primary_allocator_issuer',None)
    if type(issuer) is not ModelAllocatorIssuer:raise InputError('model disposal cannot retire Windows provenance')
    issuer.validate()
    if (runtime._active_main is not None or runtime._program_calls or
            getattr(runtime,'_primary_provider_initialization_owner',None) is not None or
            getattr(runtime,'_primary_public_direct_owner',None) is not None or
            getattr(runtime,'_primary_close_direct_owner',None) is not None):
        raise InputError('model disposal requires an inactive completed guest operation')
    runtime._custom_allocator_backend.retire_storage()
    issuer.closed=True;issuer.owners.clear();issuer.material=None
