from types import SimpleNamespace
import pytest
import test_provider_cache_upper_delete as fixtures
from qq_nt_replica.primary_notification_process import parent_image, _IMPORTS
from qq_nt_replica.primary_logger import _String
from qq_nt_replica.primary_worker_consumer import _invoke
from qq_nt_replica.primary_custom_allocator import dispose_model_allocator
from qq_nt_replica.errors import InputError

@pytest.mark.parametrize('legacy',[False,True])
@pytest.mark.parametrize('crt',[False,True])
@pytest.mark.parametrize('length',[22,23,190])
def test_parent_image_construct_read_destroy(crt,length,legacy):
    r,reg=fixtures.CacheUpperDelete().fixture(crt)
    m=r.memory; backend=r._custom_allocator_backend
    value=(b'C:/MODEL/parent/' + b'x'*length)[:length]
    r._temporaries=iter([(0x218,0x7800000000,None)])
    def take(runtime,name,args):
        if name=='NtQueryInformationProcess': return 0,bytes(40)+(123).to_bytes(8,'little')
        if name=='QueryFullProcessImageNameA': return 1,(value+bytes(260-length),length.to_bytes(4,'little'))
        return 1,None
    r.notification_environment_observations=SimpleNamespace(take=take)
    destination=r._operator_new(24); unrelated=r._operator_new(64)
    construct=parent_image
    if legacy:
        import inspect
        namespace=dict(parent_image.__globals__)
        exec(inspect.getsource(parent_image).replace('_invoke(runtime, 0xB75000, capacity)',
                                                    'runtime._operator_new(capacity)'),namespace)
        construct=namespace['parent_image']
    pointer=None
    try:
        with reg.operation():
            assert construct(r,destination)==destination
            text=_String.read(r,destination)
            assert text.value()==value
            if length>=23:
                pointer=text.get(16,8)
                assert (pointer in backend.records)==(not legacy)
                assert (pointer in r.allocations)==(crt or legacy)
                assert text.get(0,8)==((length+16)&~15)|1
            else: assert not text.get(0,1)&1
            if legacy and length>=23:
                with pytest.raises(InputError): text.destroy()
                r._free_allocation(pointer)
            else: text.destroy()
            if length>=23:
                assert pointer not in backend.records
                with pytest.raises(InputError): _invoke(r,0xB75029,pointer)
            with pytest.raises(InputError): _invoke(r,0xB75029,unrelated)
    finally:
        dispose_model_allocator(r)
        for pointer in (destination,unrelated):
            if pointer in r.allocations: r._free_allocation(pointer)
