import pytest
import test_provider_cache_upper_delete as fixtures
from qq_nt_replica.primary_custom_allocator import dispose_model_allocator
from qq_nt_replica.primary_worker_consumer import _invoke
from qq_nt_replica.primary_logger import _String
from qq_nt_replica.primary_request_manager import raw_rehash
from qq_nt_replica.primary_client_configuration import copy_set, destroy_set
from qq_nt_replica.primary_super_reporter import _snapshot_insert, destroy_snapshot

@pytest.mark.parametrize('crt',[False,True])
def test_shared_bucket_set_and_snapshot_consumers(crt):
    r,reg=fixtures.CacheUpperDelete().fixture(crt,primary_backend='reference');m=r.memory
    address=0x7800000000
    def temporary(size):
        nonlocal address
        result=size,address,None;address+=0x10000;return result
    r._temporaries=temporary
    tables=[r._operator_new(40) for _ in range(4)]
    key=r._operator_new(24);out=r._operator_new(16)
    for table in tables:
        m.write(table,bytes(40),source='MODEL empty table');m.store(table+32,0x3f800000,4,source='MODEL load factor')
    records=set(r._custom_allocator_backend.records)
    try:
        with reg.operation():
            for index in range(5):
                text=_String.construct(r,('long MODEL set key quoted|%d'%index).encode());text.write_to(key)
                _invoke(r,0x92FAA,tables[0],out,key);text.destroy()
            original_count=m.load(tables[0]+24,8);assert original_count==5
            for count in (17,7,32):
                old=m.load(tables[0],8);raw_rehash(r,tables[0],count)
                assert old not in r._custom_allocator_backend.records
                assert m.load(tables[0]+8,8)==count
                nodes=[];node=m.load(tables[0]+16,8)
                while node: nodes.append(node);node=m.load(node,8)
                assert len(nodes)==5
                for node in nodes:
                    from qq_nt_replica.primary_sdk_records import _index
                    slot=_index(m.load(node+8,8),count)
                    predecessor=m.load(m.load(tables[0],8)+8*slot,8)
                    assert predecessor and m.load(predecessor,8) in nodes
                    assert _index(m.load(m.load(predecessor,8)+8,8),count)==slot
            copy_set(r,tables[1],tables[0]);assert m.load(tables[1]+24,8)==5
            destroy_set(r,tables[1]);destroy_set(r,tables[0])
            # Rehash-to-zero on an actually empty table, after real node destruction.
            raw_rehash(r,tables[3],4);old=m.load(tables[3],8)
            raw_rehash(r,tables[3],0);assert m.load(tables[3],8)==0
            assert old not in r._custom_allocator_backend.records
            _snapshot_insert(r,tables[2],b'long MODEL snapshot key quoted|value',(b'sequence'*5,1,b'data'*15,1,b'command'*8))
            assert m.load(tables[2]+24,8)==1
            destroy_snapshot(r,tables[2])
            assert set(r._custom_allocator_backend.records)==records
    finally:
        dispose_model_allocator(r)
        for pointer in tuple(r.allocations):
            r._free_allocation(pointer)

@pytest.mark.parametrize('crt',[False,True])
def test_vector_publish_backing_and_registered_integrity_key(crt):
    from qq_nt_replica.primary_notification_collectors import grow_push_copy,publish
    from qq_nt_replica.primary_notification_integrity_files import _key
    r,reg=fixtures.CacheUpperDelete().fixture(crt,primary_backend='reference');m=r.memory
    vector,scene,event,item=(r._operator_new(size) for size in (24,24,24,24))
    m.write(vector,bytes(24),source='MODEL empty module vector')
    baseline=set(r._custom_allocator_backend.records)
    try:
        with reg.operation():
            for index in range(6):
                value=_String.construct(r,('MODEL long module quoted|%d'%index).encode());value.write_to(item)
                old=m.load(vector,8);grow_push_copy(r,vector,item);value.destroy()
                if old and old!=m.load(vector,8): assert old not in r._custom_allocator_backend.records
            backing=m.load(vector,8);assert backing in r._custom_allocator_backend.records
            _String.construct(r,b'message MODEL ownership consumption').write_to(scene)
            _String.construct(r,b'event MODEL long value').write_to(event)
            publish(r,0,scene,event,vector)
            assert backing not in r._custom_allocator_backend.records
            assert set(r._custom_allocator_backend.records)==baseline
            before=len(reg._records);_key(r)
            pointer=m.load(r.image_base+0x6D88EC8,8)
            assert pointer in r._custom_allocator_backend.records
            assert len(reg._records)==before+1
        reg.close()
        assert pointer not in r._custom_allocator_backend.records
    finally:
        dispose_model_allocator(r)
        for pointer in tuple(r.allocations): r._free_allocation(pointer)
