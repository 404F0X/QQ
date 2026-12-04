"""MODEL conversion collision through production records, WMI and Caller."""
import ctypes
import threading
import unittest
from unittest.mock import patch

import test_provider_cache_upper_delete as allocator_fixture
from qq_nt_replica import primary_device_records as records
from qq_nt_replica import primary_worker_consumer as consumer
from qq_nt_replica.primary_custom_allocator import dispose_model_allocator
from qq_nt_replica.primary_logger import _String, _Tree
from qq_nt_replica.primary_windows_wmi import WindowsWMIObservations
from qq_nt_replica.primary_windows_caller import WindowsCallerObservations, WindowsCallerAPIBackend
from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_memory import UnknownMemory


class ModelCaller(WindowsCallerAPIBackend):
    def __init__(self):self.calls=[]
    def _call(self,library,name,result_type,types,values):
        # Real request() validates/compresses the ABI. Only the OS call is fake.
        cp,flags,source,count,destination,capacity,*tail=values
        self.calls.append((name,cp,flags,count,bool(destination),capacity,len(tail)))
        assert name=='WideCharToMultiByte' and cp==65001 and flags==0 and count==-1
        assert tail==[None,None]
        assert ctypes.string_at(source,10)=='Name\0'.encode('utf-16-le')
        if destination is not None:ctypes.memmove(destination,b'Name\0',5)
        return 5,0
    def close(self):pass


class ModelWMI:
    def __init__(self):self.calls=[]
    def convert(self,name,args):
        self.calls.append((name,args[0],args[4],args[5]))
        assert args[0:2]==(0,0)
        if name=='MultiByteToWideChar':
            assert args[2]==b'Name\0'
            raw='Name\0'.encode('utf-16-le');count=5
        else:
            assert args[2]=='Name\0'.encode('utf-16-le')
            raw=b'Name\0';count=5
        return count,raw if args[4] else b''
    def close(self):pass


class ConversionRoute(unittest.TestCase):
    def fixture(self):
        r,reg=allocator_fixture.CacheUpperDelete().fixture()
        self.addCleanup(dispose_model_allocator,r)
        os_api=ModelCaller();os_api.kernel=object()
        caller=WindowsCallerObservations(backend=os_api)
        wmi_api=ModelWMI();wmi=WindowsWMIObservations(caller,backend=wmi_api)
        wmi.bind(r);r.worker_observations=wmi
        # Use a real constructor-provided vocabulary entry, no scope/receipt or
        # manual ownership-table insertion. Both byte encodings already collide.
        self.assertIn(b'Name\0',wmi.convertible)
        self.assertIn('Name\0'.encode('utf-16-le'),wmi.convertible)
        self.addCleanup(caller.close);self.addCleanup(wmi.close)
        return r,wmi,caller,wmi_api,os_api

    def test_production_record_ansi_string_collision_runs_all_four_phases(self):
        r,wmi,caller,wmi_api,os_api=self.fixture();m=r.memory
        schema=records._schema();field=next(x for x in schema['fields'] if x['kind']=='ansi_string')
        # A bounded projection of the real schema isolates this actual record
        # branch. Snapshot acquisition/notification are outside conversion scope.
        owner,output,version=(r._operator_new(n) for n in (32,24,6))
        m.write(owner,bytes(32),source='MODEL empty record owner')
        m.write(output,bytes(24),source='MODEL empty output tree')
        m.write(version,b'MODEL\0',source='MODEL version CString')
        m.store(owner,version,8,source='MODEL source version')
        m.store(owner+8,owner+16,8,source='MODEL empty source tree')
        m.store(output,output+8,8,source='MODEL empty output tree sentinel')
        original=consumer._invoke;boundaries=[]
        def invoke(runtime,rva,*args):
            if rva==0x2E15490:
                boundaries.append('snapshot')
                _String.construct(runtime,b'Name').write_to(args[1]+field['offset'])
                return 0
            if rva==0x1D3CF00:
                boundaries.append('snapshot_cleanup')
                _String.read(runtime,args[0]+field['offset']).destroy()
                return 0
            return original(runtime,rva,*args)
        try:
            with patch.object(records,'_schema',return_value={'fields':[schema['fields'][0],field]}), \
                    patch.object(records,'_locked_singleton',return_value=0x1234), \
                    patch.object(records,'process_age',return_value=0), \
                    patch.object(consumer,'_invoke',side_effect=invoke):
                self.assertEqual(records.produce(r,owner,output),0)
            actual={m.load(node+32,4):_String.read(r,node+40).value() for node in _Tree(r,output).nodes()}
            self.assertEqual(actual,{0:b'MODEL',field['key']:b'Name'})
            self.assertEqual(boundaries,['snapshot','snapshot_cleanup'])
            self.assertEqual(wmi_api.calls,[('MultiByteToWideChar',0,False,0),('MultiByteToWideChar',0,True,5)])
            self.assertEqual(os_api.calls,[('WideCharToMultiByte',65001,0,-1,False,0,2),
                                           ('WideCharToMultiByte',65001,0,-1,True,5,2)])
            self.assertEqual([x['api'] for x in caller.records],['WideCharToMultiByte','WideCharToMultiByte'])
            self.assertEqual([name for name,result in wmi.events],['MultiByteToWideChar','MultiByteToWideChar'])
            self.assertEqual(r._device_arrays,{})
        finally:
            records._destroy_record_tree(r,m.load(owner+16,8))
            consumer._destroy_tree(r,output)
            for pointer in (version,output,owner):r._free_allocation(pointer)

    def test_wmi_cp0_stays_owned_and_bad_owned_arguments_stay_errors(self):
        r,wmi,caller,wmi_api,os_api=self.fixture();wide='Name\0'.encode('utf-16-le')
        self.assertEqual(wmi.take(r,'WideCharToMultiByte',(0,0,wide,-1,False,0,0,0)),(5,b''))
        self.assertEqual(wmi.take(r,'WideCharToMultiByte',(0,0,wide,-1,True,5,0,0)),(5,b'Name\0'))
        self.assertEqual(len(wmi_api.calls),2);self.assertFalse(os_api.calls)
        for args in ((0,0,wide,-1,False,0), (0,1,wide,-1,False,0,0,0),
                     (0,0,wide,-1,1,0,0,0), (0,0,wide,-1,False,8193,0,0),
                     (0,0,wide,99,False,0,0,0), (0,0,wide,-1,False,0,1,0)):
            with self.subTest(args=args):
                with self.assertRaises(InputError):wmi.take(r,'WideCharToMultiByte',args)
        self.assertEqual(len(wmi_api.calls),2);self.assertFalse(caller.records)

    def test_foreign_bad_conversion_and_owner_are_not_success(self):
        r,wmi,caller,wmi_api,os_api=self.fixture();wide='Name\0'.encode('utf-16-le')
        for args in ((1252,0,wide,-1,False,0,0,0), (65001,1,wide,-1,False,0,0,0),
                     (65001,0,wide,99,False,0,0,0), (65001,0,wide,-1,True,0,0,0),
                     (65001,0,wide,-1,False,0,1,0), (65001,0,wide,-1,False,-1,0,0),
                     (65001,0,wide,-1,1,0,0,0)):
            with self.subTest(args=args):
                with self.assertRaises(InputError):wmi.take(r,'WideCharToMultiByte',args)
        self.assertFalse(os_api.calls);self.assertFalse(wmi_api.calls)
        from qq_nt_replica.primary_device_collector import _converted_hardware
        source=r._operator_new(24)
        try:
            _String.construct(r,b'Name').write_to(source)
            r.memory.forget(source+2,1,source='MODEL missing actual input byte')
            with self.assertRaises(UnknownMemory):_converted_hardware(r,source)
        finally:r._free_allocation(source)
        self.assertFalse(os_api.calls);self.assertFalse(wmi_api.calls)
        args=(65001,0,wide,-1,False,0,0,0)
        with self.assertRaises(InputError):wmi.take(object(),'WideCharToMultiByte',args)
        errors=[]
        def worker():
            try:wmi.take(r,'WideCharToMultiByte',args)
            except BaseException as error:errors.append(error)
        thread=threading.Thread(target=worker);thread.start();thread.join(2)
        self.assertFalse(thread.is_alive());self.assertEqual(len(errors),1);self.assertIsInstance(errors[0],InputError)
        self.assertFalse(os_api.calls)


if __name__=='__main__':unittest.main()
