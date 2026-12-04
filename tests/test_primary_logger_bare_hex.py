import hashlib,unittest
from unittest.mock import patch
from test_primary_client_configuration_request import signer
from qq_nt_replica import primary_logger as log, primary_request_startup as startup
from qq_nt_replica.primary_worker_consumer import _invoke

class ColdRepair(unittest.TestCase):
    def fixture(self):
        from qq_nt_replica.primary_custom_allocator import install_model_allocator
        from qq_nt_replica.primary_notification_files import FileSelectorMaterial
        s=signer();r=s.runtime
        raw=b'explicit-model-custom\0';p=0x7600000000;initial=b'\0\0'
        m=FileSelectorMaterial(initial,p,raw,'synthetic-test-input','explicit-model',hashlib.sha256(initial+p.to_bytes(8,'little')+raw).hexdigest())
        install_model_allocator(r,m,supplier=s.addresses.allocation)
        return r
    def test_bare_hex_options_strict_and_sink(self):
        from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
        from qq_nt_replica.primary_memory import UnknownMemory
        r=self.fixture();m=r.memory;b=r.image_base
        for options in (0,0x18,0x24):
            m.store(b+0x6749CC0,options,8,source='test')
            for arg,want in ((0,b'0'),(0xABCDEF,b'abcdef'),(0x10000000A,b'a')):
                self.assertEqual(log._format(r,b'IW initialize : 0x%x',(arg,)),b'IW initialize : 0x'+want)
        for options in (0x18,0x24):
            m.store(b+0x6749CC0,options,8,source='test')
            for fmt in (b'%#x',b'%2x',b'%.2x',b'%lx'):
                with self.assertRaises(PrimarySemanticUnavailable):log._format(r,fmt,(1,))
            for args in ((),(None,),(True,)):
                with self.assertRaises(UnknownMemory):log._format(r,b'%x',args)
        seen=[];target=0x12345;m.store(b+0x677BD88,target,8,source='test')
        r.logger_output=log.LoggerOutput(target,lambda *args:seen.append(args) or ())
        with patch.object(log,'feature',return_value=1):
            self.assertIsNone(log.log(r,b'file.cc',1,b'IW initialize : 0x%x',b'tag',2,0x80004005))
        self.assertIn(b'IW initialize : 0x80004005',seen[0][0])
    def test_registry_lstatus_long_template_pointer_and_sink(self):
        r=self.fixture();m=r.memory;b=r.image_base
        name=b'installStatus';pointer=r._operator_new(len(name)+1)
        m.write(pointer,name+b'\0',source='MODEL registry value name')
        template=b'delete %s, error: %ld';expected=b'delete installStatus, error: 2'
        for options in (0,0x18,0x24):
            with self.subTest(options=options):
                m.store(b+0x6749CC0,options,8,source='MODEL actual printf options')
                actual=log._format(r,template,(pointer,2))
                self.assertEqual(actual,expected)
                self.assertEqual(len(actual),30)
        seen=[];target=0x12345;m.store(b+0x677BD88,target,8,source='MODEL logger callback')
        r.logger_output=log.LoggerOutput(target,lambda *args:seen.append(args) or ())
        with patch.object(log,'feature',return_value=1):
            self.assertIsNone(log.log(r,b'win_regedit.cpp',114,template,b'tag',2,pointer,2))
        self.assertTrue(seen[0][0].endswith(expected))
        r._free_allocation(pointer)

    def test_long_signed32_count_and_finite_domain_remains_strict(self):
        from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
        from qq_nt_replica.primary_memory import UnknownMemory
        r=self.fixture();m=r.memory;b=r.image_base
        cases=((-1,b'-1',2),(0x80000000,b'-2147483648',11),
               (0xFFFFFFFF,b'-1',2),(0x100000002,b'2',1),
               (0xFFFFFFFF80000000,b'-2147483648',11),(0x7FFFFFFF,b'2147483647',10))
        for options in (0x18,0x24):
            m.store(b+0x6749CC0,options,8,source='MODEL actual printf options')
            for argument,want,count in cases:
                with self.subTest(options=options,argument=argument):
                    actual=log._format(r,b'%ld',(argument,))
                    self.assertEqual((actual,len(actual)),(want,count))
            for arguments in ((),(None,),(True,),(2.0,),(b'2',)):
                with self.subTest(options=options,arguments=arguments):
                    with self.assertRaises(UnknownMemory):log._format(r,b'%ld',arguments)
            for template in (b'%lx',b'%ls',b'%lld',b'%li',b'%lu',b'%+ld',b'% ld',b'%0ld',b'%2ld',b'%.2ld'):
                with self.subTest(options=options,template=template):
                    with self.assertRaises(PrimarySemanticUnavailable):log._format(r,template,(2,))

    def test_material_filetime_unsigned64_and_existing_random_unsigned32(self):
        from qq_nt_replica.primary_custom_allocator import dispose_model_allocator
        from qq_nt_replica.primary_memory import UnknownMemory
        from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
        r=self.fixture();self.addCleanup(dispose_model_allocator,r)
        for options in (0x18,0x24):
            r.memory.store(r.image_base+0x6749CC0,options,8,source='MODEL actual printf options')
            cases=((0x123456789ABCDEF0,b'123456789ABCDEF0',16),
                   (0xFFFFFFFFFFFFFFFF,b'FFFFFFFFFFFFFFFF',16),
                   (0x10000000000000002,b'2',1),(-1,b'FFFFFFFFFFFFFFFF',16),(0,b'0',1))
            for value,want,count in cases:
                with self.subTest(options=options,value=value):
                    actual=log._format(r,b'%llX',(value,))
                    self.assertEqual((actual,len(actual)),(want,count))
            self.assertEqual(log._format(r,b'%X',(0x100000002,)),b'2')
            self.assertEqual(log._format(r,b'%X',(0xFFFFFFFF,)),b'FFFFFFFF')
            for arguments in ((),(None,),(True,),(2.0,),(b'2',)):
                with self.assertRaises(UnknownMemory):log._format(r,b'%llX',arguments)
            for template in (b'%lld',b'%llu',b'%lX',b'%I64X',b'%+llX',b'% llX',
                             b'%#llX',b'%0llX',b'%16llX',b'%016llX',b'%.16llX'):
                with self.subTest(options=options,template=template):
                    with self.assertRaises(PrimarySemanticUnavailable):log._format(r,template,(2,))
        r.memory.store(r.image_base+0x6D8E630,1,4,source='MODEL unsupported locale')
        with self.assertRaises(PrimarySemanticUnavailable):log._format(r,b'%llX',(2,))

    def test_production_generate_material_model_exact_time_random_hardware(self):
        from types import SimpleNamespace as NS
        from qq_nt_replica import primary_device_collector as material
        from qq_nt_replica.primary_custom_allocator import dispose_model_allocator
        r=self.fixture();self.addCleanup(dispose_model_allocator,r)
        r.memory.store(r.image_base+0x6749CC0,0x24,8,source='MODEL actual printf options')
        r._filetimes=iter((0x123456789ABCDEF0,))
        source,destination=r._operator_new(24),r._operator_new(24)
        self.addCleanup(r._free_allocation,destination);self.addCleanup(r._free_allocation,source)
        log._String.construct(r,b'MODEL-HW').write_to(source)
        conversions=[];random_calls=[]
        def observed(runtime,name,args):
            self.assertIs(runtime,r);conversions.append((name,args[4],args[5]))
            if name=='MultiByteToWideChar':
                self.assertEqual(args[:4],(0,0,b'MODEL-HW\0',-1))
                raw='MODEL-HW\0'.encode('utf-16-le')
                return len(raw)//2,raw if args[4] else b''
            if name=='WideCharToMultiByte':
                self.assertEqual(args[:4],(65001,0,'MODEL-HW\0'.encode('utf-16-le'),-1))
                return 9,b'MODEL-HW\0' if args[4] else b''
            raise AssertionError('unapproved MODEL API: '+name)
        r.worker_observations=NS(take=observed)
        def invoke(runtime,rva,*values):
            # Only the random_device OS-input boundary is synthetic. Source MT,
            # formatting, conversion flow, String append/move/destruction are real.
            if rva in (0x7602D0,0x7603B0,0x28F0):
                random_calls.append(rva)
                return 42 if rva==0x7603B0 else 0
            return _invoke(runtime,rva,*values)
        try:
            with patch.object(material,'_invoke',side_effect=invoke):
                self.assertEqual(material.generate_material(r,destination,source),destination)
            self.assertEqual(log._String.read(r,destination).value(),
                             b'123456789ABCDEF0-5FE1DC66-MODEL-HW')
            self.assertEqual(random_calls,[0x7602D0,0x7603B0,0x28F0])
            self.assertEqual(conversions,[('MultiByteToWideChar',False,0),('MultiByteToWideChar',True,9),
                                          ('WideCharToMultiByte',False,0),('WideCharToMultiByte',True,9)])
            self.assertEqual(r._device_arrays,{})
        finally:log._String.read(r,destination).destroy()

    def test_request_constructor_tree_upper_family_and_long_strings(self):
        r=self.fixture();m=r.memory;b=r.image_base
        def invoke(runtime,rva,*values):
            if rva in (0xB75000,0xB75029):return _invoke(runtime,rva,*values)
            return 0
        with patch('qq_nt_replica.primary_client_configuration_startup.constructor_enter',return_value={'private_stage':None,'registrations':[]}),patch.object(startup,'_invoke',side_effect=invoke):
            startup.construct(r)
        # Actual constructor has an inline sentinel at head+8, not an allocated header.
        head=b+0x677D030;root=m.load(head+8,8);self.assertTrue(root)
        table=log._Tree(r,head)
        for key in (0x100000,0x200000,0x300000):
            def initialize(node):
                m.store(node+32,key,4,source='test')
                log._String.construct(r,b'long-value-'*8).write_to(node+40)
            table.insert(key,64,initialize)
        live=set(r._custom_allocator_backend.storage.live)
        nodes=[]
        def walk(node):
            if node:
                walk(m.load(node,8));walk(m.load(node+8,8));nodes.append(node)
        walk(m.load(head+8,8));self.assertGreaterEqual(len(nodes),3)
        for node in nodes:self.assertNotIn(node,r.allocations)
        with self.assertRaises(Exception):r._free_allocation(nodes[0])
        strings=[m.load(node+56,8) for node in nodes if m.load(node+40,1)&1]
        storage=r._custom_allocator_backend.storage
        with patch.object(storage,'free',wraps=storage.free) as free:
            startup.invoke(r,0x1C54B50,())
        freed=[call.args[0] for call in free.call_args_list]
        for pointer in nodes+strings:
            self.assertEqual(freed.count(pointer),1)
            self.assertNotIn(pointer,r._custom_allocator_backend.records)
        from qq_nt_replica.primary_device_records import _destroy_record_tree
        lower=r._operator_new(64);m.write(lower,bytes(64),source='test lower node')
        log._String.construct(r,b'inline').write_to(lower+40)
        with self.assertRaises(Exception):_invoke(r,0xB75029,lower)
        self.assertIn(lower,r.allocations)
        _destroy_record_tree(r,lower)
        self.assertNotIn(lower,r.allocations)
        self.assertTrue(set(nodes).isdisjoint(r._custom_allocator_backend.storage.live))
        self.assertLess(len(r._custom_allocator_backend.storage.live),len(live))

    def test_lower_uint64_diagnostic_and_integrity_format_domain(self):
        from qq_nt_replica.primary_memory import UnknownMemory
        from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
        r=self.fixture()
        marker=log.UnobservedUInt64('integrity_frame+0x30','no preceding source write')
        for options in (0,0x18,0x24):
            r.memory.store(r.image_base+0x6749CC0,options,8,source='MODEL options')
            for arg,want in ((-1,b'ffffffffffffffff'),(0x10000000000000002,b'2'),(marker,b'<unobserved>')):
                self.assertEqual(log._format(r,b'%llx',(arg,)),want)
            for args in ((),(None,),(True,),(b'unknown',),(object(),)):
                with self.assertRaises(UnknownMemory):log._format(r,b'%llx',args)
            for fmt,args,want in ((b'%llx, %llx',(1,2),b'1, 2'),(b'%x',(42,),b'2a'),(b'%d',(2,),b'2'),(b'%s',(b'name',),b'name'),(b'%s, %s, %s, %s, %s',(b'a',)*5,b'a, a, a, a, a'),(b'is wrapper',(),b'is wrapper')):
                self.assertEqual(log._format(r,fmt,args),want)
            for fmt in (b'%x',b'%s',b'%llX'):
                with self.assertRaises(UnknownMemory):log._format(r,fmt,(marker,))
