"""Fixed cache secure-format MODEL; no shell, filesystem or native operations."""
import unittest
from types import SimpleNamespace as NS
from unittest.mock import patch

import test_provider_cache_upper_delete as allocator_fixture
from qq_nt_replica import primary_device_cache as cache
from qq_nt_replica.primary_custom_allocator import dispose_model_allocator
from qq_nt_replica.primary_memory import UnknownMemory
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
from qq_nt_replica.errors import InputError


def wide(text):return text.encode('utf-16-le',errors='surrogatepass')


class CacheFormat(unittest.TestCase):
    def fixture(self,options=0x24,locale=0,folder='C:\\Users\\MODEL'):
        r,reg=allocator_fixture.CacheUpperDelete().fixture()
        self.addCleanup(dispose_model_allocator,r)
        r.memory.store(r.image_base+0x6749CC0,options,8,source='MODEL actual printf options')
        r.memory.store(r.image_base+0x6D8E630,locale,4,source='MODEL actual locale selector')
        calls=[]
        def take(runtime,name,args):
            self.assertIs(runtime,r);calls.append((name,args))
            if name=='SHGetFolderPathW':
                self.assertEqual(args,(0,26,0,0,260))
                return 0,wide(folder)+bytes(2)
            if name=='PathFileExistsW':return 1,b''
            raise AssertionError('MODEL attempted unapproved API: '+name)
        r.worker_observations=NS(take=take)
        return r,calls

    def test_a8_options24_preserves_whole_api_prefix_and_cache_filename(self):
        folder='C:\\目录\\😀'
        r,calls=self.fixture(folder=folder)
        context=cache._cache_format_context(r)
        self.assertEqual(context[:2],(0x24,0))
        value,success=cache._project_cache_folder(0,wide(folder)+bytes(2),context)
        self.assertEqual((value,success),(wide(folder+'\\Tencent\\libsdk\\'),1))
        destination=r._operator_new(24)
        r.memory.write(destination,bytes(24),source='MODEL empty WideString')
        try:
            self.assertEqual(cache.cache_filename(r,0,destination),1)
            self.assertEqual(cache._WideString.read(r,destination).value(),wide(folder+'\\Tencent\\libsdk\\Seconfig.dat'))
            self.assertEqual(calls,[('SHGetFolderPathW',(0,26,0,0,260)),
                ('PathFileExistsW',(value+bytes(2),)),
                ('PathFileExistsW',(value+wide('Seconfig.dat')+bytes(2),))])
        finally:
            cache._WideString.read(r,destination).destroy()
            r._free_allocation(destination)

    def test_actual_options_and_nonzero_locale_wide_branches(self):
        r,calls=self.fixture(folder='D:\\😀')
        for options,locale in ((4,0),(4,19),(0x24,0),(0x24,0xFFFFFFFF)):
            with self.subTest(options=options,locale=locale):
                r.memory.store(r.image_base+0x6749CC0,options,8,source='MODEL actual options update')
                r.memory.store(r.image_base+0x6D8E630,locale,4,source='MODEL actual locale update')
                self.assertEqual(cache._cache_format_context(r)[:2],(options,locale))
                folder,result=cache._folder(r)
                try:self.assertEqual((folder.value(),result),(wide('D:\\😀\\Tencent\\libsdk\\'),1))
                finally:folder.destroy()
        r.memory.store(r.image_base+0x6749CC0,0x20,8,source='MODEL unsupported options')
        with self.assertRaises(PrimarySemanticUnavailable):cache._folder(r)

    def test_zero_options_preserves_old_narrow_buffer_interpretation(self):
        r,calls=self.fixture(options=0,folder='C:\\Profile')
        folder,result=cache._folder(r)
        try:self.assertEqual((folder.value(),result),(wide('C\\Tencent\\libsdk\\'),1))
        finally:folder.destroy()
        # Prior r55 Chinese fixture widens its raw nonzero bytes until byte-NUL;
        # it is a separate narrow domain, never the new UTF16 wide branch.
        raw=wide('中文用户')+bytes(2)
        old_narrow=b''.join(bytes((value,0)) for value in raw.split(bytes(1),1)[0])
        self.assertEqual(cache._project_cache_folder(0,raw,cache._cache_format_context(r)),
                         (old_narrow+wide('\\Tencent\\libsdk\\'),1))
        r.memory.store(r.image_base+0x6D8E630,1,4,source='MODEL unsupported narrow locale')
        with self.assertRaises(PrimarySemanticUnavailable):cache._folder(r)

    def test_wchar_output259_fit260_stops_without_fake_secure_error(self):
        for units in (243,244):
            # Prefix A + 121 surrogate pairs =243 units; suffix is16 units.
            directory='A'+'😀'*121+('B' if units==244 else '')
            r,calls=self.fixture(folder=directory)
            if units==243:
                folder,result=cache._folder(r)
                try:
                    self.assertEqual(result,1)
                    self.assertEqual(len(folder.value())//2,259)
                    self.assertEqual(folder.value(),wide(directory+'\\Tencent\\libsdk\\'))
                finally:folder.destroy()
            else:
                with self.assertRaisesRegex(PrimarySemanticUnavailable,'secure path overflow'):cache._folder(r)
            self.assertEqual([name for name,args in calls],['SHGetFolderPathW'])

    def test_hresult_unknown_terminator_malformed_and_mutated_format(self):
        r,calls=self.fixture()
        for result,raw,error in ((0,b'A\0',UnknownMemory),(0,b'A',InputError),(0,b'X'*522,InputError)):
            with self.subTest(result=result,raw_length=len(raw)):
                r.worker_observations=NS(take=lambda *args:(result,raw))
                with patch.object(cache,'_cache_format_context',side_effect=AssertionError('must validate original API input first')):
                    with self.assertRaises(error):cache._folder(r)
        r.worker_observations=NS(take=lambda *args:(0x80004005,b''))
        with patch.object(cache,'_cache_format_context',side_effect=AssertionError('failed HRESULT must not read context')):
            folder,result=cache._folder(r)
        try:self.assertEqual((folder.value(),result),(b'',0))
        finally:folder.destroy()
        r.worker_observations=NS(take=lambda *args:(0,b'\0\0'))
        folder,result=cache._folder(r)
        try:self.assertEqual((folder.value(),result),(wide('\\Tencent\\libsdk\\'),1))
        finally:folder.destroy()
        r.memory.write(r.image_base+0x4904E18,wide('%sX'),source='MODEL mutated actual format')
        with self.assertRaises(PrimarySemanticUnavailable):cache._folder(r)


if __name__=='__main__':unittest.main()
