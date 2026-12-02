"""Whole parent, explicitly synthetic OS inputs; source ownership code stays real."""
from types import SimpleNamespace
import json
import pytest
import test_provider_cache_upper_delete as fixtures
from qq_nt_replica.primary_custom_allocator import dispose_model_allocator
from qq_nt_replica.primary_notification_parent import produce_parent, _KEYWORDS
from qq_nt_replica.primary_logger import _String
from qq_nt_replica.primary_notification_accounts import IniApiReply, IniRawWrite
from qq_nt_replica.primary_notification_collectors import AccountsObservations, AccountsApiReply
from qq_nt_replica.primary_notification_vectors import ParentObservation, ParentWrite
from qq_nt_replica.primary_device_integrity import IntegrityObservation
from qq_nt_replica.primary_worker_consumer import _invoke

def parent_fixture(crt):
    r,reg=fixtures.CacheUpperDelete().fixture(crt,primary_backend='reference')
    m=r.memory; frames=[]; address=0x7800000000
    def temporary(size):
        nonlocal address
        result=(size,address,None);frames.append(address);address+=0x10000
        return result
    r._temporaries=temporary
    class Ini:
        def take(self,r,name,args):
            assert name in ('SHGetSpecialFolderPathA','GetPrivateProfileStringA')
            raw=b'C:/MODEL' if name=='SHGetSpecialFolderPathA' else b'C:/MODEL/accounts'
            return IniApiReply(1,(IniRawWrite(0,raw+b'\0'),))
    class Accounts(AccountsObservations):
        def __init__(self): super().__init__(())
        def take(self,r,name,args):
            if name=='SHGetFolderPathA': return AccountsApiReply(1,())
            if name=='FindFirstFileA':
                data=bytearray(320);data[0]=16;data[44:51]=b'123456\0'
                return AccountsApiReply(1,(IniRawWrite(0,bytes(data)),))
            assert name in ('FindNextFileA','FindClose')
            return AccountsApiReply(int(name=='FindClose'),())
    command=b'MODEL long command "quoted|value" '+_KEYWORDS[0]
    command_pointer=r._operator_new(len(command)+1);m.write(command_pointer,command+b'\0',source='MODEL command')
    class Parent:
        def take(self,r,name,args):
            def reply(result,writes=()): return ParentObservation(name,args,result,writes)
            if name=='EnumWindows':
                _invoke(r,args[0]-r.image_base,101,args[1]);return reply(1)
            if name=='GetCommandLineA': return reply(command_pointer)
            if name=='GetCurrentDirectoryA': return reply(8,(ParentWrite(args[1],b'C:/MODEL\0'),))
            if name in ('CreateToolhelp32Snapshot','CloseHandle','GetCurrentProcessId','IsWindowVisible'): return reply(123)
            if name=='GetWindowThreadProcessId': return reply(1,(ParentWrite(args[1],(123).to_bytes(4,'little')),))
            if name in ('GetWindowTextA','GetClassNameA'):
                raw=b'MODEL long window "title|value"' if name=='GetWindowTextA' else b'QtMODELClass'
                return reply(len(raw),(ParentWrite(args[1],raw+b'\0'),))
            if name=='Process32FirstW':
                data=bytearray(0x238);raw=('\u6c49MODEL long process quoted|value').encode('utf-16le')+bytes(2);data[44:44+len(raw)]=raw
                return reply(1,(ParentWrite(args[1],bytes(data)),))
            if name=='Process32NextW': return reply(0)
            if name=='PathRemoveExtensionW': return reply(None)
            raise AssertionError('missing MODEL parent API '+name)
    class Environment:
        def take(self,r,name,args):
            if name in ('GetModuleHandleW','GetProcAddress','GetCurrentProcess','OpenProcess','CloseHandle'): return 1,None
            if name=='NtQueryInformationProcess': return 0,bytes(40)+(123).to_bytes(8,'little')
            if name=='QueryFullProcessImageNameA':
                raw=b'C:/MODEL/long parent "image|value".exe';return 1,(raw+bytes(260-len(raw)),len(raw).to_bytes(4,'little'))
            if name=='GetModuleHandleA': return 0,None
            if name=='GetModuleFileNameW': return 0,bytes(520)
            raise AssertionError('missing MODEL environment API '+name)
    class Integrity:
        def take(self,r,name,args):
            from qq_nt_replica.primary_logger import _cstring
            assert name in ('GetModuleHandleA','GetProcAddress')
            result=0 if name=='GetModuleHandleA' and _cstring(r,args[0]) in (b'QQNT.dll',b'wrapper.node') else 0x100000
            return IntegrityObservation(name,args,result)
        def read_loaded(self,r,address,size): return bytes(size)
    class Conversions:
        def take(self,r,name,args):
            assert name in ('WideCharToMultiByte','MultiByteToWideChar')
            raw=args[2];wide=name=='WideCharToMultiByte'
            output=raw.decode('utf-16le').encode('utf-8') if wide else raw.decode('utf-8').encode('utf-16le')
            return len(output)//(1 if wide else 2),output if args[4] else b''
    r.notification_ini_observations=Ini();r.notification_accounts_observations=Accounts()
    r.notification_parent_observations=Parent();r.notification_environment_observations=Environment()
    r.device_integrity_observations=Integrity();r.worker_observations=Conversions()
    from qq_nt_replica.primary_notification_static_initializers import initialize_supported
    with reg.operation(): initialize_supported(r)
    from qq_nt_replica.primary_worker_loop import _ensure_logger
    with reg.operation(): _ensure_logger(r)
    return r, reg, frames, command, command_pointer


@pytest.mark.parametrize('crt',[False,True])
def test_complete_parent_lifetime(crt):
    r, reg, frames, command, command_pointer = parent_fixture(crt)
    m = r.memory
    output=r._operator_new(24);before=set(r.allocations);records=set(r._custom_allocator_backend.records)
    try:
        with reg.operation():
            assert produce_parent(r,output)==output
            value=_String.read(r,output);parsed=json.loads(value.value())
            assert parsed['1']=='[123456]'
            assert parsed['8']==command.decode('utf-8').replace('"','\\"').replace('|',' ')
            for offset in (0x6D865B8,0x6D86588,0x6D865E8):
                assert parsed[_String.read(r,r.image_base+offset).value().decode()]
            assert parsed['3']!='[]' and parsed['5']!='[]'
            image_key=_String.read(r,r.image_base+0x6D86600).value().decode()
            assert parsed[image_key]=='C:/MODEL/long parent "image value".exe'
            assert 'title-value' in parsed['5']
            from qq_nt_replica.primary_notification_vectors import _feature
            assert _feature(r,22)==1
            assert '|' not in value.value().decode()
            assert not any(region.address in frames for region in m._region_snapshot())
            value.destroy()
            assert '_notification_parent_claim' not in r.__dict__
            assert '_notification_mandatory_claim' not in r.__dict__
            persistent=m.load(r.image_base+0x6751D70,8)
            assert set(r._custom_allocator_backend.records)-records=={persistent}
            assert records<=set(r._custom_allocator_backend.records)
            assert (persistent in r.allocations)==crt
            assert set(r.allocations)-before==({persistent} if crt else set())
            assert before<=set(r.allocations)
    finally:
        dispose_model_allocator(r)
        for pointer in tuple(r.allocations):
            if pointer not in before or pointer in (output,command_pointer): r._free_allocation(pointer)
        for region in tuple(m._region_snapshot()):
            if region.address in frames: m.unmap(region.address)
