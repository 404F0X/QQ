import unittest
from dataclasses import replace
from types import SimpleNamespace as NS
from unittest.mock import patch
from qq_nt_replica.primary_windows_signer_setup import IndependentWindowsSetup, business_metadata, BUSINESS_QUA
from qq_nt_replica.primary_windows_core_observations import WindowsCoreObservations
from qq_nt_replica.primary_windows_host129_source import WindowsHost129Source
from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_memory import PrimaryMemory
from qq_nt_replica.primary_sign import load_program
from qq_nt_replica.primary_vm import PrimaryVM


class MainCompletionDomainModel(unittest.TestCase):
    """Terminal domain checks only; these fixtures grant no public Owner authority."""

    @classmethod
    def setUpClass(cls):
        cls.program = load_program('main')

    def fixture(self):
        source = WindowsHost129Source()
        self.addCleanup(source.close)
        arguments = (4,) + (0,) * 8 + (3, 0, 0)
        source.main_call = dict(name='main', arguments=arguments, hosts=None)
        memory = PrimaryMemory()
        memory.map(0x10000, bytearray((self.program.cell_count + 1) * 24),
                   name='MODEL completion cells', initialized=True)
        vm = PrimaryVM(self.program, memory, cells_address=0x10000,
                       arena_address=0x100000, arena_size=0)
        vm.cells.set_value(151, vm.image_base + 0x2DE50A9, width=8, source='MODEL Host97 slot')
        vm.pc, vm.block, vm.predecessor, vm.initial_block = 66548, 3, 1, False
        vm.halted = True
        vm.primary_main_prefix_state = dict(entryWord=1, exitWord=66548,
            backend='DIRECT_MAIN_PREFIX', completed=True, earlyReturn=True)
        vm.host_calls = [(432, vm.image_base + 0x2DE50A9, (152, 1, 2, 153, 154, 7, 8), 119)]
        return source, vm

    def test_policy3_domain_and_original_full_domains(self):
        source, vm = self.fixture()
        self.assertTrue(source._main_completion_domain(vm))
        # Preserve both old domains, which do not use a prefix early-return state.
        del vm.primary_main_prefix_state
        for sites in ((2353, 5821, 62638), (5821, 62638)):
            source.sites[:] = sites
            self.assertTrue(source._main_completion_domain(vm))
        self.assertFalse(source.completed)

    def test_wrong_mode_policy_and_call_source_rejected(self):
        for field, value in (('mode', 1), ('mode', 3), ('policy', 2), ('policy', 4),
                             ('name', 'host129'), ('hosts', ())):
            with self.subTest(field=field, value=value):
                source, vm = self.fixture()
                if field in ('mode', 'policy'):
                    args = list(source.main_call['arguments'])
                    args[0 if field == 'mode' else 9] = value
                    source.main_call['arguments'] = tuple(args)
                else:
                    source.main_call[field] = value
                self.assertFalse(source._main_completion_domain(vm))

    def test_wrong_terminal_and_prefix_state_rejected(self):
        changes = (('pc', 66547), ('block', 2), ('predecessor', 2),
                   ('initial_block', True), ('halted', False), ('abort_reason', 'MODEL abort'))
        states = (('entryWord', 32266), ('exitWord', 31440), ('completed', False),
                  ('earlyReturn', False), ('backend', 'MODEL'))
        for field, value in changes + states:
            with self.subTest(field=field):
                source, vm = self.fixture()
                if (field, value) in states:
                    vm.primary_main_prefix_state[field] = value
                else:
                    setattr(vm, field, value)
                self.assertFalse(source._main_completion_domain(vm))
        source, vm = self.fixture()
        del vm.primary_main_prefix_state
        self.assertFalse(source._main_completion_domain(vm))
        for field in ('pending_once10', 'pending_once9', 'pending_l26', 'pending_variadic',
                      'pending_native', 'private_iv_native_pending'):
            source, vm = self.fixture()
            setattr(vm, field, object())
            self.assertFalse(source._main_completion_domain(vm))

    def test_empty_sites_or_prefix_marker_alone_cannot_complete(self):
        for change in ('no_host', 'wrong_word', 'wrong_target', 'wrong_arguments',
                       'wrong_signature', 'wrong_slot', 'wrong_program', 'wrong_instruction'):
            with self.subTest(change=change):
                source, vm = self.fixture()
                record = list(vm.host_calls[-1])
                if change == 'no_host':
                    vm.host_calls.clear()
                elif change in ('wrong_program', 'wrong_instruction'):
                    if change == 'wrong_program':
                        vm.program = replace(vm.program, raw=vm.program.raw + b'\0')
                    else:
                        words = list(vm.program.words)
                        words[433] = 129
                        vm.program = replace(vm.program, words=tuple(words))
                elif change == 'wrong_slot':
                    vm.cells.set_value(151, vm.image_base + 1, width=8, source='MODEL invalid slot')
                else:
                    record[dict(wrong_word=0, wrong_target=1, wrong_arguments=2, wrong_signature=3)[change]] = 0
                    vm.host_calls[-1] = tuple(record)
                self.assertFalse(source._main_completion_domain(vm))

    def test_unfinished_or_nonempty_host129_state_rejected(self):
        for field in ('sites', 'hosts', 'services', 'counters', 'host_vm', 'service', 'observed_counter_inputs'):
            with self.subTest(field=field):
                source, vm = self.fixture()
                setattr(source, field, [2353] if field in ('sites', 'hosts', 'services', 'counters') else 0)
                self.assertFalse(source._main_completion_domain(vm))
                if field == 'observed_counter_inputs':
                    source.observed_counter_inputs = None
        for sites in ((2353, 5821), (5821,), (62638,), (432,)):
            source, vm = self.fixture()
            source.sites[:] = sites
            self.assertFalse(source._main_completion_domain(vm))

    def test_model_terminal_does_not_bypass_live_failure(self):
        source, vm = self.fixture()
        self.assertTrue(source._main_completion_domain(vm))
        with self.assertRaises(InputError) as caught:
            source.complete_main(NS(), vm)
        self.assertEqual(caught.exception.firstFailedPredicate, 'LIVE_RUNTIME')
        self.assertFalse(source.completed)

class BusinessSetup(unittest.TestCase):
    def test_cold_profile_and_identity(self):
        m=business_metadata(uin=18446744073709551615,machine_id=b'own-id')
        self.assertEqual((m.field_08,m.field_10,m.field_18,m.field_20),(b'',BUSINESS_QUA,b'18446744073709551615',b'own-id'))
        for uin,identity in ((True,b'id'),(-1,b'id'),(1<<64,b'id'),(1,b''),(1,b'a\0b')):
            with self.assertRaises(InputError):business_metadata(uin=uin,machine_id=identity)

    def owner(self, initialize, *, core=None):
        row=dict(role='bootstrap',state='created_pending',host_failure=None,handle=123,thread_id=456,source_completed=False)
        runtime=NS(image_base=0,memory=NS(load=lambda address,size:1 if size==1 else 123),raw_core_observations='prior')
        runtime.attach_host129_raw_api_inputs=lambda inputs:self.events.append(('attach',inputs))
        return NS(_state='open',_busy=False,_caller='caller',initialize_provider=initialize,
            _core_observations=WindowsCoreObservations() if core is None else core,
            _threads=NS(_failure=None,snapshot=lambda:dict(closed=False,draining=False,execution_locked=False,threads=[row])),signer=NS(runtime=runtime,environment=NS()))

    def test_typed_and_business_prepare_preserve_tap_on_borrowed_delegate(self):
        class Backend:
            closed=False
            def request(self,name,output,count):
                if (name,count)!=('QueryPerformanceCounter',8):
                    raise AssertionError('unprovided synthetic input')
                output.raw=b'\x31'*8
                return 1
            def close(self):self.closed=True
        for entry in ('typed','business'):
            with self.subTest(entry=entry):
                self.events=[];tapped=[]
                outer_backend,inner_backend=Backend(),Backend()
                core=WindowsCoreObservations(backend=outer_backend,tap=tapped.append)
                owner=self.owner(lambda *a,**kw:None,core=core)
                setup=IndependentWindowsSetup(owner)
                def delegate(**kwargs):
                    return WindowsCoreObservations(backend=inner_backend,**kwargs)
                try:
                    # Only runtime binding is synthetic; Core.observe and the
                    # borrowing Host129Source constructor/forwarding are real.
                    with patch('qq_nt_replica.primary_windows_signer_setup.WindowsCoreObservations',side_effect=delegate),patch.object(WindowsHost129Source,'bind',autospec=True):
                        if entry=='typed':setup.prepare(business_metadata(uin=42,machine_id=b'own-id'))
                        else:setup.prepare_business(uin=42,machine_id=b'own-id')
                    self.assertFalse(setup.source._owns_delegate)
                    self.assertIs(setup.source.delegate,setup.delegate)
                    self.assertIs(self.events[0][1].source,setup.source)
                    self.assertFalse(self.events[0][1].owns_source)
                    for observer in (core,setup.source):
                        self.assertEqual(observer.observe('QueryPerformanceCounter',initial=bytes(8),
                            knownmask=b'\1'*8,purpose=entry)[1],b'\x31'*8)
                    self.assertEqual([e['purpose'] for e in tapped],[entry,entry])
                    # Each observer owns its sequence; this is not a global counter.
                    self.assertEqual([e['sequence'] for e in tapped],[1,1])
                    setup.source.close()
                    self.assertFalse(setup.delegate._closed)
                    setup.close()
                    self.assertTrue(inner_backend.closed)
                    self.assertFalse(core._closed)
                    self.assertFalse(outer_backend.closed)
                finally:
                    setup.close();core.close()

    def test_business_runs_shared_initializer_and_host_binding(self):
        self.events=[]
        owner=self.owner(lambda metadata,**kw:self.events.append(('initialize',metadata,kw)))
        delegate=NS(bind=lambda r:self.events.append(('delegate',r)),bind_caller=lambda caller:None,close=lambda:None)
        source=NS(bind=lambda r:self.events.append(('source',r)),close=lambda:None)
        setup=IndependentWindowsSetup(owner)
        with patch('qq_nt_replica.primary_windows_signer_setup.WindowsCoreObservations',return_value=delegate), patch('qq_nt_replica.primary_windows_signer_setup.WindowsHost129Source',return_value=source), patch('qq_nt_replica.primary_windows_signer_setup.Host129RawAPIInputs',side_effect=lambda *a,**kw:(a,kw)):
            setup.prepare_business(uin=42,machine_id=b'own-id')
        self.assertEqual([e[0] for e in self.events],['initialize','delegate','source','attach'])
        self.assertEqual(self.events[0][2],dict(private_context_tail=None))
        self.assertEqual(setup.state,'ready')
        self.assertEqual(owner.signer.runtime.raw_core_observations,'prior')
        with self.assertRaises(InputError):setup.prepare_business(uin=42,machine_id=b'own-id')
        setup.close()

    def test_original_initialization_exception_and_failed_state(self):
        error=RuntimeError('original')
        def fail(*a,**kw):raise error
        setup=IndependentWindowsSetup(self.owner(fail))
        with self.assertRaises(RuntimeError) as caught:setup.prepare_business(uin=1,machine_id=b'id')
        self.assertIs(caught.exception,error)
        self.assertEqual(setup.state,'failed')
        setup.close()

    def test_modes_rejected_before_native_construction(self):
        from qq_nt_replica.primary_windows_signer import open_windows_signer
        for extra in (dict(outer_login_config={}),dict(independent_provider_metadata=object())):
            with self.assertRaises(InputError):open_windows_signer(bridge_path='unused',storage_root='unused',host_profile_string=BUSINESS_QUA,own_business_config=dict(uin=1,machine_id=b'id'),**extra)

    def test_binding_failure_retains_source_for_close(self):
        self.events=[]; error=RuntimeError('bind-original'); closed=[]
        owner=self.owner(lambda *a,**kw:None)
        delegate=NS(bind=lambda r:None,bind_caller=lambda c:None,close=lambda:closed.append('delegate'))
        def fail(r):raise error
        source=NS(bind=fail,close=lambda:closed.append('source'))
        setup=IndependentWindowsSetup(owner)
        with patch('qq_nt_replica.primary_windows_signer_setup.WindowsCoreObservations',return_value=delegate),patch('qq_nt_replica.primary_windows_signer_setup.WindowsHost129Source',return_value=source):
            with self.assertRaises(RuntimeError) as caught:setup.prepare_business(uin=1,machine_id=b'id')
        self.assertIs(caught.exception,error)
        self.assertEqual(setup.state,'failed')
        self.assertEqual(owner.signer.runtime.raw_core_observations,'prior')
        setup.close();self.assertEqual(closed,['source','delegate'])

    def test_factory_preserves_hook_before_business_prepare(self):
        # Exercise the actual factory branch ordering without constructing OS ports.
        import ast
        from pathlib import Path
        import qq_nt_replica.primary_windows_signer as module
        tree=ast.parse(Path(module.__file__).read_text())
        factory=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='open_windows_signer')
        body=next(n for n in factory.body if isinstance(n,ast.Try)).body
        start=next(i for i,n in enumerate(body) if isinstance(n,ast.If) and ast.unparse(n.test)=='construction_setup is not None')
        tail=body[start:]
        self.events=[]
        owner=self.owner(lambda metadata,**kw:self.events.append(('initialize',metadata,kw)))
        owner._independent_setup=None
        delegate=NS(bind=lambda r:None,bind_caller=lambda c:None,close=lambda:None)
        source=NS(bind=lambda r:None,close=lambda:None)
        config=dict(uin=1,machine_id=b'id')
        namespace=dict(__name__=module.__name__,__package__=module.__package__,owner=owner,construction_setup=lambda o:self.events.append(('hook',o)),construction_cleanup=None,outer_login_config=None,
            business=business_metadata(**config),own_business_config=config,independent_provider_metadata=None)
        segment=ast.Module(body=tail[:-1],type_ignores=[])
        with patch('qq_nt_replica.primary_windows_signer_setup.WindowsCoreObservations',return_value=delegate),patch('qq_nt_replica.primary_windows_signer_setup.WindowsHost129Source',return_value=source),patch('qq_nt_replica.primary_windows_signer_setup.Host129RawAPIInputs',return_value=object()):
            exec(compile(ast.fix_missing_locations(segment),module.__file__,'exec'),namespace)
        self.assertEqual([e[0] for e in self.events],['hook','initialize','attach'])
        owner._independent_setup.close()
