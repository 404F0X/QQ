"""Finite composition MODEL: no Windows API, helper DLL, HTTP or Source owner."""
import ast
from contextlib import nullcontext
import inspect
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import Mock

import pytest

from qq_nt_replica import primary_windows_qimei_composition as composition
from qq_nt_replica import primary_windows_signer as windows
from qq_nt_replica.primary_qimei_context import QimeiContextProducer
from qq_nt_replica.primary_qimei_records import RecordObservations
from qq_nt_replica.primary_qimei_module_backend import QimeiApplicationInputs
from qq_nt_replica.primary_windows_signer_setup import business_metadata


@pytest.mark.parametrize('missing', ['main', 'aux'])
def test_material_wait_does_not_treat_initialize_return_as_ready(missing):
    events = []
    store = {'main': b'acquired', 'aux': b'aux'}
    store[missing] = b''
    task = NS(errors=[])
    class Completion:
        ready = False
        def is_set(self): return self.ready
        def wait(self, duration):
            events.append('wait')
            store[missing] = b'acquired'
            self.ready = True
    task.done = Completion()
    module = NS(_check=lambda **kw: None, tasks=[task], schedule=NS(errors=[]),
        settings=NS(_lock=nullcontext(), flag=lambda *a, **k: 1),
        creator_io=NS(settings_dependencies={}),
        startup=NS(main=NS(get=lambda i: store['main']), identity1=NS(get=lambda i: store['aux'])))
    getter = NS(get=lambda: events.append('get') or store['main'])
    composition._wait_for_material(module, None, getter, 1)
    assert events == ['wait', 'get']
    store[missing] = b''
    with pytest.raises(TimeoutError):
        composition._wait_for_material(module, None, getter, 0)
    task.errors = [ValueError('worker failure')]
    with pytest.raises(ExceptionGroup) as failed:
        composition._wait_for_material(module, None, getter, 1)
    assert failed.value.exceptions[0] is task.errors[0]


@pytest.mark.parametrize('receiver_mode,wait_for_material,query_fails', [
    ('none', True, False), ('setup', True, False), ('failure', True, False),
    ('none', False, False), ('setup', False, False), ('failure', False, False),
    ('setup', False, True)])
def test_assembly_uses_same_runtime_inputs_and_first_metadata(monkeypatch, tmp_path,
        receiver_mode, wait_for_material, query_fails):
    events = []
    runtime, epoch = object(), object()
    codec = composition.QimeiCacheCodec()
    observations = RecordObservations({}, codec=codec, context_producer=QimeiContextProducer())
    inputs = QimeiApplicationInputs(b'own-app', b'first', b'second', b'third', 1, observations)
    settings = NS(_lock=nullcontext(), flag=lambda *a, **k: 1)
    sdk = NS(get=lambda appid: object())
    values = {'main': b''}
    background_failure, getter_failure = OSError('background request failed'), ValueError('getter failed')
    observer = None if receiver_mode == 'none' else Mock()
    startup = NS(main=NS(get=lambda i: values['main']), identity1=NS(get=lambda i: b'aux'))
    monkeypatch.setattr(composition.StartupState, 'cold', lambda: startup)
    monkeypatch.setattr(composition, 'QimeiSdkContexts', lambda: sdk)
    monkeypatch.setattr(composition, 'create_owned_qimei_settings', lambda *a, **k: (settings, {}))
    monkeypatch.setattr(composition, 'OwnQimeiSchedule', lambda *a, **k: NS(errors=[]))
    monkeypatch.setattr(composition, 'QimeiIPCPool', lambda *a: object())
    bridge = NS(close=Mock())
    qimei_bridge_path = tmp_path/'qimei-worker.dll'
    def create_bridge(path):
        assert path == qimei_bridge_path
        return bridge
    monkeypatch.setattr(composition, 'WindowsWorkerBridge', create_bridge)
    io = NS(settings_dependencies={}, system=object(), extras=object(), extension=object(),
        classifier_observations=object(), transport_observations=object(), beacon_producer=object(),
        beacon_backend=object(), adapter=object(), carrier=object(),
        config_sources=NS(clock_milliseconds=lambda: 0))
    class Factory:
        debt = []
        def __init__(self, r, e, current, **kwargs):
            assert (r, e) == (runtime, epoch)
            assert kwargs['startup'] is startup and kwargs['settings'] is settings
            assert kwargs['context_producer'] is observations.context_producer
            assert kwargs['provenance_observer'] is observer
        def __call__(self, app): return io
    monkeypatch.setattr(composition, 'WindowsQimeiModuleIOFactory', Factory)
    for name in ('QimeiRequestProducer', 'QimeiTransportMaterialProducer', 'QimeiTransportGlobals',
                 'QimeiBeacon', 'QimeiTransportCodec', 'QimeiRequestPipeline', 'QimeiSourceDispatch'):
        monkeypatch.setattr(composition, name, lambda *a, **k: object())
    class Module:
        def __init__(self, r, e, current, **kwargs):
            assert r is runtime and e is epoch
            assert kwargs['bridge'] is bridge
            assert kwargs['default_counter_owner'] == b'caller-counter'
            self.runtime = r
            self.tasks = [] if wait_for_material else [NS(errors=[background_failure])]
        def initialize(self, actual):
            assert actual is inputs
            events.append('initialize')
            return 0
        def _check(self, **kw): pass
        def query(self, appid, out):
            assert appid == inputs.appid
            if query_fails: raise getter_failure
            out[:len(values['main'])] = values['main']
        def close(self):
            if not wait_for_material: assert self.tasks[0].errors == [background_failure]
            events.append('qimei-close')
    # Patch the local type check too; MODEL does not create a production issuer.
    from qq_nt_replica import primary_qimei_module_backend
    monkeypatch.setattr(primary_qimei_module_backend, 'OwnQimeiModuleBackend', Module)
    monkeypatch.setattr(composition, 'OwnQimeiModuleBackend', Module)
    def wait(module, actual, getter, timeout):
        assert wait_for_material
        assert getter.status == 'INITIALIZED' and actual is inputs
        assert not values['main']
        events.append('acquire')
        values['main'] = b'new-qimei'
        assert getter.get() == b'new-qimei'
    monkeypatch.setattr(composition, '_wait_for_material', wait)
    owner = NS(signer=NS(runtime=runtime))
    binding = object()
    failure = ValueError('receiver setup failure')
    def receiver(actual):
        assert actual is owner
        events.append('receiver')
        if receiver_mode == 'failure':
            raise failure
    def open_model(**kwargs):
        assert kwargs['worker_bridge_path'] == tmp_path/'worker.dll'
        getter = kwargs['own_business_config']['qimei_owner']
        assert getter.status == 'UNINITIALIZED'
        assert kwargs['request_transport'] is binding
        if receiver_mode == 'failure':
            try:
                kwargs['construction_setup'](owner)
            except ValueError as caught:
                assert caught is failure and events == ['receiver']
                # The original factory retains the paired cleanup responsibility.
                kwargs['construction_cleanup']()
                raise
            pytest.fail('receiver failure swallowed')
        kwargs['construction_setup'](owner)
        try:
            metadata = business_metadata(**kwargs['own_business_config'])
        except ValueError as error:
            assert query_fails and error is getter_failure
            kwargs['construction_cleanup']()
            raise
        events.append('first-copy')
        assert metadata.field_08 == (b'new-qimei' if wait_for_material else b'')
        kwargs['construction_cleanup']()
        return owner
    monkeypatch.setattr(composition, 'open_windows_signer', open_model)
    def invoke():
        return composition.open_windows_qimei_signer(bridge_path=tmp_path/'caller.dll',
        worker_bridge_path=tmp_path/'worker.dll', qimei_worker_bridge_path=qimei_bridge_path,
        storage_root=tmp_path, qimei_root=tmp_path,
        uin=1, machine_id=b'own-machine', inputs=inputs, epoch=epoch,
        current_epoch=lambda r: epoch if r is runtime else None,
        permit=lambda r,e: r is runtime and e is epoch, physical_namespace=b'OwnModel',
        schedule_namespace=b'a'*32, default_counter_owner=b'caller-counter',
        convert_ansi=lambda b: b, crt_initial_state=1, sign_enabled=True,
        readiness_timeout=1, request_transport=binding,
        receiver_setup=None if receiver_mode == 'none' else receiver,
        provenance_observer=observer, **({} if wait_for_material else dict(wait_for_material=False)))
    if receiver_mode == 'failure':
        with pytest.raises(ValueError) as caught:
            invoke()
        assert caught.value is failure
        assert events == ['receiver']
    elif query_fails:
        with pytest.raises(ValueError) as caught: invoke()
        assert caught.value is getter_failure
        assert events == ['receiver', 'initialize', 'qimei-close']
    else:
        assert invoke() is owner
        assert events == ([] if receiver_mode == 'none' else ['receiver']) + ['initialize'] + (
            ['acquire'] if wait_for_material else []) + ['first-copy', 'qimei-close']
    bridge.close.assert_not_called()  # Backend alone owns its dedicated bridge.


def test_same_worker_loading_path_rejected_before_resource_creation(monkeypatch, tmp_path):
    backend = Mock(side_effect=AssertionError('resources must not be constructed'))
    monkeypatch.setattr(composition, 'WindowsQimeiIPCBackend', backend)
    with pytest.raises(composition.InputError, match='different DLL loading paths'):
        composition.open_windows_qimei_signer(bridge_path=tmp_path/'caller.dll',
            worker_bridge_path=tmp_path/'worker.dll', qimei_worker_bridge_path=tmp_path/'worker.dll',
            storage_root=tmp_path, qimei_root=tmp_path, uin=1, machine_id=b'own', inputs=None,
            epoch=None, current_epoch=None, permit=None, physical_namespace=None,
            schedule_namespace=None, default_counter_owner=None, convert_ansi=None,
            crt_initial_state=1, sign_enabled=True, readiness_timeout=1)
    backend.assert_not_called()


@pytest.mark.parametrize('fails', [False, True])
def test_ready_store_waits_for_accepted_task_result(fails):
    getter = NS(get=Mock(return_value=b'acquired'))
    failure = OSError('persistence failed after Store update')
    task = NS(errors=[])
    class Completion:
        ready = False
        def is_set(self): return self.ready
        def wait(self, duration):
            getter.get.assert_not_called()
            if fails: task.errors.append(failure)
            self.ready = True
    task.done = Completion()
    module = NS(_check=lambda **kw: None, tasks=[task], schedule=NS(errors=[]),
        settings=NS(_lock=nullcontext(), flag=lambda *a, **k: 1),
        creator_io=NS(settings_dependencies={}), startup=NS(
            main=NS(get=lambda i: b'acquired'), identity1=NS(get=lambda i: b'aux')))
    if fails:
        with pytest.raises(ExceptionGroup) as caught:
            composition._wait_for_material(module, None, getter, 1)
        assert caught.value.exceptions == (failure,)
        getter.get.assert_not_called()
    else:
        composition._wait_for_material(module, None, getter, 1)
        getter.get.assert_called_once_with()


@pytest.mark.parametrize('fails', [False, True])
def test_polling_takeover_tasks_gate_first_copy(monkeypatch, fails):
    events = []
    values = {'main': b'', 'aux': b''}
    failure = OSError('takeover key persistence failed')
    key = NS(errors=[], business='6A923')
    getter = NS(get=Mock(return_value=b'acquired'))
    class KeyCompletion:
        ready = False
        def is_set(self): return self.ready
        def wait(self, duration):
            assert values == {'main': b'acquired', 'aux': b'aux'}
            getter.get.assert_not_called()
            events.append('key-wait')
            if fails: key.errors.append(failure)
            self.ready = True
    key.done = KeyCompletion()
    class PollCompletion:
        def wait(self, duration):
            events.append('poll-takeover')
            module.tasks.extend((NS(done=NS(is_set=lambda: True), errors=[], business='6B01C'), key))
            values.update(main=b'acquired', aux=b'aux')
    monkeypatch.setattr(composition.threading, 'Event', PollCompletion)
    module = NS(_check=lambda **kw: None,
        tasks=[NS(done=NS(is_set=lambda: True), errors=[], business='6B0CE')],
        schedule=NS(errors=[]), settings=NS(_lock=nullcontext(), flag=lambda *a, **k: 1),
        creator_io=NS(settings_dependencies={}), startup=NS(
            main=NS(get=lambda i: values['main']), identity1=NS(get=lambda i: values['aux'])))
    if fails:
        with pytest.raises(ExceptionGroup) as caught:
            composition._wait_for_material(module, None, getter, 1)
        assert caught.value.exceptions == (failure,)
        getter.get.assert_not_called()
    else:
        composition._wait_for_material(module, None, getter, 1)
        events.append('first-copy')
        getter.get.assert_called_once_with()
    assert events == ['poll-takeover', 'key-wait'] + ([] if fails else ['first-copy'])


@pytest.mark.parametrize('fails', [False, True])
def test_candidate_query_rechecks_newly_accepted_work(fails):
    events = []
    failure = OSError('task accepted during query failed')
    task = NS(errors=[])
    class Completion:
        ready = False
        def is_set(self): return self.ready
        def wait(self, duration):
            assert getter.cached == b'acquired' and 'first-copy' not in events
            events.append('wait-after-candidate')
            if fails: task.errors.append(failure)
            self.ready = True
    task.done = Completion()
    class Getter:
        cached = b''
        def get(self):
            if not self.cached:
                self.cached = b'acquired'
                module.tasks.append(task)
                events.append('candidate')
            return self.cached
    getter = Getter()
    module = NS(_check=lambda **kw: None, tasks=[], schedule=NS(errors=[]),
        settings=NS(_lock=nullcontext(), flag=lambda *a, **k: 1),
        creator_io=NS(settings_dependencies={}), startup=NS(
            main=NS(get=lambda i: b'acquired'), identity1=NS(get=lambda i: b'aux')))
    if fails:
        with pytest.raises(ExceptionGroup) as caught:
            composition._wait_for_material(module, None, getter, 1)
        assert caught.value.exceptions == (failure,)
    else:
        composition._wait_for_material(module, None, getter, 1)
        events.append('first-copy')
    assert events == ['candidate', 'wait-after-candidate'] + ([] if fails else ['first-copy'])


def _factory_tail():
    """Execute the real hook/prepare/exception tail without building an OS owner."""
    tree = ast.parse(inspect.getsource(windows.open_windows_signer))
    function = tree.body[0]
    block = next(node for node in function.body if isinstance(node, ast.Try))
    start = next(i for i, node in enumerate(block.body)
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Attribute) and node.value.func.attr == '_initialize_crt')
    block.body = block.body[start:]
    function.body = [block]
    namespace = dict(vars(windows))
    exec(compile(ast.fix_missing_locations(tree), '<real factory tail MODEL>', 'exec'), namespace)
    return namespace['open_windows_signer']


@pytest.mark.parametrize('failure_at,cleanup_fails', [('hook', False), ('prepare', False),
    (None, False), ('hook', True), ('prepare', True)])
def test_real_factory_tail_pairs_hook_and_failure_cleanup(monkeypatch, failure_at, cleanup_fails):
    from qq_nt_replica import primary_module_sync, primary_windows_signer_setup
    events = []
    first = ValueError('first failure')
    debt = OSError('Qimei close debt')
    owner = NS(_initialize_crt=lambda: None, diagnostics={}, _state='constructing')
    owner.close = lambda: (events.append('cleanup'), owner._construction_cleanup())
    monkeypatch.setattr(windows, '_validated_paths', lambda *a: (None, Path('model')))
    monkeypatch.setattr(primary_module_sync, '_cancel_pending_birth', lambda owner: None)
    def prepare(**kwargs):
        events.append('prepare')
        if failure_at == 'prepare': raise first
    monkeypatch.setattr(primary_windows_signer_setup, 'IndependentWindowsSetup',
        lambda owner: NS(prepare_business=prepare))
    def setup(actual):
        assert actual is owner
        events.append('hook')
        if failure_at == 'hook': raise first
    # The preserved factory tail reads these already established local variables.
    tail = _factory_tail()
    tail.__globals__.update(owner=owner, business=True, storage=Path('model'))
    def cleanup():
        events.append('qimei-close')
        if cleanup_fails: raise debt
    kwargs = dict(bridge_path='unused', storage_root='unused', host_profile_string=b'',
        construction_setup=setup, construction_cleanup=cleanup,
        own_business_config={'uin': 1, 'machine_id': b'own'})
    if failure_at:
        with pytest.raises(ExceptionGroup if cleanup_fails else ValueError) as caught: tail(**kwargs)
        if cleanup_fails:
            assert caught.value.exceptions == (first, debt)
            assert caught.value.independent_windows_owner is owner
        else:
            assert caught.value is first
        assert events[-2:] == ['cleanup', 'qimei-close']
    else:
        assert tail(**kwargs) is owner
        assert events == ['hook', 'prepare']
        owner.close()
        assert events[-1] == 'qimei-close'


def test_cleanup_failure_retains_backing_once_and_legacy_none(monkeypatch):
    from qq_nt_replica import primary_windows_request_capi, primary_client_configuration_scope
    from qq_nt_replica import primary_windows_mmkv_host_init, primary_sign_lifecycle
    for module, name in ((primary_windows_request_capi, 'preflight'),
                         (primary_client_configuration_scope, 'preflight_owner'),
                         (primary_windows_mmkv_host_init, 'preflight_close'),
                         (primary_windows_request_capi, 'close')):
        monkeypatch.setattr(module, name, lambda owner: None)
    monkeypatch.setattr(primary_sign_lifecycle, 'close_call', lambda *a: nullcontext())
    for failing, enabled in ((False, True), (True, True), (False, False)):
        events = []
        owner = object.__new__(windows.WindowsSigner)
        owner._initialize(None, b'own', None)
        owner._registrar = NS(snapshot=lambda: {'bound': True}, close=lambda: events.append('guest'))
        failure = ValueError('owned worker debt')
        def cleanup():
            events.append('qimei')
            if failing: raise failure
        owner._construction_cleanup = cleanup if enabled else None
        if failing:
            heartbeat = Mock()
            runtime_close = Mock()
            owner._threads = NS(prepare_heartbeat_close=heartbeat, snapshot=lambda: {})
            owner._crt = NS(close=runtime_close, snapshot=lambda: {})
            with pytest.raises(ExceptionGroup) as first: owner.close()
            assert first.value.exceptions[0] is failure
            with pytest.raises(ExceptionGroup) as second: owner.close()
            assert first.value is second.value
            assert events == ['qimei'] and owner._construction_cleanup is cleanup
            assert owner._cleanup_outcomes[-1]['status'] == 'failed'
            heartbeat.assert_not_called()
            runtime_close.assert_not_called()
        else:
            owner.close()
            assert events == (['qimei', 'guest'] if enabled else ['guest'])
            assert owner._construction_cleanup is None
            assert sum(row['stage'] == 'construction_setup_owned' for row in owner._cleanup_outcomes) == int(enabled)


def test_pair_validation_and_empty_aux_producer_failure(monkeypatch):
    from qq_nt_replica.errors import InputError
    from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
    from qq_nt_replica.primary_qimei_getter import QimeiGetterOwner
    from qq_nt_replica.primary_qimei_module_backend import OwnQimeiModuleBackend
    from qq_nt_replica.primary_qimei_request import QimeiRequestBoundary
    from qq_nt_replica.primary_windows_signer_setup import IndependentWindowsSetup
    native = Mock(side_effect=AssertionError('native factory must not run'))
    monkeypatch.setattr(windows, '_validated_paths', native)
    with pytest.raises(InputError):
        windows.open_windows_signer(bridge_path=None, storage_root=None,
            host_profile_string=b'', construction_cleanup=lambda: None)
    native.assert_not_called()
    getter = QimeiGetterOwner()
    getter._ready = 1
    getter._module = NS(runtime=object())
    with pytest.raises(InputError, match='this already active runtime'):
        IndependentWindowsSetup(NS(signer=NS(runtime=object()))).prepare_business(
            uin=1, machine_id=b'own', qimei_owner=getter)
    module = object.__new__(OwnQimeiModuleBackend)
    module._check = lambda **kw: None
    module.pipeline = NS(request_producer=NS(owner=b'app'))
    with pytest.raises(QimeiRequestBoundary, match='typed fresh application'):
        module.initialize(QimeiApplicationInputs(b'', b'', b'', b'', 1, RecordObservations({})))
    settings = NS(_lock=nullcontext(), flag=lambda *a, **k: 1)
    app = NS(initialized=True, lock=nullcontext(), settings=settings)
    module.applications = {b'app': app}
    module.creator_io = NS(settings_dependencies={})
    module.startup = NS(main=NS(get=lambda i: b'main'), identity1=NS(get=lambda i: b''))
    failure = QimeiRequestBoundary('actual AUX producer failed')
    def config(*, io):
        assert io is module.creator_io
        raise failure
    module.pipeline.material_producer = NS(globals=NS(config=config))
    with pytest.raises(QimeiRequestBoundary) as caught: module.query(b'app', bytearray(70))
    assert caught.value is failure
    with pytest.raises(PrimarySemanticUnavailable):
        QimeiGetterOwner().initialize(None, None)


def test_partial_assembly_close_order_and_failed_module_retention():
    events = []
    assembly = composition._QimeiAssembly()
    assembly.io_factory = NS(debt=[])
    assembly.schedule = NS(close_queue=lambda: events.append('queue'),
        close_mutexes=lambda: events.append('mutexes'))
    assembly.creator_io = NS(close=lambda: events.append('creator-io'))
    assembly.ipc = NS(dispose_terminal=lambda: events.append('ipc'))
    assembly.bridge = NS(close=lambda: events.append('dedicated-bridge'))
    assembly.close()
    assert events == ['queue', 'creator-io', 'ipc', 'mutexes', 'dedicated-bridge']
    events.clear()
    assembly.io_factory.debt.append(object())
    with pytest.raises(composition.QimeiRequestBoundary, match='construction debt'):
        assembly.close()
    assert events == []
    failure = OSError('module join debt')
    def fail(): raise failure
    module = assembly.module = NS(close=fail)
    with pytest.raises(OSError) as caught: assembly.close()
    assert caught.value is failure and assembly.module is module and events == []


@pytest.mark.parametrize('parameter', ['receiver_setup', 'provenance_observer'])
def test_invalid_receiver_setup_precedes_factory_and_assembly(monkeypatch, tmp_path, parameter):
    effects = Mock(side_effect=AssertionError('must validate before resources'))
    for name in ('open_windows_signer', '_QimeiAssembly', 'WindowsQimeiIPCBackend', 'QimeiGetterOwner'):
        monkeypatch.setattr(composition, name, effects)
    with pytest.raises(composition.InputError, match='receiver setup|provenance observer'):
        composition.open_windows_qimei_signer(bridge_path=None, worker_bridge_path=None,
            qimei_worker_bridge_path=None, storage_root=None, qimei_root=None, uin=1,
            machine_id=None, inputs=None, epoch=None, current_epoch=None, permit=None,
            physical_namespace=None, schedule_namespace=None, default_counter_owner=None,
            convert_ansi=None, crt_initial_state=None, sign_enabled=None, readiness_timeout=None,
            **{parameter: 123})
    effects.assert_not_called()
