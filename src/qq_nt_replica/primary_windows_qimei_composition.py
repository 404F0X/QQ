"""Opt-in Own Windows Qimei initialization for the SDK's first configuration copy."""
import math
from pathlib import Path
import threading
import time

from .errors import InputError
from .primary_qimei_adapter_sources import QimeiAdapterState
from .primary_qimei_beacon import QimeiBeacon
from .primary_qimei_cache import QimeiCacheCodec
from .primary_qimei_dispatch import QimeiDispatchState, QimeiSourceDispatch
from .primary_qimei_envelope import QimeiEnvelopeCodec, QimeiEnvelopeConfiguration
from .primary_qimei_getter import QimeiGetterOwner
from .primary_qimei_ipc import QimeiIPCPool
from .primary_qimei_module_backend import (CanonicalQimeiApplication,
    OwnQimeiModuleBackend, QimeiApplicationInputs)
from .primary_qimei_records import StartupState
from .primary_qimei_request import QimeiRequestBoundary
from .primary_qimei_request_pipeline import QimeiRequestPipeline
from .primary_qimei_request_producer import QimeiRequestProducer
from .primary_qimei_sdk import QimeiSdkContexts
from .primary_qimei_transport_codec import QimeiTransportCodec
from .primary_qimei_transport_material import QimeiTransportGlobals, QimeiTransportMaterialProducer
from .primary_windows_qimei_ipc import WindowsQimeiIPCBackend
from .primary_windows_qimei_module_io import WindowsQimeiModuleIOFactory
from .primary_windows_qimei_owned_storage import create_owned_qimei_settings
from .primary_windows_qimei_schedule import OwnQimeiSchedule
from .primary_windows_signer import open_windows_signer
from .primary_windows_signer_setup import BUSINESS_QUA
from .primary_windows_worker_bridge import WindowsWorkerBridge


def _wait_for_material(module, inputs, getter, timeout):
    deadline = time.monotonic() + timeout
    pause = threading.Event()
    def pending_work():
        errors = list(module.schedule.errors)
        pending = []
        for task in tuple(module.tasks):
            if task.done.is_set():
                errors.extend(task.errors)
            else:
                pending.append(task)
        if errors:
            raise BaseExceptionGroup('Own Qimei acquisition failed', errors)
        return pending

    while True:
        module._check(creator=True)
        pending = pending_work()
        if not pending:
            # Polling takeover can accept the producer work after initialization.
            with module.settings._lock:
                dependencies = module.creator_io.settings_dependencies
                main = module.startup.main.get(1).split(b'\0', 1)[0]
                auxiliary = module.startup.identity1.get(1).split(b'\0', 1)[0]
                ready = main and (not module.settings.flag(12, **dependencies) or auxiliary)
            # query takes the application lock before the settings lock, like notify.
            if ready and getter.get():
                # Include work accepted while the first getter candidate appeared.
                # Work accepted after this scan belongs to the next operation.
                pending = pending_work()
                if not pending:
                    return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('Own Qimei material was not ready before the application deadline')
        (pending[0].done if pending else pause).wait(min(remaining, 0.05))


class _QimeiAssembly:
    """One construction hook's concrete resources, retained by signer cleanup."""
    def __init__(self):
        self.module = self.bridge = self.schedule = self.ipc = None
        self.creator_io = self.io_factory = None

    def close(self):
        if self.module is not None:
            self.module.close()
            self.module = None
            return
        # Before module construction succeeds, no worker may have been launched.
        if self.io_factory is not None and self.io_factory.debt:
            raise QimeiRequestBoundary('creator IO construction debt retains Qimei backing')
        if self.schedule is not None:
            self.schedule.close_queue()
        if self.creator_io is not None:
            self.creator_io.close()
        if self.ipc is not None:
            self.ipc.dispose_terminal()
        if self.schedule is not None:
            self.schedule.close_mutexes()
        if self.bridge is not None:
            self.bridge.close()


def open_windows_qimei_signer(*, bridge_path, worker_bridge_path, qimei_worker_bridge_path, storage_root,
        qimei_root, uin, machine_id, inputs, epoch, current_epoch, permit,
        physical_namespace, schedule_namespace, default_counter_owner,
        convert_ansi, crt_initial_state, sign_enabled, readiness_timeout, receiver_setup=None,
        provenance_observer=None, wait_for_material=True,
        **signer_options):
    """Return the original WindowsSigner with Own Qimei metadata in its first SDK copy.

    Calling this explicitly authorizes the existing Own Qimei worker/IO path,
    including WinInet and writes beneath qimei_root. It never loads Tencent's
    Qimei DLL. inputs must contain real startup observations bound to the caller's
    cache codec and context producer; their observations/conversion stay borrowed.
    SDK and Qimei worker helpers need different loading paths and their own valid
    sibling manifests, even when both files contain the same legitimate build.
    The caller supplies the Own epoch accessors, namespaces and counter naming tag.
    receiver_setup, when provided, runs once on that owner before Qimei setup.
    provenance_observer is borrowed and forwarded to the Qimei IO factory.
    wait_for_material defaults to the acquisition barrier. False preserves the
    Source initialize/get sequence: the first metadata may contain an empty Qimei,
    and accepted background tasks remain owned until close.
    Close the returned owner (or use its context manager) on the creator thread.
    """
    if receiver_setup is not None and not callable(receiver_setup):
        raise InputError('Own Qimei receiver setup requires a callable or None')
    if provenance_observer is not None and not callable(provenance_observer):
        raise InputError('Own Qimei provenance observer requires a callable or None')
    reserved = {'construction_setup', 'construction_cleanup', 'own_business_config',
                'host_profile_string', 'primary_backend', 'outer_login_config',
                'outer_sync_permit', 'independent_provider_metadata'}
    if reserved.intersection(signer_options):
        raise InputError('Own Qimei composition owns business setup and construction cleanup')
    sdk_bridge, qimei_bridge = Path(worker_bridge_path), Path(qimei_worker_bridge_path)
    if any(not path.is_absolute() or '..' in path.parts for path in (sdk_bridge, qimei_bridge)):
        raise InputError('SDK and Qimei worker bridges require explicit absolute nontraversing paths')
    if sdk_bridge.resolve() == qimei_bridge.resolve():
        raise InputError('SDK and Qimei worker bridges require different DLL loading paths')
    if (not isinstance(inputs, QimeiApplicationInputs) or epoch is None
            or not callable(current_epoch) or not callable(permit) or not callable(convert_ansi)
            or type(sign_enabled) is not bool or type(wait_for_material) is not bool
            or type(crt_initial_state) is not int
            or type(readiness_timeout) not in (int, float)
            or not math.isfinite(readiness_timeout) or readiness_timeout <= 0):
        raise InputError('Own Qimei composition requires explicit application, epoch and bounded readiness inputs')
    if (type(default_counter_owner) is not bytes or not default_counter_owner
            or b'\0' in default_counter_owner):
        raise InputError('Own Qimei counter naming tag requires nonempty NUL-free bytes')
    observations = inputs.startup_observations
    if not isinstance(getattr(observations, 'codec', None), QimeiCacheCodec):
        raise InputError('Own Qimei startup observations require their explicit cache codec')
    root = Path(qimei_root)
    if not root.is_absolute() or '..' in root.parts:
        raise InputError('Own Qimei storage requires an explicit absolute root')
    # These constructors validate naming inputs without native calls.
    ipc_backend = WindowsQimeiIPCBackend(physical_namespace=physical_namespace)
    getter = QimeiGetterOwner()
    assembly = _QimeiAssembly()

    def setup(owner):
        if receiver_setup is not None:
            receiver_setup(owner)
        runtime = owner.signer.runtime
        if current_epoch(runtime) is not epoch or not permit(runtime, epoch):
            raise QimeiRequestBoundary('Own Qimei composition requires this live signer epoch')
        startup, sdk = StartupState.cold(), QimeiSdkContexts()
        context, codec = observations.context_producer, observations.codec
        settings, unused = create_owned_qimei_settings(runtime, epoch, current_epoch,
            permit=permit, root=root, owner=inputs.appid, codec=codec,
            context_producer=context, context_observations=observations.context_observations)
        assembly.schedule = OwnQimeiSchedule(runtime, epoch, current_epoch, namespace=schedule_namespace)
        assembly.ipc = QimeiIPCPool(runtime, epoch, current_epoch, ipc_backend)
        # A dedicated instance owns the Qimei workers; never borrow owner._threads' bridge.
        assembly.bridge = WindowsWorkerBridge(qimei_worker_bridge_path)
        assembly.io_factory = WindowsQimeiModuleIOFactory(runtime, epoch, current_epoch,
            permit=permit, root=root, startup=startup, settings=settings, cache_codec=codec,
            context_producer=context, adapter_state=QimeiAdapterState(selector=context.selector),
            convert_ansi=convert_ansi, provenance_observer=provenance_observer)
        app = CanonicalQimeiApplication(inputs.appid, settings, sdk.get(inputs.appid), startup)
        io = assembly.creator_io = assembly.io_factory(app)
        producer = QimeiRequestProducer(inputs.appid, settings, sdk, io.system, io.extras,
            io.extension, classifier_observations=io.classifier_observations,
            settings_dependencies=io.settings_dependencies)
        material = QimeiTransportMaterialProducer(
            globals=QimeiTransportGlobals(io.transport_observations,
                beacon=QimeiBeacon(io.beacon_producer, io.beacon_backend)),
            system=io.system, extras=io.extras, extension=io.extension, adapter=io.adapter,
            sdk=sdk, startup=startup, settings=settings, convert_ansi=convert_ansi,
            settings_dependencies=io.settings_dependencies)
        envelope, configuration = QimeiEnvelopeCodec(), QimeiEnvelopeConfiguration()
        transport = QimeiTransportCodec(io.transport_observations,
            crt_initial_state=crt_initial_state, clock=io.config_sources.clock_milliseconds)
        pipeline = QimeiRequestPipeline(producer, material, envelope=envelope,
            configuration=configuration, transport=transport, convert_ansi=convert_ansi,
            sign_enabled=sign_enabled)
        dispatch = QimeiSourceDispatch(QimeiDispatchState(0), material, envelope=envelope,
            configuration=configuration, transport=transport, carrier=io.carrier, sign_enabled=sign_enabled)
        module = assembly.module = OwnQimeiModuleBackend(runtime, epoch, current_epoch,
            startup=startup, sdk=sdk, settings=settings, pipeline=pipeline, dispatch=dispatch,
            ipc=assembly.ipc, bridge=assembly.bridge, schedule=assembly.schedule,
            creator_io=io, worker_io_factory=assembly.io_factory,
            default_counter_owner=default_counter_owner)
        if getter.initialize(module, inputs) != 0:
            raise QimeiRequestBoundary('Own Qimei module did not initialize normally')
        if wait_for_material:
            _wait_for_material(module, inputs, getter, readiness_timeout)

    return open_windows_signer(bridge_path=bridge_path, worker_bridge_path=worker_bridge_path,
        storage_root=storage_root, host_profile_string=BUSINESS_QUA, primary_backend='direct',
        construction_setup=setup, construction_cleanup=assembly.close,
        own_business_config={'uin': uin, 'machine_id': machine_id, 'qimei_owner': getter},
        **signer_options)
