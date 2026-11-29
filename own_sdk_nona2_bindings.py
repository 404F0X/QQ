"""Deferred fresh QQ52230 Own Windows137/full-frame entry; no live work on import."""
import json
import math
from pathlib import Path
import time

from own_sdk_onebot_bindings import Resources, load_source_api, validate_owned_paths


def read_live_config(path):
    value = json.loads(Path(path).read_bytes())
    required = {'business_uin', 'machine_id_hex', 'bridge_path', 'worker_bridge_path',
                'loader_profile', 'task_root', 'state_id', 'host', 'port',
                'connection_index', 'overall_timeout'}
    if type(value) is not dict or not required <= value.keys() or value.keys() - required - {'init_config'}:
        raise ValueError('explicit fresh configuration required')
    if type(value['business_uin']) is not int or not 0 <= value['business_uin'] < 1 << 64:
        raise ValueError('business identity requires uint64; transport routing remains empty')
    machine = bytes.fromhex(value['machine_id_hex'])
    if not machine or b'\0' in machine or machine.decode('utf-8').encode('utf-8') != machine:
        raise ValueError('nonempty installed Own UTF8 machine identity required')
    if type(value['host']) is not str or not value['host'] or '\0' in value['host']:
        raise ValueError('explicit host required')
    if type(value['port']) is not int or not 0 < value['port'] < 65536:
        raise ValueError('explicit port required')
    if type(value['connection_index']) is not int or not 0 <= value['connection_index'] < 1 << 32:
        raise ValueError('explicit Own uint32 connection index required')
    timeout = value['overall_timeout']
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 120:
        raise ValueError('finite positive timeout up to120s required')
    if 'init_config' in value:
        config = value['init_config']
        if type(config) is not dict or config.keys() - {'appid'}:
            raise ValueError('only the supported Own appid config projection is accepted')
        appid = config.get('appid')
        if appid is not None and (type(appid) is not str or
                appid and (not appid.isascii() or not appid.isdecimal() or
                len(appid) > 10 or len(appid) > 1 and appid[0] == '0' or int(appid) >= 1 << 32)):
            raise ValueError('optional canonical ASCII uint32 appid String required')
    for name in ('bridge_path', 'worker_bridge_path'):
        value[name] = Path(value[name])
        if not value[name].is_absolute():
            raise ValueError('absolute bridge paths required')
    value['machine_id'] = machine
    value['run_root'] = validate_owned_paths(value['task_root'], value['state_id'])
    return value


def run_live(config, *, business_data_sink=None):
    """One authorized attempt; optional sink(stage, owning_data) runs synchronously.

    The private caller owns serialization/durability (flush/fsync), paths and IO.
    No profiler, function replacement, hardcoded capture directory or retry.
    """
    if business_data_sink is not None and not callable(business_data_sink):
        raise ValueError('business data sink must be callable')
    from signature_core import load_core
    run_root = validate_owned_paths(config['task_root'], config['state_id'])
    if run_root != config['run_root']:
        raise ValueError('owned path changed')
    core = activation = owner = phase = cold = None
    resources = Resources()
    deadline = time.monotonic() + config['overall_timeout']
    active = debt = False
    operation_error = data = None
    try:
        core = load_core()
        activation = core.activate()
        activation.__enter__()
        active = True
        api = load_source_api()
        from qq_nt_replica.primary_fresh_sdk_session import FreshNonA2SdkSession, ExchangeData
        data = ExchangeData()
        from qq_nt_replica.primary_windows_cold12_inputs import WindowsCold12Inputs
        from qq_nt_replica.primary_sso_socket import SsoSocket
        from qq_nt_replica.primary_windows_signer_setup import BUSINESS_QUA
        validate_owned_paths(config['task_root'], config['state_id'])
        run_root.mkdir()
        owner = api.open_windows_signer(bridge_path=config['bridge_path'],
            worker_bridge_path=config['worker_bridge_path'], storage_root=run_root / 'sdk',
            ownimage_module=api.OwnImageModuleSpec.for_loader_profile(config['loader_profile']),
            host_profile_string=BUSINESS_QUA, primary_backend='direct',
            own_business_config={'uin': config['business_uin'], 'machine_id': config['machine_id']})
        resources.acquire(owner, api, config)
        data = ExchangeData(records=tuple((r.key, r.value) for r in resources.records),
                            cache_before=resources.before)
        if business_data_sink is not None:
            business_data_sink('records', data)
        cold = WindowsCold12Inputs()
        phase = FreshNonA2SdkSession(owner=owner, records=resources.records,
            request_capi=resources.request_capi, clock_inputs=resources.clock_inputs,
            random_environment=resources.random_environment, state17_owner=resources.state17_owner,
            cold12_inputs=cold, own_cold12_inputs=True, appid_override=None,
            init_config=config.get('init_config'), own_owner=True,
            connector=lambda **kw: SsoSocket.connect(config['host'], config['port'], **kw),
            connection_index=config['connection_index'], deadline=deadline,
            business_data_sink=business_data_sink, data=data)
        result = phase.run()
        # Return no raw material through the CLI; the object stays private/RAM.
        return result, resources.persistence()
    except BaseException as error:
        operation_error = error
        data = phase.data if phase is not None else data
        error.exchange_data = data
        if owner is None:
            owner = getattr(error, 'independent_windows_owner', None)
        if phase is None and business_data_sink is not None:
            try:
                business_data_sink('failed', data)
            except BaseException as sink_error:
                operation_error = BaseExceptionGroup('fresh setup and data sink failed', [error, sink_error])
                operation_error.exchange_data = data
                raise operation_error from None
        raise
    finally:
        try:
            if phase is not None:
                phase.close()
            else:
                if owner is not None:
                    owner.close()
                if cold is not None:
                    cold.close()
            resources.close()
        except BaseException as cleanup:
            debt = True
            failure = cleanup if operation_error is None else BaseExceptionGroup(
                'fresh operation and cleanup failed', [operation_error, cleanup])
            partial = phase.data if phase is not None else data
            if business_data_sink is not None:
                try:
                    business_data_sink('cleanup_failed', partial)
                except BaseException as sink_error:
                    failure = BaseExceptionGroup('fresh cleanup and data sink failed', [failure, sink_error])
            failure.sdk_owner, failure.sdk_resources, failure.sdk_phase = owner, resources, phase
            failure.sdk_cold_inputs, failure.sdk_core, failure.sdk_activation = cold, core, activation
            failure.exchange_data = partial
            raise failure
        finally:
            if not debt:
                try:
                    if active:
                        activation.__exit__(None, None, None)
                    if core is not None:
                        core.close()
                except BaseException as cleanup:
                    failure = cleanup if operation_error is None else BaseExceptionGroup(
                        'fresh operation and core cleanup failed', [operation_error, cleanup])
                    partial = phase.data if phase is not None else data
                    if business_data_sink is not None:
                        try:
                            business_data_sink('cleanup_failed', partial)
                        except BaseException as sink_error:
                            failure = BaseExceptionGroup('fresh core cleanup and data sink failed', [failure, sink_error])
                    failure.exchange_data = partial
                    failure.sdk_core, failure.sdk_activation = core, activation
                    raise failure
