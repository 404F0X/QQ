"""Deferred fresh caller assembly/close MODEL; no Windows collection or network."""
from contextlib import contextmanager
import json
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import Mock, patch

import pytest
import own_sdk_nona2_bindings as subject
from test_own_sdk_onebot_bindings import PhysicalPath


def config():
    return dict(business_uin=0, machine_id_hex=b'MODEL-own-machine'.hex(),
        machine_id=b'MODEL-own-machine', bridge_path=Path('G:/bridge.dll'),
        worker_bridge_path=Path('G:/worker.dll'), loader_profile='MODEL-profile',
        task_root='G:/owned', state_id='fresh', run_root=PhysicalPath('G:/owned/fresh'),
        host='explicit.invalid', port=8080, connection_index=17, overall_timeout=10)


@pytest.mark.parametrize('appid', [None, '', '0', '19'])
def test_config_no_auth_profile_or_positive_uin_and_explicit_inputs(tmp_path, appid):
    data = config(); data.pop('machine_id'); data.pop('run_root')
    data['bridge_path'] = str(data['bridge_path']); data['worker_bridge_path'] = str(data['worker_bridge_path'])
    data['init_config'] = {'appid': appid}
    source = tmp_path / 'private-model-config.json'; source.write_text(json.dumps(data))
    with patch.object(subject, 'validate_owned_paths', return_value=PhysicalPath('G:/owned/fresh')):
        result = subject.read_live_config(source)
    assert result['business_uin'] == 0 and result['init_config'] == {'appid': appid}
    assert not any(name in result for name in ('expected_uin', 'profile', 'session_id', 'ws_url', 'token'))


@pytest.mark.parametrize('bad', ['01', '-1', '4294967296', '１２', 0])
def test_appid_outside_proved_domain_rejected_before_namespace(tmp_path, bad):
    data = config(); data.pop('machine_id'); data.pop('run_root')
    data.update(bridge_path='G:/bridge.dll', worker_bridge_path='G:/worker.dll', init_config={'appid': bad})
    source = tmp_path / 'private-model-config.json'; source.write_text(json.dumps(data))
    with patch.object(subject, 'validate_owned_paths') as paths:
        with pytest.raises(ValueError): subject.read_live_config(source)
        paths.assert_not_called()


@pytest.mark.parametrize('failure', [None, 'owner_close', 'collect', 'sink', 'sink_owner_close', 'core_close'])
def test_live_assembly_uses_real_resource_port_and_retains_cleanup_debt(failure):
    from qq_nt_replica import primary_fresh_sdk_session as session_module
    from qq_nt_replica import primary_windows_cold12_inputs as inputs_module
    events = []
    cfg = config()
    @contextmanager
    def activate():
        events.append('activate')
        yield
        events.append('deactivate')
    def core_close():
        events.append('core_close')
        if failure == 'core_close': raise OSError('MODEL core debt')
    core = NS(activate=activate, close=core_close)
    owner = NS()
    def owner_close():
        events.append('owner_close')
        if failure in ('owner_close', 'sink_owner_close'): raise OSError('MODEL debt')
    owner.close = owner_close
    def factory(**kwargs):
        events.append('factory')
        assert kwargs['own_business_config'] == {'uin': 0, 'machine_id': cfg['machine_id']}
        assert kwargs['primary_backend'] == 'direct'
        assert 'request_transport' not in kwargs and 'construction_setup' not in kwargs
        return owner
    class Resources:
        before = b''
        def acquire(self, actual, api, config):
            assert actual is owner
            events.append('collect')
            if failure == 'collect': raise RuntimeError('MODEL collection boundary')
            self.records, self.request_capi = (NS(key=7, value=b'MODEL-record'),), object()
            self.clock_inputs, self.random_environment, self.state17_owner = {}, object(), object()
        def close(self): events.append('resources_close')
        def persistence(self): return {'persistence_complete': 'UNKNOWN'}
    cold = NS(close=lambda: events.append('cold_close'))
    captured = {}
    class Phase:
        def __init__(self, **kwargs):
            captured.update(kwargs)
            self.data = kwargs['data']
            assert kwargs['owner'] is owner and kwargs['own_owner'] is True
            assert kwargs['cold12_inputs'] is cold and kwargs['own_cold12_inputs'] is True
            assert kwargs['appid_override'] is None
        def run(self):
            events.append('run')
            return NS(completion=NS(outcome='failed'))
        def close(self):
            events.append('phase_close')
            owner_close()
            cold.close()
    api = NS(open_windows_signer=factory, OwnImageModuleSpec=NS(for_loader_profile=lambda v: object()))
    with patch('signature_core.load_core', return_value=core), patch.object(subject, 'Resources', Resources), \
            patch.object(subject, 'load_source_api', return_value=api), \
            patch.object(subject, 'validate_owned_paths', return_value=cfg['run_root']), \
            patch.object(session_module, 'FreshNonA2SdkSession', Phase), \
            patch.object(inputs_module, 'WindowsCold12Inputs', return_value=cold):
        if failure is None:
            with patch('sys.setprofile', side_effect=AssertionError('must not profile')):
                result, persistence = subject.run_live(cfg)
            assert events[-5:] == ['owner_close', 'cold_close', 'resources_close', 'deactivate', 'core_close']
            assert captured['records'] is not None and result.completion.outcome == 'failed'
        elif failure == 'owner_close':
            with pytest.raises(OSError) as caught: subject.run_live(cfg)
            assert caught.value.sdk_owner is owner and caught.value.sdk_core is core
            assert not any(name in events for name in ('resources_close', 'deactivate', 'core_close', 'cold_close'))
        elif failure == 'collect':
            with pytest.raises(RuntimeError, match='collection boundary'): subject.run_live(cfg)
            assert events[-4:] == ['owner_close', 'resources_close', 'deactivate', 'core_close']
        elif failure == 'core_close':
            with pytest.raises(OSError, match='core debt') as caught: subject.run_live(cfg)
            assert caught.value.exchange_data.records == ((7, b'MODEL-record'),)
            assert caught.value.sdk_core is core and events[-2:] == ['deactivate', 'core_close']
        else:
            sink_events = []
            def sink(stage, data):
                sink_events.append((stage, data))
                if stage == 'records': raise OSError('MODEL sink primary')
            with pytest.raises(BaseException) as caught:
                subject.run_live(cfg, business_data_sink=sink)
            data = caught.value.exchange_data
            assert data.records == ((7, b'MODEL-record'),)
            assert [stage for stage, data in sink_events] == (['records', 'failed'] if failure == 'sink'
                                                            else ['records', 'failed', 'cleanup_failed'])
            if failure == 'sink':
                assert str(caught.value) == 'MODEL sink primary'
                assert events[-4:] == ['owner_close', 'resources_close', 'deactivate', 'core_close']
            else:
                assert isinstance(caught.value, BaseExceptionGroup)
                assert [str(error) for error in caught.value.exceptions] == ['MODEL sink primary', 'MODEL debt']
                assert caught.value.sdk_owner is owner and caught.value.sdk_core is core
                assert not any(name in events for name in ('resources_close', 'deactivate', 'core_close'))


def test_cli_reports_summary_without_new_private_exchange_bytes(capsys):
    import run_own_sdk_nona2_candidate as cli
    from qq_nt_replica.primary_fresh_sdk_session import ExchangeData, FreshSdkResult
    from qq_nt_replica.primary_own_sdk_response import OwnCompletionResult
    data = ExchangeData(raw_reply=b'PRIVATE_RAW_REPLY')
    result = FreshSdkResult(OwnCompletionResult('failed', 'sdk_status', 1003, False, None), None, None, data)
    with patch.object(subject, 'read_live_config', return_value={}), \
            patch.object(subject, 'run_live', return_value=(result, {'persistence_complete': 'UNKNOWN'})):
        assert cli.main(['--config', 'private-model.json', '--run']) == 1
    output = capsys.readouterr().out
    assert 'PRIVATE_RAW_REPLY' not in output and 'raw_reply' not in output
    assert json.loads(output)['consumption'] == 'UNKNOWN'
