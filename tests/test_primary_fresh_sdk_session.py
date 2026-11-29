"""MODEL session integration using real request/cold12/pending and explicit fake IO."""
from dataclasses import replace
from types import SimpleNamespace as NS
import socket
import threading
import time

import pytest
from test_primary_own_bootstrap_sdk_session import ModelOwner
from test_primary_own_sdk_request import Capi
from test_primary_source_cold12_binding import Inputs
from test_primary_source_cold12_reply import frame, word
from qq_nt_replica.primary_fresh_sdk_session import FreshNonA2SdkSession
from qq_nt_replica.primary_sso_frame_carrier import SsoFrameCarrier
from qq_nt_replica.primary_sso_socket import SsoSocket
from qq_nt_replica.primary_sso_tea import tea_decrypt
from qq_nt_replica.primary_worker_consumer import DeviceRecord
from qq_nt_replica.primary_own_sdk_response import OwnCompletionResult
from qq_nt_replica.primary_signature_result import PrimarySignatureResult, SignInputMetadata
from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable


class Channel:
    def __init__(self, owner, *, mismatch=False, status=0, encryption=2, bad_ping=False):
        self.owner, self.mismatch, self.status, self.encryption = owner, mismatch, status, encryption
        self.bad_ping = bad_ping
        self.sent, self.incoming, self.closed = [], [], 0
    def _claim_transport(self):
        pass
    def send(self, data):
        self.sent.append(data)
        if len(self.sent) == 1:
            assert data[8:12] == bytes(4) and data[17:21] == word(77)
            self.incoming.append(data if not self.bad_ping else data[:-1] + b'\xff')
        else:
            assert data[8] == 2  # Actual fullframe explicit class2 key policy.
            route_offset = 9 + int.from_bytes(data[9:13], 'big') + 1
            assert data[route_offset:route_offset + 4] == word(4)
            cipher_offset = route_offset + int.from_bytes(data[route_offset:route_offset + 4], 'big')
            self.plain = tea_decrypt(data[cipher_offset:], bytes(16))
            sequence = int.from_bytes(self.plain[4:8], 'big')
            pending = self.owner._signer._own_sdk_request._pending[0][0]
            self.incoming.append(frame(encryption=self.encryption, sequence=sequence + int(self.mismatch),
                command=pending.command, status=self.status, payload=b'\x10\xeb\x07'))
    def receive(self, *, timeout):
        return self.incoming.pop(0) if self.incoming else None
    def close(self):
        self.closed += 1


def fixture(**options):
    owner = ModelOwner()
    owner._own_business_uin = 0  # Business identity is independent of route0.
    inputs = Inputs()
    channel = Channel(owner, **options.pop('channel', {}))
    config = dict(owner=owner, records=(DeviceRecord(7, b'x' * 9000),), request_capi=Capi(),
        clock_inputs=dict(wall_seconds=lambda: 1, monotonic_ns=lambda: 1, clock_ns=lambda: 1),
        random_environment=NS(random_bytes=lambda n: b'1234'), state17_owner=None,
        cold12_inputs=inputs, own_cold12_inputs=True, own_owner=True,
        connector=lambda **kw: channel, connection_index=77, deadline=100., clock=lambda: 1.,
        business_data_sink=None)
    config.update(options)
    return FreshNonA2SdkSession(**config), owner, channel, inputs


@pytest.mark.parametrize('appid,want', [(None, 0x20067c69), (0, 0x20067c69), (123, 123)])
def test_default_nona2_original_real_codec_single_sign_and_appid(appid, want):
    phase, owner, channel, inputs = fixture(appid_override=appid)
    try:
        result = phase.run()
        component = owner._signer._own_sdk_request
        assert component.flags == 0 and component._session_receiver is None and component._session_id is None
        assert phase.original.command.endswith(b'SsoEstablishShareKey')
        assert phase.encoded._request is phase.original and phase.encoded.sdk_sequence == phase.original.sdk_sequence
        assert len(channel.sent[1]) > 8192 and len(phase.original.body) > 8192
        assert owner.signs == [(phase.original.command, phase.original.body)]
        assert channel.plain[8:12] == word(want)
        assert channel.plain[16:28] == bytes(10) + b'\x01\0'
        assert (result.completion.outcome, result.completion.stage) == ('failed', 'sdk_status')
        assert result.sign_result is None and not component._pending
    finally:
        phase.close()
    assert channel.closed == inputs.closes == owner.closes == 1
    phase.close()
    assert owner.closes == 1


def test_config_service_is_same_binding_not_login_profile():
    phase, owner, channel, inputs = fixture(init_config={'appid': '19'})
    try:
        phase.run()
        service = owner._own_cold12.appid_service
        assert service.binding is owner._own_cold12 and service.current_appid() == 19
        assert channel.plain[8:12] == word(19)
    finally:
        phase.close()


@pytest.mark.parametrize('channel,error', [({'mismatch': True}, 'wire sequence'),
                                         ({'encryption': 1}, 'type1 current'),
                                         ({'bad_ping': True}, 'PING_MISMATCH')])
def test_mismatch_or_missing_peer_failure_retains_then_close_cancels(channel, error):
    phase, owner, port, inputs = fixture(channel=channel)
    with pytest.raises(Exception, match=error):
        phase.run()
    component = owner._signer._own_sdk_request
    assert len(component._pending) == (0 if channel.get('bad_ping') else 1)
    phase.close()
    assert not component._pending and port.closed == inputs.closes == owner.closes == 1


def test_sso_error_settles_original_without_sdk_completion_or_followup():
    phase, owner, port, inputs = fixture(channel={'status': -10003})
    try:
        result = phase.run()
        assert (result.completion.stage, result.completion.code) == ('sso', -10003)
        assert not owner._signer._own_sdk_request._pending and result.sign_result is None
    finally:
        phase.close()


def test_model_positive_completion_port_is_only_path_to_same_original_followup():
    phase, owner, port, inputs = fixture()
    completed = []
    def complete(original, body, *, transport_status):
        # Explicit controlled publication port, not simulated server acceptance.
        owner._signer._own_sdk_request._take(original)
        completed.append((original, body, transport_status))
        return OwnCompletionResult('processed', 'publication', None, True, {'MODEL': True})
    owner.complete_own_device_request = complete
    try:
        result = phase.run()
        assert completed == [(phase.original, b'\x10\xeb\x07', 0)]
        assert owner.signs == [(phase.original.command, phase.original.body)] * 2
        assert result.observation['consumption'] == 'UNKNOWN'
    finally:
        phase.close()


def test_owner_close_debt_retains_phase_and_borrowed_inputs_and_feature_boundary():
    phase, owner, port, inputs = fixture()
    def boundary(*args, **kwargs):
        raise PrimarySemanticUnavailable('feature4=1 M/W missing')
    owner.create_own_device_request = boundary
    with pytest.raises(PrimarySemanticUnavailable, match='feature4=1'):
        phase.run()
    assert len(port.sent) == 1 and not owner.signs
    original_close = owner.close
    owner.close = lambda: (_ for _ in ()).throw(OSError('MODEL owner close debt'))
    with pytest.raises(OSError):
        phase.close()
    assert phase.owner is owner and phase.runtime is owner._signer.runtime
    assert phase.records is not None and inputs.closes == 1
    owner.close = original_close
    phase.close()


def test_raw_reply_sink_precedes_receive_and_decode_failure_keeps_owning_data():
    events = []
    phase, owner, port, inputs = fixture(business_data_sink=lambda stage, data: events.append((stage, data)))
    def reject(encoded, raw):
        assert events[-1][0] == 'raw_reply' and events[-1][1].raw_reply == raw
        raise InputError('MODEL decode failure')
    owner.receive_own_cold12 = reject
    with pytest.raises(InputError, match='decode failure') as caught:
        phase.run()
    data = caught.value.exchange_data
    assert data is phase.data and data.raw_reply is not None and data.completion is None
    assert data.records == ((7, b'x' * 9000),)
    assert data.original.command == phase.original.command
    assert data.original.decode_material_raw == phase.original.decode_material.raw
    assert data.encoded.frame == phase.encoded.frame and events[-1][0] == 'failed'
    phase.close()
    assert data.original.body and data.encoded.frame and data.raw_reply


def test_completion_persists_before_followup_failure_without_profile():
    events = []
    phase, owner, port, inputs = fixture(business_data_sink=lambda stage, data: events.append((stage, data)))
    def complete(original, body, **kwargs):
        owner._signer._own_sdk_request._take(original)
        return OwnCompletionResult('processed', 'publication', None, True, {'MODEL': True})
    owner.complete_own_device_request = complete
    original_sign = owner.sign_result
    def sign(command, body):
        if len(owner.signs) == 1:
            assert any(stage == 'completion' for stage, data in events)
            raise RuntimeError('MODEL followup failure')
        return original_sign(command, body)
    owner.sign_result = sign
    from unittest.mock import patch
    with patch('sys.setprofile', side_effect=AssertionError('must not profile')):
        with pytest.raises(RuntimeError, match='followup failure') as caught:
            phase.run()
    assert caught.value.exchange_data.completion.stage == 'publication'
    assert caught.value.exchange_data.followup is None
    phase.close()


def test_raw_reply_sink_failure_is_primary_and_no_receive_occurs():
    stages = []
    def sink(stage, data):
        stages.append(stage)
        if stage == 'raw_reply': raise OSError('MODEL durable write failed')
    phase, owner, port, inputs = fixture(business_data_sink=sink)
    def must_not_receive(*args, **kwargs): raise AssertionError('receive must follow sink')
    owner.receive_own_cold12 = must_not_receive
    with pytest.raises(OSError, match='durable write') as caught: phase.run()
    assert caught.value.exchange_data.raw_reply is not None and stages[-1] == 'failed'
    phase.close()
    assert port.closed == inputs.closes == owner.closes == 1


@pytest.mark.parametrize('installed,cache_selected', [(b'', True), (b'NEW', None), (b'NEW', True)])
def test_consumption_requires_nonempty_install_and_actual_selected_input(installed, cache_selected):
    import hashlib
    phase, owner, port, inputs = fixture()
    cache = NS(value=b'BEFORE')
    owner._signer.response_cache = cache
    original_sign = owner.sign_result
    def complete(original, body, **kwargs):
        owner._signer._own_sdk_request._take(original)
        cache.value = installed
        return OwnCompletionResult('processed', 'publication', None, True, {'MODEL': True})
    owner.complete_own_device_request = complete
    def sign(command, body):
        if len(owner.signs) == 0: return original_sign(command, body)
        meta = SignInputMetadata(id(owner._signer.runtime), hashlib.sha256(installed).hexdigest(), len(installed),
            hashlib.sha256(command).hexdigest(), hashlib.sha256(body).hexdigest(), 'MODEL-digest', cache_selected)
        return PrimarySignatureResult(b'MODEL-followup', installed, b'', meta)
    owner.sign_result = sign
    try:
        result = phase.run()
        assert result.data.cache_before == b'BEFORE' and result.data.cache_installed == installed
        assert result.data.cache_after == installed
        assert result.data.consumption == ('OBSERVED' if installed and cache_selected else 'UNKNOWN')
    finally:
        phase.close()


def test_own_loopback_large_frame_and_matching_route0_index():
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0)); listener.listen(1); listener.settimeout(3)
    failures = []
    payload = word(9004) + b'M' * 9000
    def server():
        try:
            with listener.accept()[0] as connection:
                connection.settimeout(3)
                def exact(count):
                    raw = b''
                    while len(raw) < count:
                        chunk = connection.recv(count - len(raw))
                        assert chunk
                        raw += chunk
                    return raw
                ping = exact(21)
                assert ping[8:12] == bytes(4) and ping[17:21] == word(77)
                connection.sendall(ping[:7]); connection.sendall(ping[7:])
                prefix = exact(4); body = exact(int.from_bytes(prefix, 'big') - 4)
                assert prefix + body == payload
                connection.sendall(prefix + body)
        except BaseException as error:
            failures.append(error)
    thread = threading.Thread(target=server)
    thread.start()
    carrier = SsoFrameCarrier(lambda **kw: SsoSocket.connect('127.0.0.1', listener.getsockname()[1], **kw),
        routing_number=0, connection_index=77, deadline=time.monotonic() + 3, clock=time.monotonic)
    try:
        carrier.start(); assert carrier.exchange(payload) == payload
    finally:
        carrier.close(); listener.close(); thread.join(4)
    assert not thread.is_alive() and not failures
