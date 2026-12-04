"""Fresh no-override class2 session. No Auth/profile/peer or A2 gate mutation."""
from dataclasses import dataclass, replace
import hashlib
import math
import time

from .errors import InputError
from .primary_source_cold12_binding import DisabledEnvironment
from .primary_sso_frame_carrier import SsoFrameCarrier
from .primary_signature_result import SignInputMetadata


@dataclass(frozen=True, repr=False)
class OriginalData:
    command: bytes
    body: bytes
    sdk_sequence: int
    serialized_records: bytes
    decode_material_raw: bytes


@dataclass(frozen=True, repr=False)
class EncodedData:
    frame: bytes
    wire_sequence: int
    sdk_sequence: int
    signature_result: object


@dataclass(frozen=True, repr=False)
class ExchangeData:
    records: tuple | None = None
    original: OriginalData | None = None
    encoded: EncodedData | None = None
    raw_reply: bytes | None = None
    completion: object = None
    cache_before: bytes | None = None
    cache_installed: bytes | None = None
    cache_after: bytes | None = None
    followup: object = None
    consumption: str = 'UNKNOWN'


@dataclass(frozen=True, repr=False)
class FreshSdkResult:
    completion: object
    sign_result: object
    observation: object
    data: ExchangeData | None = None


class FreshNonA2SdkSession:
    def __init__(self, *, owner, records, request_capi, clock_inputs, random_environment,
                 state17_owner, cold12_inputs, connector, connection_index, deadline,
                 own_owner, own_cold12_inputs, business_data_sink=None, init_config=None,
                 appid_override=None, clock=time.monotonic, data=None):
        if (not callable(connector) or not callable(clock) or
                business_data_sink is not None and not callable(business_data_sink) or
                type(deadline) not in (int, float) or not math.isfinite(deadline) or deadline <= clock() or
                type(own_owner) is not bool or type(own_cold12_inputs) is not bool):
            raise InputError('FRESH_EXPLICIT_INPUTS')
        owner._check_owner()
        if (owner._signer.runtime.request_transport is not None or
                getattr(owner._signer, '_own_sdk_request', None) is not None or
                getattr(owner, '_own_cold12', None) is not None):
            raise InputError('FRESH_BINDING_CONFLICT')
        owner.own_business_identity()
        self.owner, self.runtime = owner, owner._signer.runtime
        self.records, self.business_data_sink = records, business_data_sink
        self.data = ExchangeData() if data is None else data
        if type(self.data) is not ExchangeData:
            raise InputError('FRESH_EXCHANGE_DATA_REQUIRED')
        self.own_owner = own_owner
        self.request_config = dict(request_capi=request_capi, clock_inputs=clock_inputs,
            random_environment=random_environment, state17_owner=state17_owner)
        self.cold_config = dict(inputs=cold12_inputs, own_inputs=own_cold12_inputs,
            appid_override=appid_override, env_setting=DisabledEnvironment(), init_config=init_config)
        self.carrier = SsoFrameCarrier(connector, routing_number=0, connection_index=connection_index,
                                      deadline=deadline, clock=clock)
        self.component = self.original = self.encoded = self.binding = None
        self.bind_attempted = self.unbound_closed = False
        self.unbound_failure = None
        self.state = 'new'
        self.diagnostic_stage = 'fresh_inputs'

    def __repr__(self):
        return '<FreshNonA2SdkSession private>'

    def __reduce_ex__(self, protocol):
        raise TypeError('FRESH_RAM_ONLY')

    def _save(self, stage, **values):
        self.data = replace(self.data, **values)
        if self.business_data_sink is not None:
            self.business_data_sink(stage, self.data)

    def _cache_value(self):
        # The existing business cache port, not object enumeration or a memory probe.
        value = self.owner._signer.response_cache.value
        if type(value) is not bytes:
            raise InputError('FRESH_CACHE_BYTES_REQUIRED')
        return value

    def _consumed(self):
        data, result = self.data, self.data.followup
        meta = None if result is None else result.metadata
        installed = data.cache_installed
        completion = data.completion
        if (completion is not None and completion.outcome == 'processed' and
                completion.stage == 'publication' and completion.code is None and
                completion.cache_updated is True and completion.publication is not None and
                type(meta) is SignInputMetadata and meta.cache_selected is True and
                self.owner._signer.runtime is self.runtime and
                meta.runtime_identity == id(self.runtime) and installed is not None and installed and
                data.cache_before is not None and installed != data.cache_before and
                data.cache_after == installed and result.extra == installed and
                meta.material_length == len(installed) and
                meta.material_sha256 == hashlib.sha256(installed).hexdigest() and
                meta.command_sha256 == hashlib.sha256(data.original.command).hexdigest() and
                meta.payload_sha256 == hashlib.sha256(data.original.body).hexdigest()):
            return 'OBSERVED'
        return 'UNKNOWN'

    def run(self):
        if self.state != 'new':
            raise InputError('FRESH_SINGLE_USE')
        self.state = 'running'
        try:
            if self.data.records is None:
                self._save('records', records=tuple((r.key, r.value) for r in self.records))
            if self.data.cache_before is None:
                self._save('cache_before', cache_before=self._cache_value())
            self.diagnostic_stage = 'fresh_initialize'
            self.owner.initialize_own_sdk_request(**self.request_config)
            self.component = self.owner._signer._own_sdk_request
            self.bind_attempted = True
            self.owner.bind_own_cold12(**self.cold_config)
            self.binding = self.owner._own_cold12
            self.diagnostic_stage = 'fresh_ping'
            self.carrier.start()
            self.diagnostic_stage = 'fresh_create'
            # Real default receiver/flags determine nonA2. No external selection
            # override, set_session_id, AuthDTO or synthetic peer is supplied.
            self.original = self.owner.create_own_device_request(self.records)
            original = self.original
            self._save('original', original=OriginalData(original.command, original.body,
                original.sdk_sequence, original.serialized_records, original.decode_material.raw))
            self.diagnostic_stage = 'fresh_encode'
            self.encoded = self.owner.encode_own_cold12(self.original)
            encoded = self.encoded
            self._save('encoded', encoded=EncodedData(encoded.frame, encoded.wire_sequence,
                encoded.sdk_sequence, encoded.signature_result))
            self.diagnostic_stage = 'fresh_exchange'
            frame = self.carrier.exchange(self.encoded.frame)
            self._save('raw_reply', raw_reply=frame)  # Sink runs before any decoder/receive call.
            self.diagnostic_stage = 'fresh_receive'
            completion = self.owner.receive_own_cold12(self.encoded, frame)
            saved_completion = replace(completion, publication=None if completion.publication is None
                                       else dict(completion.publication))
            self._save('completion', completion=saved_completion)
            followup = None
            if (completion.outcome == 'processed' and completion.stage == 'publication' and
                    completion.code is None and completion.cache_updated is True and
                    completion.publication is not None):
                self._save('installed', cache_installed=self._cache_value())
                self.diagnostic_stage = 'fresh_sign_consumer'
                followup = self.owner.sign_result(self.original.command, self.original.body)
                self._save('followup', followup=followup)
            self._save('after', cache_after=self._cache_value())
            if followup is not None:
                self._save('consumption', consumption=self._consumed())
            self.state = 'returned' if completion.outcome != 'failed' else 'failed'
            return FreshSdkResult(completion, followup, {'consumption': self.data.consumption}, self.data)
        except BaseException as error:
            self.state = 'failed'
            error.exchange_data = self.data
            if self.business_data_sink is not None:
                try:
                    self.business_data_sink('failed', self.data)
                except BaseException as sink_error:
                    failure = BaseExceptionGroup('fresh operation and data sink failed', [error, sink_error])
                    failure.exchange_data = self.data
                    raise failure from None
            raise  # Caller closes and preserves both operation and cleanup errors.

    def close(self):
        if self.state == 'closed':
            return
        self.state = 'stopping'
        self.diagnostic_stage = 'fresh_carrier_close'
        self.carrier.close()  # Failure retains owner, pending and all backing.
        if self.original is None and self.component is not None and self.component._pending:
            raise InputError('FRESH_UNRETURNED_PENDING')
        if self.original is not None and self.component is not None:
            if any(request is self.original for request, bound in self.component._pending):
                self.diagnostic_stage = 'fresh_cancel'
                self.owner.cancel_own_device_request(self.original)
        self.diagnostic_stage = 'fresh_inputs_close'
        binding = self.binding or getattr(self.owner, '_own_cold12', None)
        if binding is not None:
            binding.close()
        elif not self.bind_attempted and self.cold_config['own_inputs'] and not self.unbound_closed:
            if self.unbound_failure is not None:
                raise self.unbound_failure
            try:
                self.cold_config['inputs'].close()
            except BaseException as error:
                self.unbound_failure = error
                raise
            self.unbound_closed = True
        if self.own_owner:
            self.diagnostic_stage = 'fresh_owner_close'
            self.owner.close()
        self.owner = self.runtime = self.component = self.original = self.encoded = self.binding = None
        self.records = self.request_config = self.cold_config = self.business_data_sink = self.carrier = None
        self.state = 'closed'
