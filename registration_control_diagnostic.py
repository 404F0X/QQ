"""Private one-shot InfoSync observation on Fresh's new TCP, never ONLINE.

The original overlay accepts outer SSO zero after its message parser returns.
That rule proves neither independent business acceptance nor SIGN validation.
Import only after the canonical core has been activated.
"""
from dataclasses import asdict
from hashlib import sha256
import os
import time

from qq_nt_replica.primary_authenticated_sdk_session import (
    FreshNormalSdkSession, _observe_cache_consumer)
from qq_nt_replica.primary_sso_frame_carrier import SsoFrameCarrier


class RegistrationControlError(RuntimeError):
    pass


def authenticated_request_fields(frame, key):
    """Read only the fixed type12/type1 request grammar used by this experiment."""
    from qq_nt_replica.primary_source_cold12_reply import _Reader
    from qq_nt_replica.primary_sso_tea import tea_decrypt
    outer = _Reader(frame)
    if outer.word() != len(frame) or outer.word() != 12 or outer.take(1) != b'\x01':
        raise RegistrationControlError('UID_REQUEST_FRAME')
    outer.string()  # Authenticated outer ticket, retained only in original capture.
    if outer.take(1) != b'\0':
        raise RegistrationControlError('UID_REQUEST_FLAG')
    outer.string()
    body = _Reader(tea_decrypt(outer.take(len(frame)-outer.offset), key))
    end = body.word()
    sequence, dword0, language = body.word(), body.word(), body.word()
    fixed = body.take(12)
    body.string()
    command = body.string()
    body.string()
    string20 = body.string()
    body.string()
    string8 = body.take(int.from_bytes(body.take(2), 'big')-2)
    reserve = body.string()
    if body.offset != end:
        raise RegistrationControlError('UID_REQUEST_HEAD_LENGTH')
    payload = body.string()
    if body.offset != len(body.data):
        raise RegistrationControlError('UID_REQUEST_TRAILING')
    return dict(sequence=sequence, command=command, payload=payload, reserve=reserve,
                string8=string8, string20=string20, fixed=fixed, dword0=dword0, language=language)


class DiagnosticCarrier(SsoFrameCarrier):
    """Keep inherited physical IO; add synchronous selection on this socket."""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.exchanges = 0
        self._selecting = False

    def exchange(self, frame, *, response_selector=None, on_unmatched=None, deadline=None):
        if ((response_selector is None) != (on_unmatched is None) or
                response_selector is not None and
                (not callable(response_selector) or not callable(on_unmatched))):
            raise RegistrationControlError('REG_SELECTION_INPUTS')
        if self._selecting or self._inflight or self.exchanges >= 11:
            raise RegistrationControlError('REG_CAP_OR_INFLIGHT')
        self._live()
        if not self._published:
            raise RegistrationControlError('REG_MATCHING_PING_REQUIRED')
        if (type(frame) is not bytes or not 4 <= len(frame) <= self._MAX or
                int.from_bytes(frame[:4], 'big') != len(frame)):
            raise RegistrationControlError('REG_COMPLETE_FRAME_REQUIRED')
        old_deadline = self._deadline
        if deadline is not None:
            self._deadline = min(old_deadline, deadline)
        self._selecting = True
        self.exchanges += 1
        try:
            self._live()
            self._send(frame)
            while True:
                response = self._frame()
                if response_selector is None:
                    return response
                try:
                    selected = response_selector(response)
                    if type(selected) is not bool:
                        raise RegistrationControlError('REG_SELECTION_RESULT')
                except BaseException as error:
                    try:
                        on_unmatched(response, error=error)
                    except BaseException as preservation:
                        raise BaseExceptionGroup('Registration decode and preservation failed',
                                                 [error, preservation]) from None
                    raise
                if selected:
                    return response
                receipt = on_unmatched(response, error=None)
                if not isinstance(receipt, dict) or not receipt:
                    raise RegistrationControlError('REG_UNMATCHED_NOT_PRESERVED')
        finally:
            self._deadline = old_deadline
            self._selecting = False


class RegistrationControlSession(FreshNormalSdkSession):
    def __init__(self, material, profile, *, uid_only=False, **kwargs):
        if type(uid_only) is not bool:
            raise RegistrationControlError('UID_EXPERIMENT_EXPLICIT_BOOL')
        super().__init__(material, profile, **kwargs)
        self._uid_only, self._registration_wire_uid = uid_only, None
        if self._carrier is not None:
            raise RegistrationControlError('REG_NEW_TCP_REQUIRED')
        self._registration_material, self._registration_profile = material, profile
        self._registration_attempted = False
        self._carrier = DiagnosticCarrier(self._connect, routing_number=0,
            connection_index=self._index, deadline=self._deadline, clock=time.monotonic)
        # This flag enables Normal's selector/sink capability only. No resident
        # carrier is accepted/bound and no authenticated socket is claimed.
        self._resident_carrier = True
        self.diagnostics['registration_control'] = dict(
            credentials='historical_credentials', connection='new_tcp_unregistered',
            registration_attempted=False, registration_outer_accepted=False,
            registration_original_parser_accepted=False,
            registration_business_independently_verified='unknown',
            sign_server_validation='unknown', sdk_refresh='not_run',
            first_online=True, first_online_new_tcp_contract='unverified_hypothesis',
            profile_build='51728', source_build='52230', resident_qualification=False)
        self.diagnostics['registration_control']['input_experiment'] = 'uid_only' if uid_only else 'baseline'

    def _pending_snapshot(self):
        with self._normal._lock:
            return tuple((item, item.snapshot, item.started, item.completion_attempted,
                          item.wire_sequence) for item in self._normal._queue)

    def _pending_unchanged(self, before, stage):
        after = self._pending_snapshot()
        matches = len(before) == len(after) and all(
            a[0] is b[0] and a[1] is b[1] and a[2:] == b[2:]
            for a, b in zip(before, after))
        self._record('registration_pending', stage=stage, unchanged=matches,
            before=[(id(row[0]), id(row[1]), *row[2:]) for row in before],
            after=[(id(row[0]), id(row[1]), *row[2:]) for row in after])
        if not matches:
            raise RegistrationControlError('REG_PENDING_CHANGED_' + stage)

    def _exchange_refresh_batch(self):
        if self._registration_attempted:
            raise RegistrationControlError('REG_SINGLE_ATTEMPT')
        pending = self._pending_snapshot()
        if not pending:
            return  # Never manufacture an SDK refresh or registration trigger.
        if not (self.diagnostics['verified_install'] and self.diagnostics['next_sign_consumed']):
            raise RegistrationControlError('REG_POSTPROOF_REQUIRED')
        self._registration_attempted = True
        state = self.diagnostics['registration_control']
        state.update(registration_attempted=True, connection='registration_attempted')
        self._record('registration_begin', **state)
        identity = (self._owner, self._runtime, self._normal.binding) if getattr(self, '_uid_only', False) else None
        try:
            self._register(pending)
            self._pending_unchanged(pending, 'after_registration')
            if identity is not None:
                self._apply_uid_only(pending, identity)
        except BaseException:
            self._pending_unchanged(pending, 'registration_failed')
            raise
        state['sdk_refresh'] = 'running_original_batch'
        try:
            return super()._exchange_refresh_batch()
        finally:
            state['sdk_refresh'] = self.diagnostics.get('refresh_batch', {}).get('status', 'failed')
            state['subsequent_wire_sequences'] = [row.get('wire_sequence') for row in
                self.diagnostics.get('refresh_batch', {}).get('items', [])]
            self._record('registration_handoff', **state)

    def _apply_uid_only(self, pending, identity):
        from qq_nt_replica.primary_source_cold12 import SourceCold12Options, SourceCold12Reserve
        normal, owner, runtime = self._normal, self._owner, self._runtime
        state = self.diagnostics['registration_control']
        normal._idle()
        if (owner is not identity[0] or runtime is not identity[1] or normal.binding is not identity[2] or
                normal._owner is not owner or normal._runtime is not runtime or
                owner.signer.runtime is not runtime or runtime.request_transport is not normal.binding or
                normal._carrier is not self._carrier or normal._encoder is not self._encoder or
                normal._closed or normal._stepping or self._carrier._inflight or self._carrier._selecting or
                state['registration_outer_accepted'] is not True or
                state['registration_original_parser_accepted'] is not True):
            raise RegistrationControlError('UID_EXPERIMENT_IDLE_ASSOCIATION')
        self._pending_unchanged(pending, 'before_uid_input')
        uid = self._registration_material.uid.encode('utf-8', errors='strict')
        if not uid or self._registration_wire_uid != uid:
            raise RegistrationControlError('UID_EXPERIMENT_REGISTERED_VALUE')
        original = normal._options
        if (type(original) is not SourceCold12Options or type(original.reserve) is not SourceCold12Reserve or
                original.reserve.field16 is not None or original.string8 != b''):
            raise RegistrationControlError('UID_EXPERIMENT_BASELINE_OPTIONS')
        normal.configure_session_uid(uid)
        changed = normal._options
        before, after = asdict(original), asdict(changed)
        after['reserve']['field16'] = before['reserve']['field16']
        if changed is original or changed.reserve.field16 != uid or before != after:
            raise RegistrationControlError('UID_EXPERIMENT_OPTIONS_DELTA')
        self._record('uid_input_intervention', experiment='uid_only',
            input_source='diagnostic_registration',
            interpretation='experimental input; Native SessionInit qualification unknown; not strict cross-run A/B',
            changed_fields=['reserve.field16'], before=asdict(original), after=asdict(changed),
            registered_uid=uid, owner_identity=id(owner), runtime_identity=id(runtime),
            binding_identity=id(normal.binding), sdk_sign_metadata='unknown; original wire capture only')
        self._pending_unchanged(pending, 'after_uid_input')
        state['uid_input_applied'] = True

    def _provider(self, expected, epoch, pending):
        from independent_login_account_registration import common as G
        from independent_login_account_registration.registration import REGISTER_COMMAND
        from qq_nt_replica.primary_signature_result import PrimarySignatureResult, SignInputMetadata
        from qq_nt_replica.primary_material import request_context_digest
        from host129_policy_overlay import policy_domain
        material = self._registration_material
        owner, runtime = self._owner, self._runtime

        def sign(request):
            self._live()
            if (request is not expected or request.epoch is not epoch or
                    type(request.sequence) is not int or not 0 < request.sequence < 1 << 31 or
                    request.command != REGISTER_COMMAND or not request.payload or
                    request.deadline_monotonic > self._deadline or
                    time.monotonic() >= request.deadline_monotonic or
                    request.guid != material.provenance.device.guid or
                    request.uin != material.uin or request.uid != material.uid or
                    owner is not self._owner or owner.signer.runtime is not runtime or
                    owner.own_business_identity() != (str(material.uin).encode('ascii'),
                        material.provenance.device.guid.hex().encode('ascii'))):
                raise RegistrationControlError('REG_PROVIDER_ASSOCIATION')
            self._pending_unchanged(pending, 'before_sign')
            cache = owner.signer.response_cache
            installed = cache.value
            completion = owner.signer._last_request_completion
            if cache.runtime is not runtime or not installed:
                raise RegistrationControlError('REG_INSTALLED_CACHE_REQUIRED')
            try:
                with _observe_cache_consumer(runtime, cache, installed) as consumed, policy_domain(runtime):
                    result = owner.sign_result(request.command, request.payload)
            finally:
                self._pending_unchanged(pending, 'after_sign')
            metadata = result.metadata if type(result) is PrimarySignatureResult else None
            self._record('registration_sign', owner_identity=id(owner), runtime_identity=id(runtime),
                command=request.command, payload=request.payload, sequence=request.sequence,
                sign=getattr(result, 'sign', None), extra=getattr(result, 'extra', None),
                token=getattr(result, 'token', None), observer=dict(consumed),
                metadata=asdict(metadata) if type(metadata) is SignInputMetadata else None)
            if (time.monotonic() >= request.deadline_monotonic or
                    self._owner is not owner or self._runtime is not runtime or
                    owner.signer.runtime is not runtime or
                    owner.signer._last_request_completion is not completion or
                    owner.signer.response_cache is not cache or
                    type(metadata) is not SignInputMetadata or not result.sign or
                    not consumed['available'] or not consumed['returned'] or
                    metadata.runtime_identity != id(runtime) or metadata.cache_selected is not True or
                    result.extra != installed or cache.value != installed or
                    metadata.material_sha256 != sha256(installed).hexdigest() or
                    metadata.material_length != len(installed) or
                    metadata.command_sha256 != sha256(request.command).hexdigest() or
                    metadata.payload_sha256 != sha256(request.payload).hexdigest() or
                    metadata.digest_sha256 != sha256(request_context_digest(
                        result.extra, result.token, request.payload)).hexdigest()):
                raise RegistrationControlError('REG_SIGN_NOT_PROVED')
            return G.SigningReply(request, result.sign, result.extra, result.token)
        return sign

    def _register(self, pending):
        from independent_login_account_registration import common as G
        from independent_login_account_registration.registration import (
            RegistrationProfile, REGISTER_COMMAND, build_registration_body,
            classify_registration_response)
        import independent_qr_login as Q
        from envelope import Envelope
        from registration_overlay.message import message
        from qq_nt_replica.primary_source_cold12_reply import decode_source_cold12_header
        from qq_nt_replica.primary_windows_signer_setup import BUSINESS_QUA

        self.diagnostic_stage = 'registration_control_prepare'
        material, profile = self._registration_material, self._registration_profile
        device = material.provenance.device
        registration = RegistrationProfile('9.9.33-51728', 'Windows_NT', '10.0.26300',
            'win32', 'fixed windows.ts25-34; self real OS system kernel')
        payload = build_registration_body(material, registration, device,
                                          first_online=True, entropy=os.urandom)
        # One allocation from the same counter used by the subsequent SDK batch.
        sequence = self._encoder.counter.next()
        if type(sequence) is not int or not 0 < sequence < 1 << 31:
            raise RegistrationControlError('REG_SEQUENCE_POSITIVE_INT31')
        epoch = object()
        request = G.OutboundInput(epoch, sequence, REGISTER_COMMAND, payload, device.guid,
            material.uin, material.uid, int(time.time()), BUSINESS_QUA.decode('ascii'),
            min(self._deadline, time.monotonic() + 120.0))
        self._record('registration_request', sequence=sequence, command=REGISTER_COMMAND,
            payload=payload, registration_profile=asdict(registration), qua=request.qua,
            raw_sign_inputs=('command', 'payload'), owner_identity=id(self._owner),
            runtime_identity=id(self._runtime), deadline=request.deadline_monotonic)
        provider = self._provider(request, epoch, pending)
        provider_error = []
        def preserving_provider(value):
            try:
                return provider(value)
            except BaseException as error:
                provider_error.append(error)
                raise
        self.diagnostic_stage = 'registration_control_sign'
        try:
            signed = G.sign_request(request, preserving_provider)
        except BaseException:
            if provider_error:
                raise provider_error[0]
            raise
        envelope = Envelope(Q, __import__('independent_login_account_registration'))
        frame = envelope.build(signed, profile, device, session=material, entropy=os.urandom)
        registration_uid = None
        if getattr(self, '_uid_only', False):
            fields = authenticated_request_fields(frame, material.d2_key)
            registration_uid = G.proto_field(fields['reserve'], 16)
            if (fields['sequence'] != sequence or fields['command'] != request.command or
                    fields['payload'] != request.payload or
                    registration_uid != material.uid.encode('utf-8', errors='strict')):
                raise RegistrationControlError('UID_REGISTRATION_WIRE_ASSOCIATION')
            self._record('registration_uid_wire', frame=frame, sequence=sequence, field16=registration_uid)
        view = None
        def select(response):
            nonlocal view
            view = None
            view = decode_source_cold12_header(response, type1=self._reply)
            return view.wire_sequence == sequence and view.command == REGISTER_COMMAND
        def preserve(response, *, error=None):
            return self._preserve_unmatched(response, header=view, error=error)
        self._pending_unchanged(pending, 'before_registration_send')
        self.diagnostic_stage = 'registration_control_exchange'
        response = self._carrier.exchange(frame, response_selector=select, on_unmatched=preserve,
            deadline=min(self._deadline, time.monotonic() + 10.0))
        # Persist the matched response before decoding or classifying it.
        self._record('registration_response', frame=response, sequence=sequence,
            command=view.command, outer_status=view.status, first_string=view.first_string)
        state = self.diagnostics['registration_control']
        if view.status != 0:
            # Strict header association already succeeded. Error replies can use
            # encryption2; Envelope's credential-bound success decoder requires
            # encryption1. Preserve that success gate while reporting the error.
            state.update(registration_outer_accepted=False,
                registration_original_parser_accepted=False, outer_status=view.status,
                sequence=view.wire_sequence, command=view.command)
            self._record('registration_observation', first_string=view.first_string, **state)
            raise RegistrationControlError('REG_OUTER_SSO_REJECTED_' + str(view.status))
        payload, status = envelope.decode(response, signed, session=material)
        observation = classify_registration_response(signed, sequence=view.wire_sequence,
            command=view.command, ret_code=status, payload=b'')
        hint = message(payload) if status == 0 else None
        state.update(registration_outer_accepted=status == 0,
            registration_original_parser_accepted=observation.ret_code == 0,
            outer_status=status, sequence=sequence, message=hint)
        self._record('registration_observation', payload=payload, **state)
        if status != 0:
            raise RegistrationControlError('REG_OUTER_SSO_REJECTED_' + str(status))
        self._registration_wire_uid = registration_uid
