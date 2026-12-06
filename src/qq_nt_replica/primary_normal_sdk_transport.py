"""Source normal pending -> Source cold12 -> original SDK completion.

The carrier is explicitly supplied (SsoFrameCarrier or an offline replay port).
Construction and queueing never connect, sign, or exchange frames. A successful
SDK callback alone makes no claim about the SIGN cache/getToken result.
"""
from collections import deque
from dataclasses import dataclass, field, replace
import os
import threading
import time

from .errors import InputError
from .primary_request_transport import RequestTransportBinding
from .primary_sdk import construct_receiver
from .primary_source_cold12 import SourceCold12Encoder, SourceCold12Options, SourceType1RequestInputs, SourceType1ReplyInputs, _TYPE1_COMMANDS
from .primary_source_cold12_reply import decode_source_cold12_reply, decode_source_cold12_header


_COMMANDS = (b'trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey',
             b'trpc.o3.ecdh_access.EcdhAccess.SsoSecureAccess') + _TYPE1_COMMANDS
_CLOSED, _FAILED = 1, 2


class NormalSdkTransportError(RuntimeError):
    def __init__(self, message, *, status=None):
        super().__init__(message)
        self.status = status


@dataclass(repr=False)
class _Pending:
    snapshot: object
    wire_sequence: int | None = None
    type1_request: SourceType1RequestInputs | None = None
    type1_reply: SourceType1ReplyInputs | None = None
    started: bool = False
    completion_attempted: bool = False
    enqueued_monotonic: float | None = field(default=None, compare=False)


class NormalSdkTransport:
    """Borrow an encoder; own the supplied carrier and close before the owner.

    The caller starts an SsoFrameCarrier explicitly when network use is
    authorized. This adapter never starts it or chooses a remote endpoint.
    """

    def __init__(self, *, image_base, receiver_context, encoder, options, carrier):
        if (type(image_base) is not int or not 0 <= image_base <= (1 << 64) - 0x41486F8 or
                type(receiver_context) is not int or not 0 <= receiver_context < 1 << 64 or
                type(encoder) is not SourceCold12Encoder or type(options) is not SourceCold12Options or
                not callable(getattr(carrier, 'exchange', None)) or not callable(getattr(carrier, 'close', None))):
            raise InputError('NORMAL_SDK_TRANSPORT_INPUTS')
        self._identity = os.getpid(), threading.get_native_id()
        self._base, self._receiver_context = image_base, receiver_context
        self._encoder, self._options, self._carrier = encoder, options, carrier
        self._owner = self._runtime = self._receiver = None
        self._queue = deque()
        self._lock = threading.RLock()
        self._closed = self._stepping = self._carrier_close_attempted = False
        self._carrier_close_failure = None
        self.binding = RequestTransportBinding(image_base + 0x63EC0, image_base + 0x1BE2F90,
                                               self._type, self._enqueue)

    def _check_thread(self):
        if self._identity != (os.getpid(), threading.get_native_id()):
            raise InputError('NORMAL_SDK_APPLICATION_OWNER_THREAD')

    def construction_setup(self, owner):
        from .primary_windows_signer import WindowsSigner
        self._check_thread()
        if (type(owner) is not WindowsSigner or owner._state != 'constructing' or owner._busy or
                self._owner is not None or self._closed or owner.signer.runtime.image_base != self._base or
                owner.signer.runtime.request_transport is not self.binding):
            raise InputError('NORMAL_SDK_CONSTRUCTION_OWNER')
        owner._check_owner()
        runtime = owner.signer.runtime
        if runtime.memory.load(self._base + 0x6751AC0, 8):
            raise InputError('NORMAL_SDK_RECEIVER_ALREADY_ASSIGNED')
        construct_receiver(runtime, self._receiver_context)
        receiver = runtime.memory.load(self._base + 0x6751AC0, 8)
        table = runtime.memory.load(receiver, 8)
        if (runtime.memory.load(table + 8, 8) != self.binding.send_address or
                runtime.memory.load(table + 16, 8) != self.binding.type_address):
            raise InputError('NORMAL_SDK_CONSTRUCTED_RECEIVER_TARGETS')
        self._owner, self._runtime, self._receiver = owner, runtime, receiver

    def _type(self, receiver):
        if receiver != self._receiver or self._closed:
            error = InputError('NORMAL_SDK_RECEIVER_IDENTITY')
            error.add_note('receiver_matches_expected=' + str(
                type(receiver) is int and type(self._receiver) is int and receiver == self._receiver))
            error.add_note('normal_closed=' + str(bool(self._closed)))
            raise error
        return 0

    def _enqueue(self, receiver, command, body, sdk_sequence):
        from .primary_response_refresh import _record_refresh_event
        from .primary_request_transport import capture_pending_request
        with self._lock:
            if self._closed or self._owner is None or receiver != self._receiver or command not in _COMMANDS:
                raise InputError('NORMAL_SDK_OUTBOUND_CLOSED_UNBOUND_OR_COMMAND')
            snapshot = capture_pending_request(self._runtime, receiver, command, body, sdk_sequence, owner=self._owner)
            if any(item.snapshot.sdk_sequence == snapshot.sdk_sequence for item in self._queue):
                raise InputError('NORMAL_SDK_PENDING_SEQUENCE_COLLISION')
            self._queue.append(_Pending(snapshot, enqueued_monotonic=time.monotonic()))
            producer = snapshot._producer
            function = getattr(producer, 'function', None)
            row = getattr(producer, 'row', None)
            task = row.get('task') if type(row) is dict else None
            batch = getattr(producer, 'state', None)
            _record_refresh_event(self._runtime, 'normal.pending_enqueued', dict(
                command=snapshot.command, sdk_sequence=snapshot.sdk_sequence, domain=snapshot._domain,
                producer_identity=id(producer), snapshot_identity=id(snapshot),
                epoch_identity=id(snapshot._epoch),
                task_rva=task-self._base if type(task) is int else 'unknown',
                batch_identity=id(batch) if batch is not None else 'unknown',
                consumer_function_rva=function-self._base if type(function) is int else 'unknown',
                enqueued_monotonic=self._queue[-1].enqueued_monotonic))
        return 'queued'

    def _idle(self):
        self._check_thread()
        owner = self._owner
        if owner is None:
            raise InputError('NORMAL_SDK_OWNER_UNBOUND')
        owner._check_owner()
        runtime = owner.signer.runtime
        if (owner._state != 'open' or owner._busy or owner.signer.failed or runtime is not self._runtime or
                runtime.request_transport is not self.binding or runtime._active_main is not None or
                runtime._active_failed or runtime._execute_depth or runtime._program_calls or
                runtime.__dict__.get('_primary_direct_scope') is not None or
                runtime.__dict__.get('_primary_wait_session') is not None):
            raise InputError('NORMAL_SDK_OWNER_NOT_IDLE')
        if owner._threads is not None and (owner._threads._execution.locked() or owner._threads._active_owner):
            raise InputError('NORMAL_SDK_WORKER_NOT_IDLE')

    @property
    def unsettled_count(self):
        with self._lock:
            return len(self._queue)

    def configure_session_uid(self, uid: bytes):
        """Explicit Own session input; Native SessionInit qualification is unknown.

        Preserve the anonymous options object and every field except reserve16.
        A session can adopt one UID, never clear or switch it.
        """
        self._idle()
        if self._closed or self._stepping:
            raise InputError('NORMAL_SDK_SESSION_UID_NOT_IDLE')
        if type(uid) is not bytes or not uid or b'\0' in uid:
            raise InputError('NORMAL_SDK_SESSION_UID_UTF8')
        try:
            uid.decode('utf-8', errors='strict')
        except UnicodeDecodeError:
            raise InputError('NORMAL_SDK_SESSION_UID_UTF8') from None
        with self._lock:
            if any(item.started or item.completion_attempted or item.wire_sequence is not None
                   for item in self._queue):
                raise InputError('NORMAL_SDK_SESSION_UID_PENDING_ATTEMPTED')
            current = self._options.reserve.field16
            if current == uid:
                return
            if current not in (None, b''):
                raise InputError('NORMAL_SDK_SESSION_UID_ALREADY_CONFIGURED')
            self._options = replace(self._options, reserve=replace(self._options.reserve, field16=uid))

    def _complete(self, item, payload, *, success, error):
        self._idle()
        item.snapshot.validate(self._owner)
        if item.completion_attempted:
            raise NormalSdkTransportError('NORMAL_SDK_COMPLETION_OUTCOME_UNCERTAIN')
        # Never retry a completion that may have invoked its original callback.
        item.completion_attempted = True
        result = self._owner.complete_request(item.snapshot.command, payload, success=success,
                                              sequence=item.snapshot.sdk_sequence, error=error)
        if result != 'dispatched':
            raise NormalSdkTransportError('NORMAL_SDK_ORIGINAL_COMPLETION_NOT_DISPATCHED')
        with self._lock:
            if self._queue[0] is not item:
                raise NormalSdkTransportError('NORMAL_SDK_PENDING_QUEUE_CHANGED')
            self._queue.popleft()
        return result

    def step_once(self, *, drain_timeout_ms=None,
                  type1_request: SourceType1RequestInputs | None = None,
                  type1_reply: SourceType1ReplyInputs | None = None, on_unmatched=None):
        self._idle()
        if self._closed or self._stepping:
            raise InputError('NORMAL_SDK_CLOSED_OR_REENTRANT_STEP')
        if not self._queue:
            return None
        item = self._queue[0]
        if item.completion_attempted:
            raise NormalSdkTransportError('NORMAL_SDK_COMPLETION_OUTCOME_UNCERTAIN')
        if item.started:
            raise NormalSdkTransportError('NORMAL_SDK_FAILED_STEP_REQUIRES_CLOSE')
        item.started = True
        self._stepping = True
        settling = False
        try:
            if on_unmatched is not None and not callable(on_unmatched):
                raise InputError('NORMAL_SDK_UNMATCHED_SINK')
            snapshot = item.snapshot
            snapshot.validate(self._owner)
            item.type1_request, item.type1_reply = type1_request, type1_reply
            if snapshot.command in _TYPE1_COMMANDS:
                if type(type1_request) is not SourceType1RequestInputs or type(type1_reply) is not SourceType1ReplyInputs:
                    raise InputError('NORMAL_SDK_TYPE1_INPUT_PAIR_REQUIRED')
            elif type1_request is not None:
                raise InputError('NORMAL_SDK_NON_TYPE1_INPUT_PAIR')
            if type1_reply is not None and type(type1_reply) is not SourceType1ReplyInputs:
                raise InputError('NORMAL_SDK_TYPE1_REPLY_INPUTS')
            prepared = (self._encoder.prepare(snapshot.command, snapshot.body, type1=item.type1_request)
                        if item.type1_request is not None else self._encoder.prepare(snapshot.command, snapshot.body))
            item.wire_sequence = prepared.wire_sequence
            signature = self._owner.sign_result(snapshot.command, snapshot.body)
            if drain_timeout_ms is None:
                self._owner.drain()
            else:
                self._owner.drain(timeout_ms=drain_timeout_ms)
            self._idle()
            snapshot.validate(self._owner)
            frame = self._encoder.encode_signed(prepared, options=self._options, signature_result=signature)
            if on_unmatched is None:
                response = self._carrier.exchange(frame)
            else:
                view = None
                def select(response):
                    nonlocal view
                    view = None
                    view = decode_source_cold12_header(response, type1=item.type1_reply)
                    if view.wire_sequence != prepared.wire_sequence:
                        return False
                    if view.command != snapshot.command:
                        raise InputError('NORMAL_SDK_REPLY_SEQUENCE_OR_COMMAND')
                    return True
                def preserve(response, *, error=None):
                    locator = on_unmatched(response, header=view, error=error)
                    if not isinstance(locator, dict) or not locator:
                        raise InputError('NORMAL_SDK_UNMATCHED_NOT_PRESERVED')
                    return locator
                response = self._carrier.exchange(frame, response_selector=select, on_unmatched=preserve)
            reply = (decode_source_cold12_reply(response, type1=item.type1_reply)
                     if item.type1_reply is not None else decode_source_cold12_reply(response))
            if reply.wire_sequence != prepared.wire_sequence or reply.command != snapshot.command:
                raise InputError('NORMAL_SDK_REPLY_SEQUENCE_OR_COMMAND')
            if reply.status:
                failure = NormalSdkTransportError('NORMAL_SDK_OUTER_SSO_FAILURE', status=reply.status)
                settling = True
                try:
                    self._complete(item, b'', success=0, error=reply.status & 0xffffffff)
                except BaseException as cleanup:
                    raise BaseExceptionGroup('outer SSO failure and original completion failed',
                                             [failure, cleanup]) from None
                raise failure
            settling = True
            return self._complete(item, reply.payload, success=1, error=0)
        except BaseException as original:
            if not settling and self._queue and self._queue[0] is item and not item.completion_attempted:
                try:
                    self._complete(item, b'', success=0, error=_FAILED)
                except BaseException as cleanup:
                    raise BaseExceptionGroup('normal SDK operation and original completion failed',
                                             [original, cleanup]) from None
            raise
        finally:
            self._stepping = False

    def close(self):
        self._check_thread()
        if self._stepping:
            raise InputError('NORMAL_SDK_CLOSE_DURING_STEP')
        with self._lock:
            self._closed = True
        errors = []
        if not self._carrier_close_attempted:
            self._carrier_close_attempted = True
            try:
                self._carrier.close()
            except BaseException as error:
                self._carrier_close_failure = error
        if self._carrier_close_failure is not None:
            errors.append(self._carrier_close_failure)
        while self._queue:
            try:
                self._complete(self._queue[0], b'', success=0, error=_CLOSED)
            except BaseException as error:
                errors.append(error)
                break
        if errors:
            raise BaseExceptionGroup('normal SDK close retains explicit cleanup debt', errors)
