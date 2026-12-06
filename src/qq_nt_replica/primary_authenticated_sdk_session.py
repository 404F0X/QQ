"""Finite authenticated application handoff; credentials and signatures stay in RAM."""
from contextlib import contextmanager
from dataclasses import dataclass
import ast
import inspect
import math
import os
import sys
import time


class AuthenticatedSessionError(RuntimeError):
    pass


@dataclass(frozen=True)
class AuthenticatedSdkResult:
    profile: str
    verified_install: bool
    next_sign_consumed: bool


def packet_inputs(material, profile):
    from independent_login_account_registration.registration import require_session
    from independent_qr_login import DesktopQrProfile
    from .primary_sso_codec import PacketContext, SsoProfile

    require_session(material)
    if type(profile) is not DesktopQrProfile:
        raise AuthenticatedSessionError('AUTH_PROFILE_REQUIRED')
    profile.require_experimental51728()
    guid = material.provenance.device.guid
    if type(guid) is not bytes or len(guid) != 16:
        raise AuthenticatedSessionError('AUTH_DEVICE_GUID_REQUIRED')
    context = PacketContext(str(material.uin), material.uid, material.d2, material.d2_key,
        material.tgt, guid, profile.app_id, profile.sub_app_id, profile.head_version)
    wire_profile = SsoProfile(profile.protocol_version, profile.reserve_variant,
        profile.head_field8, profile.head_field12, profile.fixed_header, profile.head_version)
    return context, wire_profile


def _type1_request_inputs(context, uin):
    from .primary_source_cold12 import store_own_type1_peer, SourceType1RequestInputs
    key = str(uin).encode('ascii')
    peer = store_own_type1_peer(context.tgt, context.d2, context.d2_key, lookup_key=key)
    return SourceType1RequestInputs(key, peer)


def _type1_reply_inputs(request, routing):
    from .primary_source_cold12 import SourceType1ReplyInputs
    if type(routing) is not bytes or routing != request.lookup_key:
        raise AuthenticatedSessionError('OWN_BOOTSTRAP_UNKNOWN_RECEIVED_ROUTING')
    return SourceType1ReplyInputs(routing, request.peer, None)


def normal_type1_inputs(material, profile, *, reply_routing):
    """Project RAM login material to Normal's request/reply DTO pair.

    Experimental51728 login wire and fixed52230 Source algorithms remain separate
    version axes. Shape admission does not prove server acceptance, freshness or
    target device/context validity; the caller supplies that binding. No owner,
    binder, login, renewal or network operation is created. Reply routing is an
    explicit received-route/account selection, never inferred from the request.
    """
    context, _ = packet_inputs(material, profile)
    uin = material.uin
    if type(uin) is not int or not 0 < uin < 1 << 64:
        raise AuthenticatedSessionError('OWN_BOOTSTRAP_POSITIVE_UIN')
    request = _type1_request_inputs(context, uin)
    return request, _type1_reply_inputs(request, reply_routing)


@contextmanager
def _observe_cache_consumer(runtime, cache, installed):
    """Observe the existing cache-return branch, without changing its decisions."""
    from .primary_response_refresh import signing_value

    observed = {'available': False, 'branch': False, 'returned': False}
    if sys.gettrace() is not None:
        yield observed
        return
    # Bind the cache return statement in the current pinned source, without
    # depending on Python-version-specific LOAD_FAST specializations.
    try:
        source, first_line = inspect.getsourcelines(signing_value)
        lines = {first_line + node.lineno - 1 for node in ast.walk(ast.parse(''.join(source)))
            if isinstance(node, ast.Return) and node.value is not None and
            ast.dump(node.value) == ast.dump(ast.parse('saved.value.value()', mode='eval').body)}
    except Exception:
        lines = set()
    if len(lines) != 1:
        yield observed
        return

    def local(frame, event, value):
        try:
            if frame.f_locals.get('runtime') is runtime and frame.f_locals.get('cache') is cache:
                if event == 'line' and frame.f_lineno in lines:
                    observed['branch'] = True
                if event == 'return' and observed['branch']:
                    observed['returned'] = type(value) is bytes and value == installed
        except Exception:
            observed['available'] = observed['returned'] = False
            return None
        return local

    def trace(frame, event, value):
        if frame.f_code is signing_value.__code__:
            observed['branch'] = observed['returned'] = False
            return local
        return None

    try:
        sys.settrace(trace)
    except Exception:
        yield observed
        return
    observed['available'] = True
    try:
        yield observed
    finally:
        if sys.gettrace() is trace:
            sys.settrace(None)
        else:
            observed['available'] = observed['returned'] = False


class AuthenticatedSdkSession:
    """One new owner/runtime, one refresh, then an observed same-runtime sign.

    A completion event alone never constitutes installation. Close refuses to
    proceed past a transport or owner failure; callers must retain this object.
    """
    def __init__(self, material, profile, *, bridge_path, worker_bridge_path,
                 storage_root, loader_profile, connector, deadline, clock=time.monotonic):
        if (not callable(connector) or not callable(clock) or type(deadline) not in (int, float) or
                not math.isfinite(deadline) or deadline <= clock()):
            raise AuthenticatedSessionError('AUTH_FINITE_DEADLINE')
        self._context, self._wire_profile = packet_inputs(material, profile)
        self._paths = bridge_path, worker_bridge_path, storage_root, loader_profile
        self._deadline, self._clock = deadline, clock
        self._connector = connector
        self._channel = self._transport = self._owner = self._runtime = None
        self._state = 'new'
        self.diagnostic_stage = 'sdk_inputs'

    def __repr__(self):
        return '<AuthenticatedSdkSession private>'

    def __reduce_ex__(self, protocol):
        raise TypeError('AUTH_RAM_ONLY')

    def _live(self):
        remaining = self._deadline - self._clock()
        if remaining <= 0:
            raise AuthenticatedSessionError('AUTH_SDK_DEADLINE')
        return remaining

    def run(self):
        from .primary_common_windows import collect_windows_common_guid
        from .primary_provider_init import ProviderInitializationMetadata
        from .primary_sso_transport import SsoTransport
        from .primary_windows_ownimage import OwnImageModuleSpec
        from .primary_windows_signer import open_windows_signer

        if self._state != 'new':
            raise AuthenticatedSessionError('AUTH_SINGLE_USE')
        self._state = 'running'
        context, profile = self._context, self._wire_profile
        bridge, worker_bridge, storage, loader_profile = self._paths
        try:
            self.diagnostic_stage = 'sdk_connect'
            self._channel = self._connector(timeout=min(10.0, self._live()))
            self._transport = SsoTransport(image_base=0x180000000, receiver_context=0,
                channel=self._channel, profile=profile, context=context, session=context,
                initial_wire_sequence=1, timestamp_seconds=lambda: int(time.time()),
                entropy=os.urandom, request_timeout=min(10.0, self._live()), own_channel=True)
            metadata = ProviderInitializationMetadata(None, b'V1_WIN_NQ_9.9.33_51728_GW_B',
                context.uin.encode('ascii'), context.guid.hex().encode('ascii'))
            self.diagnostic_stage = 'sdk_factory'
            self._owner = open_windows_signer(bridge_path=bridge, worker_bridge_path=worker_bridge,
                storage_root=storage, host_profile_string=metadata.field_10,
                primary_backend='direct', retain_diagnostics=False,
                independent_provider_metadata=metadata,
                common_guid=collect_windows_common_guid(full_fallbacks=False),
                allow_qqprotect_registry=False, allow_capi_creation=False,
                notification_environment=True,
                ownimage_module=OwnImageModuleSpec.for_loader_profile(loader_profile),
                request_transport=self._transport.binding,
                construction_setup=self._transport.construction_setup)
            self._runtime = self._owner.signer.runtime
            self.diagnostic_stage = 'sdk_refresh'
            if self._owner.device_refresh_is_async():
                self._owner.request_device_refresh_async()
            else:
                self._owner.request_device_refresh()
            return self._receive_and_sign()
        except BaseException as error:
            if self._owner is None:
                self._owner = getattr(error, 'independent_windows_owner', None)
            self._state = 'failed'
            raise

    def _receive_and_sign(self):
        from .primary_signer import _RequestCompletionReceipt

        owner, transport, runtime = self._owner, self._transport, self._runtime
        starting_serial = owner.signer._request_completion_serial
        pending = None
        while True:
            self.diagnostic_stage = 'sdk_completion'
            self._live()
            if owner.signer.runtime is not runtime:
                raise AuthenticatedSessionError('AUTH_RUNTIME_CHANGED')
            if pending is None:
                transport.step(max_requests=0, receive_timeout=0.0)
            if pending is None and transport._queue:
                request = transport._queue[0]
                pending = (request.sdk_sequence, request.command, request.payload)
            events = transport.step(max_requests=1, receive_timeout=min(.1, self._live()))
            receipt = owner.signer._last_request_completion
            if any(event.kind in ('server_error', 'parse_error', 'session_expired') for event in events):
                raise AuthenticatedSessionError('AUTH_SDK_RESPONSE_REJECTED')
            if receipt is None or receipt.serial <= starting_serial:
                continue
            if (type(receipt) is not _RequestCompletionReceipt or pending is None or
                    receipt.sequence != pending[0] or not receipt.verified_cache):
                raise AuthenticatedSessionError('AUTH_INSTALL_NOT_VERIFIED')
            cache = owner.signer.response_cache
            if cache.runtime is not runtime:
                raise AuthenticatedSessionError('AUTH_CACHE_RUNTIME')
            installed = cache.value
            if not installed:
                raise AuthenticatedSessionError('AUTH_INSTALLED_CACHE_EMPTY')
            self.diagnostic_stage = 'sdk_proof'
            with _observe_cache_consumer(runtime, cache, installed) as consumed:
                owner.sign_result(pending[1], pending[2])
            if (owner.signer.runtime is not runtime or not consumed['available'] or not consumed['returned'] or
                    owner.signer._last_request_completion is not receipt):
                raise AuthenticatedSessionError('AUTH_NEXT_SIGN_NOT_PROVED')
            self._state = 'returned'
            return AuthenticatedSdkResult('9.9.33-51728', True, True)

    def close(self):
        if self._state == 'closed':
            return
        if self._transport is not None:
            self.diagnostic_stage = 'sdk_transport_close'
            self._transport.close()
        elif self._channel is not None:
            self.diagnostic_stage = 'sdk_transport_close'
            self._channel.close()
        if self._owner is not None:
            self.diagnostic_stage = 'sdk_owner_close'
            self._owner.close()
        self._context = self._wire_profile = self._transport = self._channel = None
        self._owner = self._runtime = None
        self._state = 'closed'

class _OwnBootstrapCarrier:
    """Single-thread, prefix-inclusive channel; Source matching ping precedes use."""
    _MAX = 0x500000

    def __init__(self, connector, *, uin, ping_index, deadline, clock):
        import threading
        self._thread = (os.getpid(), threading.get_native_id())
        self._connector, self._uin, self._index = connector, uin, ping_index
        self._deadline, self._clock = deadline, clock
        self._channel = None
        self._buffer = bytearray()
        self._published = self._inflight = self._closed = False
        self._close_failure = None

    def _live(self):
        import threading
        if self._thread != (os.getpid(), threading.get_native_id()):
            raise AuthenticatedSessionError('OWN_BOOTSTRAP_THREAD')
        remaining = self._deadline - self._clock()
        if self._closed or remaining <= 0:
            raise AuthenticatedSessionError('OWN_BOOTSTRAP_DEADLINE_OR_CLOSED')
        return remaining

    def _send(self, frame):
        self._live()
        if self._channel is None or self._inflight:
            raise AuthenticatedSessionError('OWN_BOOTSTRAP_SEND_BUSY_OR_NO_SOCKET')
        self._inflight = True
        try:
            offset = 0
            while offset < len(frame):
                self._live()
                count = self._channel.send(frame[offset:])
                # SsoSocket.send uses sendall and returns None. Injectable raw
                # ports may return the number actually written.
                if count is None:
                    offset = len(frame)
                elif type(count) is int and 0 < count <= len(frame) - offset:
                    offset += count
                else:
                    raise AuthenticatedSessionError('OWN_BOOTSTRAP_PARTIAL_WRITE')
        finally:
            self._inflight = False

    def _frame(self, minimum=4):
        while True:
            remaining = self._live()
            if len(self._buffer) >= 4:
                count = int.from_bytes(self._buffer[:4], 'big')
                if not minimum <= count <= self._MAX:
                    raise AuthenticatedSessionError('OWN_BOOTSTRAP_FRAME_LENGTH')
                if len(self._buffer) >= count:
                    frame = bytes(self._buffer[:count])
                    del self._buffer[:count]
                    return frame
            chunk = self._channel.receive(timeout=min(.1, remaining))
            if chunk is None:
                continue
            if type(chunk) is not bytes or not chunk:
                raise AuthenticatedSessionError('OWN_BOOTSTRAP_EOF_OR_CHUNK')
            self._buffer.extend(chunk)

    def start(self):
        self._live()
        if self._channel is not None:
            raise AuthenticatedSessionError('OWN_BOOTSTRAP_CONNECT_ONCE')
        self._channel = self._connector(timeout=min(10., self._live()))
        self._channel._claim_transport()
        ping = bytearray.fromhex('000000150133523900000000044d53460500000000')
        ping[8:12] = (self._uin & 0xffffffff).to_bytes(4, 'big')
        ping[17:21] = self._index.to_bytes(4, 'big')
        self._send(bytes(ping))
        reply = self._frame(21)
        if (reply[4:8] != ping[4:8] or reply[8:12] != ping[8:12] or
                reply[12:16] != ping[12:16] or reply[17:21] != ping[17:21]):
            raise AuthenticatedSessionError('OWN_BOOTSTRAP_PING_MISMATCH')
        self._published = True

    def exchange(self, frame):
        self._live()
        if not self._published:
            raise AuthenticatedSessionError('OWN_BOOTSTRAP_MATCHING_PING_REQUIRED')
        if (type(frame) is not bytes or not 4 <= len(frame) <= self._MAX or
                int.from_bytes(frame[:4], 'big') != len(frame)):
            raise AuthenticatedSessionError('OWN_BOOTSTRAP_COMPLETE_FRAME_REQUIRED')
        self._send(frame)
        return self._frame()

    def close(self):
        import threading
        if self._thread != (os.getpid(), threading.get_native_id()) or self._inflight:
            raise AuthenticatedSessionError('OWN_BOOTSTRAP_CLOSE_THREAD_OR_BUSY')
        if self._close_failure is not None:
            raise self._close_failure
        if self._closed:
            return
        self._published = False
        try:
            if self._channel is not None:
                self._channel.close()
        except BaseException as error:
            self._close_failure = error
            raise
        self._closed = True
        self._buffer.clear()


class OwnBootstrapSdkSession:
    """Experimental Own 51728 wire candidate / Source 52230 algorithm boundary.

    SID is a local service label, independent of protocol account/routing. No
    ticket TTL, renewal, Native issuer or server acceptance is asserted here.
    The initialized business owner is supplied by the existing Windows factory.
    """
    def __init__(self, material, profile, *, owner, records, session_id,
                 request_capi, clock_inputs, random_environment, state17_owner,
                 cold12_inputs, own_cold12_inputs, appid_override, env_setting,
                 connector, ping_index, deadline, own_owner, clock=time.monotonic, bind_profile_appid=False):
        self._context, self._wire_profile = packet_inputs(material, profile)
        context = self._context
        if type(bind_profile_appid) is not bool:
            raise AuthenticatedSessionError('OWN_BOOTSTRAP_EXPLICIT_INPUTS')
        if bind_profile_appid and appid_override is not None:
            raise AuthenticatedSessionError('OWN_BOOTSTRAP_APPID_CONFLICT')
        if (not callable(connector) or not callable(clock) or
                type(deadline) not in (int, float) or not math.isfinite(deadline) or deadline <= clock() or
                type(ping_index) is not int or not 0 <= ping_index < 1 << 32 or
                type(own_owner) is not bool or type(own_cold12_inputs) is not bool):
            raise AuthenticatedSessionError('OWN_BOOTSTRAP_EXPLICIT_INPUTS')
        if type(session_id) is not str or not session_id or '\0' in session_id:
            raise AuthenticatedSessionError('OWN_SESSION_INPUTS')
        session_id.encode('utf-8', errors='strict')
        uin = material.uin
        if type(uin) is not int or not 0 < uin < 1 << 64:
            raise AuthenticatedSessionError('OWN_BOOTSTRAP_POSITIVE_UIN')
        identity = owner.own_business_identity()
        if identity != (uin, context.guid.hex().encode('ascii')):
            raise AuthenticatedSessionError('OWN_BOOTSTRAP_OWNER_IDENTITY')
        if (owner._signer.runtime.request_transport is not None or
                getattr(owner._signer, '_own_sdk_request', None) is not None or
                getattr(owner, '_own_cold12', None) is not None):
            raise AuthenticatedSessionError('OWN_SESSION_BINDING_CONFLICT')
        self._request_inputs = _type1_request_inputs(context, uin)
        self._owner, self._own_owner = owner, own_owner
        self._runtime = owner._signer.runtime
        self._component = None
        self._records, self._session_id = records, session_id
        self._request_config = dict(request_capi=request_capi, clock_inputs=clock_inputs,
            random_environment=random_environment, state17_owner=state17_owner)
        self._cold_config = dict(inputs=cold12_inputs, own_inputs=own_cold12_inputs,
            appid_override=appid_override, env_setting=env_setting)
        if bind_profile_appid:
            self._cold_config['init_config'] = {'appid': str(profile.sub_app_id)}
        self._carrier = _OwnBootstrapCarrier(connector, uin=uin, ping_index=ping_index,
            deadline=deadline, clock=clock)
        self._state = 'new'
        self._original = self._encoded = self._binding = None
        self._bind_attempted = self._unbound_inputs_closed = False
        self._unbound_inputs_failure = None
        self.diagnostic_stage = 'own_bootstrap_inputs'

    def __repr__(self):
        return '<OwnBootstrapSdkSession private>'

    def check_binding(self, component):
        from .errors import InputError
        if self._state != 'running':
            raise InputError('OWN_BOOTSTRAP_FOREIGN_BINDING')
        try:
            self._carrier._live()
        except AuthenticatedSessionError as error:
            raise InputError('OWN_BOOTSTRAP_BINDING_NOT_LIVE') from error
        self._owner._check_owner()
        if (self._state != 'running' or self._component is not component or
                component is not self._owner._signer._own_sdk_request or
                component.runtime is not self._runtime or
                self._owner._signer.runtime is not self._runtime):
            raise InputError('OWN_BOOTSTRAP_FOREIGN_BINDING')

    def check_request(self):
        from .errors import InputError
        if self._state != 'running':
            raise InputError('OWN_BOOTSTRAP_SINGLE_ORIGINAL')
        self._carrier._live()
        if (self._state != 'running' or self._original is not None or
                self._owner._signer.runtime is not self._runtime or
                self._component is not self._owner._signer._own_sdk_request):
            raise AuthenticatedSessionError('OWN_BOOTSTRAP_SINGLE_ORIGINAL')

    def start(self):
        if self._state != 'running':
            raise AuthenticatedSessionError('OWN_BOOTSTRAP_SINGLE_USE')
        self.diagnostic_stage = 'own_bootstrap_ping'
        self._carrier.start()

    def send_original(self, request):
        from .primary_source_cold12 import SourceType1ReplyInputs
        if self._state != 'running' or self._original is not request:
            raise AuthenticatedSessionError('OWN_BOOTSTRAP_ORIGINAL_REQUIRED')
        # Hold this original across encode, socket callbacks and reply settlement.
        self._state = 'sending'
        self._carrier._live()
        self.diagnostic_stage = 'own_bootstrap_encode'
        self._encoded = self._owner.encode_own_cold12(request, type1=self._request_inputs)
        self.diagnostic_stage = 'own_bootstrap_exchange'
        frame = self._carrier.exchange(self._encoded.frame)
        # Read actual outer routing before selecting a current peer snapshot.
        # Full decoder and exact command/wire correlation remain authoritative.
        if len(frame) < 14:
            raise AuthenticatedSessionError('OWN_BOOTSTRAP_REPLY_OUTER')
        size = int.from_bytes(frame[10:14], 'big')
        if size < 4 or 10 + size > len(frame):
            raise AuthenticatedSessionError('OWN_BOOTSTRAP_REPLY_ROUTING_LENGTH')
        routing = frame[14:10 + size]
        reply_inputs = _type1_reply_inputs(self._request_inputs, routing)
        self.diagnostic_stage = 'own_bootstrap_receive'
        return self._owner.receive_own_cold12(self._encoded, frame, type1=reply_inputs)

    def run(self):
        if self._state != 'new':
            raise AuthenticatedSessionError('OWN_BOOTSTRAP_SINGLE_USE')
        self._state = 'running'
        try:
            self._owner.initialize_own_sdk_request(**self._request_config)
            self._component = self._owner._signer._own_sdk_request
            self._bind_attempted = True
            self._owner.bind_own_cold12(**self._cold_config)
            self._binding = self._owner._own_cold12
            self.diagnostic_stage = 'own_bootstrap_bind'
            self._owner.set_own_session_id(self._session_id, sender=self)
            self.diagnostic_stage = 'own_bootstrap_create'
            self._original = self._owner.create_own_device_request(self._records)
            result = self._component._session_receiver.send(self._original)
            self._state = 'returned' if result.outcome != 'failed' else 'failed'
            return result
        except BaseException as original:
            self._state = 'failed'
            try:
                self.close()
            except BaseException as cleanup:
                raise BaseExceptionGroup('Own bootstrap operation and cleanup failed', [original, cleanup]) from None
            raise

    def close(self):
        if self._state == 'closed':
            return
        self._state = 'stopping'
        self.diagnostic_stage = 'own_bootstrap_carrier_close'
        self._carrier.close()
        if (self._original is None and self._component is not None and
                self._component._pending):
            raise AuthenticatedSessionError('OWN_BOOTSTRAP_UNRETURNED_PENDING')
        if self._original is not None and self._component is not None:
            if any(request is self._original for request, bound in self._component._pending):
                self.diagnostic_stage = 'own_bootstrap_cancel'
                self._owner.cancel_own_device_request(self._original)
        self.diagnostic_stage = 'own_bootstrap_inputs_close'
        # Construction failures may retain a binder with actual cleanup debt.
        binding = self._binding or getattr(self._owner, '_own_cold12', None)
        if binding is not None and binding.component is self._component:
            binding.close()
        if (not self._bind_attempted and self._cold_config['own_inputs'] and
                not self._unbound_inputs_closed):
            if self._unbound_inputs_failure is not None:
                raise self._unbound_inputs_failure
            try:
                self._cold_config['inputs'].close()
            except BaseException as error:
                self._unbound_inputs_failure = error
                raise
            self._unbound_inputs_closed = True
        if self._own_owner:
            self.diagnostic_stage = 'own_bootstrap_owner_close'
            self._owner.close()
        self._context = self._wire_profile = self._request_inputs = None
        self._records = self._request_config = self._cold_config = None
        self._owner = self._runtime = None
        self._component = self._original = self._encoded = self._binding = None
        self._carrier = None
        self._state = 'closed'


class FreshNormalSdkSession:
    """One fresh RAM handoff: experimental51728 login / Source52230 Normal.

    Construct only after the login runner has closed its Owner and activation.
    Admission/projection is not authentication, freshness or cross-build proof.
    The caller owns the borrowed capture and login material; this phase owns its
    Normal carrier view, Source Owner, encoder and Windows inputs. An injected
    carrier keeps physical connection ownership with its caller.
    """
    def __init__(self, material, profile, *, bridge_path, worker_bridge_path, qimei_worker_bridge_path,
                 storage_root, loader_profile, connector=None, deadline, connection_index, capture=None, carrier=None,
                 session_uid: str | None = None):
        self.diagnostic_stage = 'fresh_normal_admission'
        self._state, self._close_failure = 'new', None
        self._normal = self._owner = self._encoder = self._inputs = self._carrier = self._runtime = None
        self._closed_parts = set()
        self._qimei_observations = None
        self._qimei_active = True
        self._qimei_calls = 0
        self._context, self._wire_profile = packet_inputs(material, profile)
        if session_uid is not None:
            if type(session_uid) is not str or not session_uid or '\0' in session_uid:
                raise AuthenticatedSessionError('FRESH_NORMAL_SESSION_UID_ASSOCIATION')
            try:
                uid_bytes = session_uid.encode('utf-8', errors='strict')
            except UnicodeEncodeError:
                raise AuthenticatedSessionError('FRESH_NORMAL_SESSION_UID_ASSOCIATION') from None
            if uid_bytes != material.uid.encode('utf-8', errors='strict'):
                raise AuthenticatedSessionError('FRESH_NORMAL_SESSION_UID_ASSOCIATION')
        self._session_uid = session_uid
        self._uin = material.uin
        self._route = str(self._uin).encode('ascii')
        self._request, self._reply = normal_type1_inputs(material, profile, reply_routing=self._route)
        if ((carrier is None and not callable(connector) or carrier is not None and
                (connector is not None or any(not callable(getattr(carrier,name,None))
                                              for name in ('start','exchange','close')))) or
                type(deadline) not in (int,float) or
                not math.isfinite(deadline) or deadline <= time.monotonic() or
                type(connection_index) is not int or not 0 <= connection_index < 1 << 32 or
                capture is not None and not callable(getattr(capture,'record',None))):
            raise AuthenticatedSessionError('FRESH_NORMAL_EXPLICIT_INPUTS')
        import threading
        self._identity = os.getpid(), threading.get_native_id()
        self._capture_lock = threading.RLock()
        self._machine = self._context.guid.hex().encode('ascii')
        self._appid = profile.sub_app_id
        self._paths = bridge_path, worker_bridge_path, qimei_worker_bridge_path, storage_root, loader_profile
        self._connector, self._deadline, self._index, self._capture = connector, deadline, connection_index, capture
        self._carrier = carrier
        self._resident_carrier = carrier is not None
        self.diagnostics = dict(profile='auth51728/source52230-normal-experimental',
                                configuration_change_covered=False, verified_install=False, next_sign_consumed=False)

    def _live(self):
        import threading
        if self._identity != (os.getpid(),threading.get_native_id()):
            raise AuthenticatedSessionError('FRESH_NORMAL_OWNER_THREAD')
        remaining = self._deadline-time.monotonic()
        if remaining <= 0:
            raise AuthenticatedSessionError('FRESH_NORMAL_DEADLINE')
        return remaining

    def _record(self, event, **fields):
        # Own Qimei workers and the SDK creator share one borrowed capture.
        with self._capture_lock:
            if self._capture is None:
                return
            self._flush_refresh_capture()
            self._capture.record('fresh_normal.'+event, **fields)
            if not self._capture.available:
                raise AuthenticatedSessionError('FRESH_NORMAL_CAPTURE_UNAVAILABLE')

    def _bind_refresh_capture(self, runtime):
        if self._capture is None:
            return
        from collections import deque
        from types import SimpleNamespace
        with self._capture_lock:
            binding = getattr(self, '_refresh_capture_binding', None)
            if binding is None:
                pending = SimpleNamespace(lock=self._capture_lock, pending=deque(), next_index=0)
                binding = self._refresh_capture_binding = runtime, pending
            if binding[0] is not runtime:
                raise AuthenticatedSessionError('FRESH_NORMAL_CAPTURE_RUNTIME')
            current = getattr(runtime, '_fresh_refresh_capture', None)
            if current is not None and current is not binding[1]:
                raise AuthenticatedSessionError('FRESH_NORMAL_CAPTURE_ALREADY_BOUND')
            runtime._fresh_refresh_capture = binding[1]

    def _flush_refresh_capture(self):
        binding = getattr(self, '_refresh_capture_binding', None)
        if binding is None:
            return
        runtime, pending = binding
        while pending.pending:
            index, name, observation = pending.pending[0]
            receipt = self._capture.record('fresh_normal.source_refresh', event_name=name,
                event_index=index, event_index_domain='fresh_refresh_observations',
                runtime_identity=id(runtime), observation=observation)
            if receipt is None or not self._capture.available:
                raise AuthenticatedSessionError('FRESH_NORMAL_CAPTURE_UNAVAILABLE')
            pending.pending.popleft()

    def _unbind_refresh_capture(self):
        with self._capture_lock:
            binding = getattr(self, '_refresh_capture_binding', None)
            if binding is not None and getattr(binding[0], '_fresh_refresh_capture', None) is binding[1]:
                del binding[0]._fresh_refresh_capture

    def _checkpoint(self, event, **fields):
        try:
            self._record(event, monotonic=time.monotonic(), deadline=self._deadline, **fields)
        except Exception:
            # Preserve the business exception; capture retains its availability state.
            pass

    def _qimei_provenance(self, event, payload):
        with self._capture_lock:
            if event == 'carrier-call':
                if time.monotonic() >= self._deadline or self._qimei_calls >= 8:
                    raise AuthenticatedSessionError('FRESH_NORMAL_QIMEI_REQUEST_BUDGET')
                self._qimei_calls += 1
            if event == 'carrier-error' and self._capture is not None:
                payload = dict(payload)
                self._capture.exception('fresh_normal.qimei_exception', payload.pop('exception'))
            self._record('qimei', event_name=event, payload=payload)

    def _preserve_unmatched(self, frame, *, header, error=None):
        import hashlib
        with self._capture_lock:
            capture = self._capture
            try:
                if capture is None:
                    raise AuthenticatedSessionError('FRESH_NORMAL_UNMATCHED_CAPTURE_REQUIRED')
                with capture._lock:
                    if capture.closed or not capture.available:
                        raise AuthenticatedSessionError('FRESH_NORMAL_UNMATCHED_CAPTURE_REQUIRED')
                    receipt = capture.record('fresh_normal.unmatched_frame', frame=frame,
                        command=header.command if header is not None else None,
                        wire_sequence=header.wire_sequence if header is not None else None,
                        disposition=('pending_unhandled' if error is None and header is not None
                                     else 'rejected_unmatched'), ack_status='unknown',
                        header_error_type=type(error).__name__ if error is not None else None)
                    if (not capture.available or not isinstance(receipt, dict) or
                            receipt.get('event_index') != capture.sequence or
                            receipt.get('capture_directory') != str(capture.path) or
                            receipt.get('label') != 'fresh_normal.unmatched_frame'):
                        raise AuthenticatedSessionError('FRESH_NORMAL_UNMATCHED_CAPTURE_FAILED')
                    return dict(receipt, frame_sha256=hashlib.sha256(frame).hexdigest())
            except BaseException as failure:
                failure.unmatched_frame = frame
                raise

    def _open_owner(self):
        from pathlib import Path
        from .primary_windows_qimei_composition import open_windows_qimei_signer
        from .primary_qimei_application import QimeiApplication
        from .primary_qimei_sdk import QimeiSdkContexts
        from .primary_qimei_module_backend import QimeiApplicationInputs
        from .primary_qimei_records import RecordObservations
        from .primary_qimei_cache import QimeiCacheCodec
        from .primary_windows_qimei_context import WindowsQimeiContextObservations
        from .primary_windows_qimei_adapter import WindowsQimeiAdapterAPIBackend
        from .primary_qimei_request import WindowsAnsiConversion
        from .primary_windows_ownimage import OwnImageModuleSpec
        bridge, worker, qimei_worker, storage, loader = self._paths
        qroot = Path(storage) / 'qimei'
        if not qroot.is_absolute() or '..' in qroot.parts or qroot.exists():
            raise AuthenticatedSessionError('FRESH_NORMAL_QIMEI_NEW_ABSOLUTE_ROOT')
        # Configure the actual authenticated GUID through the existing application
        # contract. Fresh issuance never borrows another identity's main/identity1.
        application = QimeiApplication(self._context.guid).configure(QimeiSdkContexts())
        self._qimei_observations = WindowsQimeiContextObservations(
            backend=WindowsQimeiAdapterAPIBackend(allow_netbios_reset=False))
        observations = RecordObservations({('base-path',):str(qroot).encode('ascii')},
            codec=QimeiCacheCodec(), context_observations=self._qimei_observations)
        inputs = QimeiApplicationInputs(application.owner, *application.strings(),
                                        application.option_byte(), observations)
        epoch, namespace = object(), os.urandom(16).hex().encode('ascii')
        def current(runtime):
            return epoch if self._qimei_active and runtime is self._runtime else None
        def setup(owner):
            self._normal.construction_setup(owner)
            self._runtime = owner.signer.runtime
            self._bind_refresh_capture(self._runtime)
        return open_windows_qimei_signer(bridge_path=bridge, worker_bridge_path=worker,
            qimei_worker_bridge_path=qimei_worker, storage_root=storage, qimei_root=qroot,
            uin=0, machine_id=self._machine, inputs=inputs, epoch=epoch, current_epoch=current,
            permit=lambda runtime, value:value is epoch and current(runtime) is epoch,
            physical_namespace=b'FreshNormal_'+namespace, schedule_namespace=namespace,
            default_counter_owner=b'FreshNormal_'+namespace, convert_ansi=WindowsAnsiConversion(),
            crt_initial_state=1, sign_enabled=True, readiness_timeout=min(45,self._live()),
            wait_for_material=False,
            receiver_setup=setup, provenance_observer=self._qimei_provenance,
            ownimage_module=OwnImageModuleSpec.for_loader_profile(loader),
            request_transport=self._normal.binding, notification_environment=True,
            allow_qqprotect_registry=True, allow_source_cache_write=False)

    @staticmethod
    def _receipt_fields(receipt):
        from dataclasses import asdict
        from .primary_signer import _RequestCompletionReceipt
        return asdict(receipt) if type(receipt) is _RequestCompletionReceipt else None

    def _connect(self, *, timeout):
        channel = self._connector(timeout=timeout)
        capture = self._capture
        if capture is None:
            return channel
        # The carrier retains this channel before its first send. Capture is
        # borrowed; an observer failure never transfers socket ownership to it.
        class CapturedChannel:
            def _claim_transport(self): return channel._claim_transport()
            def send(self, data):
                capture.record('fresh_normal.send_attempt',data=data)
                if not capture.available: raise AuthenticatedSessionError('FRESH_NORMAL_CAPTURE_UNAVAILABLE')
                result=channel.send(data)
                capture.record('fresh_normal.send_return',count=result)
                if not capture.available: raise AuthenticatedSessionError('FRESH_NORMAL_CAPTURE_UNAVAILABLE')
                return result
            def receive(self, *, timeout):
                data=channel.receive(timeout=timeout)
                if data is not None:
                    capture.record('fresh_normal.received_chunk',data=data)
                    if not capture.available: raise AuthenticatedSessionError('FRESH_NORMAL_CAPTURE_UNAVAILABLE')
                return data
            def close(self): return channel.close()
        return CapturedChannel()

    def _drain(self):
        self._owner.drain(timeout_ms=min(60000,int(self._live()*1000)))

    def run(self):
        from .primary_windows_cold12_inputs import WindowsCold12Inputs
        from .primary_source_cold12 import SourceCold12Encoder
        from .primary_source_cold12_binding import fresh_options, DisabledEnvironment
        from .primary_normal_sdk_transport import NormalSdkTransport
        from .primary_sso_frame_carrier import SsoFrameCarrier
        from .primary_logger import _String
        if self._state != 'new': raise AuthenticatedSessionError('FRESH_NORMAL_SINGLE_USE')
        self._live()
        self._state = 'running'
        try:
            self.diagnostic_stage='fresh_normal_inputs'
            self._inputs=WindowsCold12Inputs()
            self._encoder=SourceCold12Encoder(self._inputs,routing_number=0,own_inputs=False)
            options=fresh_options(self._machine,appid_override=self._appid,
                                  env_setting=DisabledEnvironment(),appid_service=None)
            if self._carrier is None:
                self._carrier=SsoFrameCarrier(self._connect,routing_number=0,
                    connection_index=self._index,deadline=self._deadline,clock=time.monotonic)
            self._normal=NormalSdkTransport(image_base=0x180000000,receiver_context=0,
                encoder=self._encoder,options=options,carrier=self._carrier)
            self.diagnostic_stage='fresh_normal_owner'
            try:
                self._owner=self._open_owner()
            except BaseException as error:
                self._owner=getattr(error,'independent_windows_owner',None)
                raise
            owner=self._owner
            runtime=owner.signer.runtime
            self._runtime=runtime
            self._bind_refresh_capture(runtime)
            # The bootstrap owner is cold UIN0 with the authenticated machine.
            # Confirming the real UIN before bootstrap would set the gate early.
            configured=_String.read(runtime,runtime.image_base+0x67516B0+0x108).value()
            machine=_String.read(runtime,runtime.image_base+0x67516B0+0x70).value()
            current,cached_machine=owner.own_business_identity()
            configured_matches=type(configured) is bytes and configured==b'0'
            cached_machine_matches=type(cached_machine) is bytes and cached_machine==self._machine
            sdk_machine_matches=type(machine) is bytes and machine==self._machine
            observed=dict(configured_uin=configured,current_uin=current,
                          cached_machine=cached_machine,sdk_machine=machine)
            self._record('identity',configured_uin_matches_bootstrap=configured_matches,
                cached_machine_matches_guid=cached_machine_matches,sdk_machine_matches_guid=sdk_machine_matches,
                types={name:type(value).__name__ for name,value in observed.items()},
                lengths={name:len(value) if type(value) is bytes else None for name,value in observed.items()})
            if not (configured_matches and cached_machine_matches and sdk_machine_matches):
                raise AuthenticatedSessionError('FRESH_NORMAL_ACTUAL_IDENTITY')
            self.diagnostic_stage='fresh_normal_bootstrap'
            self._drain()
            receipt=self._exchange_pending('bootstrap')
            self.diagnostic_stage='fresh_normal_confirm'
            start=len(runtime.events)
            owner.confirm_uin(self._route)
            names=[row[0] for row in runtime.events[start:]]
            self.diagnostics['configuration_change_covered']=all(name in names for name in
                ('uin.before_source2582','uin.after_source2582'))
            configured=_String.read(runtime,runtime.image_base+0x67516B0+0x108).value()
            current,cached_machine=owner.own_business_identity()
            confirmed=(configured==self._route and current==self._route and cached_machine==self._machine)
            self._record('confirmed',configured_and_current_match_route=confirmed)
            if not confirmed:
                raise AuthenticatedSessionError('FRESH_NORMAL_CONFIRM_IDENTITY')
            self.diagnostic_stage='fresh_normal_proof'
            self._prove_sign(receipt)
            self._checkpoint('prove_sign.returned')
            self._checkpoint('postproof_drain.begin')
            try:
                self._drain()
            except BaseException as error:
                self._checkpoint('postproof_drain.error',error_type=type(error).__name__)
                raise
            self._checkpoint('postproof_drain.end')
            if self._session_uid is not None:
                self._normal.configure_session_uid(self._session_uid.encode('utf-8', errors='strict'))
                self._record('session_uid_configured', input_source='own_explicit_configuration',
                    experimental=True, native_session_init_producer='unknown')
            self._record('pending_queue', **self._pending_observation())
            self._checkpoint('natural_pending.begin')
            try:
                natural_pending=self._normal.unsettled_count
            except BaseException as error:
                self._checkpoint('natural_pending.error',error_type=type(error).__name__)
                raise
            self.diagnostics['natural_refresh_pending']=natural_pending
            self._checkpoint('natural_pending.end',count=natural_pending)
            branch_pending=self._normal.unsettled_count
            if branch_pending:
                self._checkpoint('refresh_branch.enter',count=branch_pending)
                self._exchange_refresh_batch()
            else:
                self._checkpoint('refresh_branch.skip',count=branch_pending)
            self._state='returned'
            result=AuthenticatedSdkResult('auth51728/source52230-normal-experimental',True,True)
            self._checkpoint('run.return')
            return result
        except BaseException as error:
            self._state='failed'
            error.fresh_normal_phase=self
            try:
                self._record('failure',stage=self.diagnostic_stage,error_type=type(error).__name__,
                    receipt=self._receipt_fields(self._owner.signer._last_request_completion)
                    if self._owner is not None else None)
            except BaseException as capture_error:
                error.fresh_normal_capture_failure=capture_error
                error.add_note('FreshNormal passive failure capture failed: '+repr(capture_error))
            finally:
                self._unbind_refresh_capture()
            raise

    def _exchange_pending(self, phase, *, expected=None, progress=None):
        from .primary_source_cold12 import _TYPE1_COMMANDS, _COMMANDS
        if expected is None and self._normal.unsettled_count!=1:
            raise AuthenticatedSessionError('FRESH_NORMAL_PENDING_NOT_ONE_NOT_READY')
        owner,runtime=self._owner,self._runtime
        with self._normal._lock:
            if not self._normal._queue or expected is not None and self._normal._queue[0] is not expected[0]:
                raise AuthenticatedSessionError('FRESH_NORMAL_PENDING_HEAD_CHANGED')
            item=self._normal._queue[0]
            snapshot=item.snapshot
        if expected is not None and snapshot is not expected[1]:
            raise AuthenticatedSessionError('FRESH_NORMAL_PENDING_SNAPSHOT_CHANGED')
        if (owner.signer.runtime is not runtime or snapshot.validate(owner) is not snapshot or
                snapshot._runtime is not runtime):
            raise AuthenticatedSessionError('FRESH_NORMAL_PENDING_RUNTIME')
        if progress is not None: progress['binding_validated']=True
        if item.started or item.completion_attempted:
            raise AuthenticatedSessionError('FRESH_NORMAL_PENDING_ALREADY_ATTEMPTED')
        if snapshot.command not in _TYPE1_COMMANDS+_COMMANDS:
            raise AuthenticatedSessionError('FRESH_NORMAL_COMMAND_NOT_READY')
        self.diagnostics['type1']=snapshot.command in _TYPE1_COMMANDS
        self.diagnostics['sdk_mode']=int(snapshot.command in (_TYPE1_COMMANDS[0],_COMMANDS[1]))
        self._record('pending',phase=phase,pending=dict(command=snapshot.command,body=snapshot.body,
            sdk_sequence=snapshot.sdk_sequence,record=snapshot._record,node=snapshot._node,
            receiver=snapshot._receiver,domain=snapshot._domain,
            snapshot_identity=id(snapshot),producer_identity=id(snapshot._producer),
            epoch_identity=id(snapshot._epoch),runtime_identity=id(runtime),owner_identity=id(owner),
            signer_identity=id(owner.signer),service_identity=id(snapshot._service)))
        self.diagnostic_stage='fresh_normal_'+phase+'_exchange'
        serial=owner.signer._request_completion_serial
        if phase=='bootstrap': self._carrier.start()
        pair=dict(type1_reply=self._reply)
        if self.diagnostics['type1']:
            pair['type1_request']=self._request
        if self._resident_carrier:
            pair['on_unmatched']=self._preserve_unmatched
        result=self._normal.step_once(drain_timeout_ms=min(60000,int(self._live()*1000)),**pair)
        receipt=owner.signer._last_request_completion
        self._record('completion',phase=phase,sdk_sequence=snapshot.sdk_sequence,
            runtime_identity=id(runtime),owner_identity=id(owner),receipt=self._receipt_fields(receipt))
        self._verify_completion(snapshot,item,result,receipt,serial)
        if phase=='bootstrap': self._verify_install(receipt)
        return receipt

    def _verify_completion(self, snapshot, item, result, receipt, starting_serial):
        from .primary_signer import _RequestCompletionReceipt
        if (type(receipt) is not _RequestCompletionReceipt or receipt.serial<=starting_serial or
                receipt.sequence!=snapshot.sdk_sequence or result!='dispatched' or
                not item.completion_attempted or any(pending is item for pending in self._normal._queue) or
                self._owner.signer.runtime is not self._runtime or
                not receipt.operation_completed or receipt.failure_type is not None or
                receipt.observation_failure_type is not None or receipt.outcome!='dispatched' or
                not receipt.pending_consumed):
            raise AuthenticatedSessionError('FRESH_NORMAL_COMPLETION_NOT_VERIFIED')

    def _installation_verified(self, receipt):
        return not (not receipt.transport_success or not receipt.wire_nonempty or
                receipt.decryption_authenticated is not True or receipt.material_accepted is False or
                receipt.business_success is not True or
                receipt.business_parsed is not True or not receipt.cache_timestamp_written or
                not receipt.cache_value_touched or not receipt.cache_bound_touched or receipt.cache_nonempty is not True or
                (not self.diagnostics['sdk_mode'] and
                 (not receipt.verification_performed or receipt.material_accepted is not True)))

    def _verify_install(self, receipt):
        if not self._installation_verified(receipt):
            raise AuthenticatedSessionError('FRESH_NORMAL_INSTALL_NOT_VERIFIED')
        self.diagnostics['verified_install']=True

    def _exchange_refresh_batch(self):
        # Each snapshot is finite; newly produced work gets its own snapshot in
        # the same live session, spending only the original absolute deadline.
        owner, runtime = self._owner, self._runtime
        with self._normal._lock:
            epoch = self._normal._queue[0].snapshot._epoch if self._normal._queue else None
        batches = self.diagnostics.setdefault('refresh_batches', [])
        while self._normal.unsettled_count:
            self._live()
            with self._normal._lock:
                if (self._owner is not owner or self._runtime is not runtime or owner.signer.runtime is not runtime or
                        any(item.snapshot._epoch is not epoch for item in self._normal._queue)):
                    raise AuthenticatedSessionError('FRESH_NORMAL_REFRESH_SESSION_CHANGED')
            try:
                self._exchange_refresh_snapshot()
            finally:
                batches.append(self.diagnostics['refresh_batch'])
            self.diagnostic_stage='fresh_normal_refresh_drain'
            self._drain()
            self.diagnostics['refresh_batch'].update(self._pending_observation())
            self.diagnostic_stage='fresh_normal_refresh_handoff'
            self._record('batch_handoff',**self.diagnostics['refresh_batch'])
        self._live()

    def _exchange_refresh_snapshot(self):
        with self._normal._lock:
            pending=tuple((item,item.snapshot) for item in self._normal._queue)
            remaining_items=[self._pending_fields(item) for item,_ in pending]
        rows=[dict(command=snapshot.command,sdk_sequence=snapshot.sdk_sequence,domain=snapshot._domain,
                   started=item.started,completion_attempted=item.completion_attempted,
                   head_matches=False,snapshot_matches=False,binding_validated=False,completion_verified=False,
                   installation_verified=False,next_sign_consumed=False,classification='not_started')
              for item,snapshot in pending]
        batch=dict(phase='refresh',batch_index=len(self.diagnostics['refresh_batches'])+1,
                   count=len(pending),items=rows,status='running',
                   remaining_pending=len(remaining_items),remaining_items=remaining_items)
        self.diagnostics['refresh_batch']=batch
        self.diagnostic_stage='fresh_normal_refresh_batch'
        self._record('batch',**batch)
        try:
            for index,((item,snapshot),row) in enumerate(zip(pending,rows)):
                self._live()
                self.diagnostic_stage='fresh_normal_refresh_exchange'
                with self._normal._lock:
                    row['head_matches']=bool(self._normal._queue and self._normal._queue[0] is item)
                    row['snapshot_matches']=item.snapshot is snapshot
                try:
                    row['classification']='completion_unverified'
                    receipt=self._exchange_pending('refresh',expected=(item,snapshot),progress=row)
                    row['completion_verified']=True
                    row['receipt_serial']=receipt.serial
                    row['installation_verified']=self._installation_verified(receipt)
                    if row['installation_verified']:
                        row['classification']='installed'
                        self.diagnostic_stage='fresh_normal_refresh_proof'
                        self._prove_sign(receipt)
                        row['next_sign_consumed']=True
                    elif (not receipt.transport_success or receipt.decryption_authenticated is False or
                          receipt.material_accepted is False or receipt.business_success is False or
                          receipt.business_parsed is False):
                        row['classification']='response_rejected'
                        raise AuthenticatedSessionError('FRESH_NORMAL_REFRESH_RESPONSE_REJECTED')
                    elif receipt.cache_mutated:
                        row['classification']='cache_update_unverified'
                        raise AuthenticatedSessionError('FRESH_NORMAL_REFRESH_INSTALL_NOT_VERIFIED')
                    else:
                        row['classification']=('empty_response' if not receipt.wire_nonempty else
                            'mode1_no_update' if self.diagnostics['sdk_mode'] else 'no_update')
                finally:
                    row['started']=item.started
                    row['completion_attempted']=item.completion_attempted
                    row['wire_sequence']=item.wire_sequence
                    primary=sys.exception()
                    try:
                        self._record('batch_item',phase='refresh',batch_index=batch['batch_index'],
                                     count=len(pending),index=index,**row)
                    except BaseException as capture_error:
                        if primary is None: raise
                        primary.fresh_normal_capture_failure=capture_error
                        primary.add_note('FreshNormal passive item capture failed: '+repr(capture_error))
            batch['status']='completed'
        except BaseException:
            batch['status']='failed'
            raise
        finally:
            primary=sys.exception()
            try:
                batch.update(self._pending_observation())
                self._record('batch',**batch)
            except BaseException as capture_error:
                if primary is None: raise
                primary.fresh_normal_capture_failure=capture_error
                primary.add_note('FreshNormal passive batch capture failed: '+repr(capture_error))

    @staticmethod
    def _pending_fields(item):
        snapshot=item.snapshot
        producer=getattr(snapshot,'_producer',None)
        return dict(command=snapshot.command,sdk_sequence=snapshot.sdk_sequence,
            domain=getattr(snapshot,'_domain','unknown'),
            producer_identity=id(producer) if producer is not None else 'unknown',
            snapshot_identity=id(snapshot),enqueued_monotonic=getattr(item,'enqueued_monotonic',None),
            started=item.started,completion_attempted=item.completion_attempted,
            wire_sequence=item.wire_sequence)

    def _pending_observation(self):
        # Pure Python copies only: capture and Native validation stay outside the lock.
        with self._normal._lock:
            items=[self._pending_fields(item) for item in self._normal._queue]
        return dict(remaining_pending=len(items),remaining_items=items)

    def _prove_sign(self, receipt):
        from hashlib import sha256
        from .primary_signature_result import PrimarySignatureResult, SignInputMetadata
        from .primary_material import request_context_digest
        owner,runtime=self._owner,self._runtime
        cache=owner.signer.response_cache
        installed=cache.value
        if cache.runtime is not runtime or not installed:
            raise AuthenticatedSessionError('FRESH_NORMAL_INSTALLED_CACHE_EMPTY_OR_FOREIGN')
        self._record('installed_cache',runtime_identity=id(runtime),owner_identity=id(owner),
            sdk_sequence=receipt.sequence,receipt_serial=receipt.serial,cache_identity=id(cache),value=installed)
        command,body=b'fresh.normal.proof',b'authenticated Normal cache consumption'
        with _observe_cache_consumer(runtime,cache,installed) as observed:
            result=owner.sign_result(command,body)
        metadata=result.metadata if type(result) is PrimarySignatureResult else None
        from dataclasses import asdict
        if type(result) is PrimarySignatureResult:
            self._record('sign_result',runtime_identity=id(runtime),owner_identity=id(owner),
                sdk_sequence=receipt.sequence,receipt_serial=receipt.serial,command=command,body=body,
                sign=result.sign,extra=result.extra,token=result.token,
                metadata=asdict(metadata) if type(metadata) is SignInputMetadata else None,
                observer=dict(observed))
        if (owner.signer.runtime is not runtime or owner.signer._last_request_completion is not receipt or
                not observed['available'] or not observed['returned'] or type(metadata) is not SignInputMetadata or
                metadata.runtime_identity!=id(runtime) or metadata.cache_selected is not True or
                result.extra!=installed or metadata.material_sha256!=sha256(installed).hexdigest() or metadata.material_length!=len(installed) or
                metadata.command_sha256!=sha256(command).hexdigest() or metadata.payload_sha256!=sha256(body).hexdigest() or
                metadata.digest_sha256!=sha256(request_context_digest(result.extra,result.token,body)).hexdigest()):
            raise AuthenticatedSessionError('FRESH_NORMAL_NEXT_SIGN_NOT_PROVED')
        self._record('proof',runtime_identity=id(runtime),sdk_sequence=receipt.sequence,
            receipt_serial=receipt.serial,verified_install=self.diagnostics['verified_install'],next_sign_consumed=True)
        self.diagnostics['next_sign_consumed']=True

    def close(self):
        import threading
        if self._identity!=(os.getpid(),threading.get_native_id()):
            raise AuthenticatedSessionError('FRESH_NORMAL_OWNER_THREAD')
        if self._close_failure is not None: raise self._close_failure
        if self._state=='closed': return
        if self._runtime is not None:
            self._bind_refresh_capture(self._runtime)
        parts=(('normal',self._normal if self._normal is not None else self._carrier),
               ('owner',self._owner),('qimei_context',self._qimei_observations),
               ('encoder',self._encoder),('inputs',self._inputs))
        try:
            for name,resource in parts:
                if resource is not None and name not in self._closed_parts:
                    self.diagnostic_stage='fresh_normal_'+name+'_close'
                    resource.close()
                    self._closed_parts.add(name)
                    if name=='owner': self._qimei_active=False
        except BaseException as error:
            self._close_failure=error
            error.fresh_normal_phase=self
            raise
        finally:
            primary = sys.exception()
            try:
                with self._capture_lock:
                    self._flush_refresh_capture()
            except BaseException as capture_error:
                if primary is None:
                    raise
                primary.fresh_normal_capture_failure=capture_error
                primary.add_note('FreshNormal passive close capture failed: '+repr(capture_error))
            finally:
                self._unbind_refresh_capture()
        self._normal=self._owner=self._encoder=self._inputs=self._carrier=self._runtime=None
        self._qimei_active=False
        self._qimei_observations=None
        self._context=self._wire_profile=self._request=self._reply=self._capture=None
        self._state='closed'
