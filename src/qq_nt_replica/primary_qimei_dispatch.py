"""61D22 post-payload trunk; real WinINet/libcurl carrier remains unimplemented."""
import hashlib
from abc import ABC,abstractmethod
from dataclasses import dataclass,field
from threading import RLock
from .primary_qimei_request import QimeiRequestBoundary,_bytes,_integer
from .primary_qimei_request_pipeline import encode_payload
from .primary_qimei_transport_codec import decode_transport_reply

@dataclass(frozen=True)
class CarrierOutcome:
    body:bytes=field(repr=False)
    source_status:int
    def __post_init__(self):
        _bytes(self.body);_integer(self.source_status)

class QimeiCarrierPort(ABC):
    """Explicit source A3352 port, not http.client or HTTP-status equivalence."""
    @abstractmethod
    def perform(self,encoded_http_request):raise NotImplementedError

class QimeiDispatchState:
    def __init__(self,initial_sequence):
        self.sequence=_integer(initial_sequence)&0xFFFFFFFFFFFFFFFF
        self.pending={}
        self.lock=RLock()

@dataclass
class _Pending:
    prepared:object=field(repr=False)
    completion:object=field(repr=False)
    context:object=field(repr=False)

class QimeiSourceDispatch:
    def __init__(self,module_state,material_producer,*,envelope,configuration,transport,
                 carrier,sign_enabled):
        if not isinstance(module_state,QimeiDispatchState):raise QimeiRequestBoundary('explicit shared dispatcher state required')
        self.state,self.material_producer=module_state,material_producer
        self.envelope,self.configuration,self.transport=envelope,configuration,transport
        self.carrier,self.sign_enabled=carrier,sign_enabled
    def dispatch(self,owner,kind,payload,completion,user_context,*,io=None):
        carrier = self.carrier if io is None else io.carrier
        if not isinstance(carrier,QimeiCarrierPort):
            raise QimeiRequestBoundary('real default carrier backend is unimplemented; explicit source carrier required')
        if not callable(completion):raise QimeiRequestBoundary('source completion required')
        owner,kind,payload=_bytes(owner),_integer(kind)&0xFFFFFFFF,_bytes(payload)
        with self.state.lock:
            old=self.state.sequence;self.state.sequence=(old+1)&0xFFFFFFFFFFFFFFFF
        sequence=old&0xFFFFFFFF
        signed=sequence-(1<<32) if sequence&0x80000000 else sequence
        prepared=encode_payload(owner,kind,signed,payload,material_producer=self.material_producer,
            envelope=self.envelope,configuration=self.configuration,transport=self.transport,
            sign_enabled=self.sign_enabled, **({} if io is None else dict(io=io)))
        record=_Pending(prepared,completion,user_context)
        with self.state.lock:
            if sequence in self.state.pending:raise QimeiRequestBoundary('pending sequence collision outside recovered finite domain')
            self.state.pending[sequence]=record
            # Synchronous outer provider: retain this exact record/key/IV/context.
            def observe(event, **payload):
                if io is not None and hasattr(io, 'provenance'):
                    io.provenance(event, dict(sequence=sequence, owner=owner, **payload))
            def body_snapshot(body):
                return dict(body=bytes(body), body_length=len(body), body_sha256=hashlib.sha256(body).hexdigest())
            if io is not None and getattr(io, 'provenance_enabled', True):
                observe('carrier-call', carrier_type=type(carrier).__qualname__, url=bytes(prepared.http.url),
                    method=bytes(prepared.http.method), headers=tuple((bytes(k), bytes(v)) for k,v in prepared.http.headers), **body_snapshot(prepared.http.body))
            try:
                outcome=carrier.perform(prepared.http)
            except BaseException as error:
                try:
                    observe('carrier-error', exception_type=type(error).__name__, exception=error)
                except BaseException as secondary:
                    error.add_note('provenance observer also failed: ' + repr(secondary))
                raise
            if not isinstance(outcome,CarrierOutcome):raise QimeiRequestBoundary('owned source carrier outcome required')
            success=bool(outcome.body)
            status=200 if success else outcome.source_status
            if io is not None and getattr(io, 'provenance_enabled', True):
                observe('carrier-return', source_status=outcome.source_status,
                    http_status_observation='NOT_OBSERVED', completion_status=status,
                    completion_status_origin='BODY_NONEMPTY_ADAPTER' if success else 'CARRIER_SOURCE_STATUS', **body_snapshot(outcome.body))
            decoded=decode_transport_reply(record.prepared.transport_request,outcome.body,send_success=success)
            if decoded is None:raise QimeiRequestBoundary('matching encoded request unavailable')
            if io is not None and getattr(io, 'provenance_enabled', True):
                observe('transport-decoded', result_code=decoded.result_code, server_code=decoded.server_code, **body_snapshot(decoded.body))
            record.completion(decoded.body,decoded.result_code,status,decoded.server_code,record.context)
            # Only normal cleanup is recovered. Exceptions retain pending evidence.
            del self.state.pending[sequence]
