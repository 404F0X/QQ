"""Active resident wrapper; the frozen login W module owns socket/framing IO."""


def resident_transport(W, Q, envelope, *, clock, guard, capture=None):
    from resident import ResidentError

    class Transport(W.FiniteTcpTransport):
        def __init__(self):
            super().__init__(monotonic=clock, resolver=guard.resolve, socket_factory=guard.socket)
            self.envelope, self.exchanges, self.inflight = envelope, 0, False

        def _send(self, frame, *args, **kwargs):
            if capture is not None:
                capture.record('wire.send.attempt', frame=frame, args=args, kwargs=kwargs)
            try:
                result = super()._send(frame, *args, **kwargs)
            except BaseException as error:
                if capture is not None:
                    capture.exception('wire.send.exception', error)
                raise
            if capture is not None:
                capture.record('wire.send.return', result=result)
            return result

        def _receive(self, *args, **kwargs):
            if capture is not None:
                capture.record('wire.receive.call', args=args, kwargs=kwargs)
            try:
                result = super()._receive(*args, **kwargs)
            except BaseException as error:
                if capture is not None:
                    capture.record('wire.receive.partial', buffer=getattr(self, '_buffer', None))
                    capture.exception('wire.receive.exception', error)
                raise
            if capture is not None:
                capture.record('wire.receive.return', frame=result)
            return result

        def exchange(self, frame, *, deadline, response_selector=None, on_unmatched=None):
            if ((response_selector is None) != (on_unmatched is None) or
                    response_selector is not None and
                    (not callable(response_selector) or not callable(on_unmatched))):
                raise ResidentError('TRANSPORT_RESPONSE_SELECTION_INPUTS')
            if self.inflight or self.exchanges >= 11:
                raise ResidentError('TRANSPORT_CAP_OR_INFLIGHT')
            self.inflight = True
            self.exchanges += 1
            try:
                self._send(frame, deadline, 'RESIDENT')
                reads = 0
                while response_selector is not None or reads < 2:
                    response = self._receive(deadline, 'RESIDENT')
                    reads += 1
                    if self._heartbeat_pending:
                        try:
                            Q.decode_startup_heartbeat(response, sequence=self._heartbeat_sequence)
                        except Q.QrError as error:
                            if error.code not in ('QR_SSO_CORRELATION', 'QR_SSO_OUTER_FRAME'):
                                raise
                        else:
                            self._heartbeat_pending = False
                            continue
                    if response_selector is None:
                        return response
                    try:
                        selected = response_selector(response)
                        if type(selected) is not bool:
                            raise ResidentError('TRANSPORT_RESPONSE_SELECTION_RESULT')
                    except BaseException as error:
                        try:
                            on_unmatched(response, error=error)
                        except BaseException as cleanup:
                            raise BaseExceptionGroup('Response selection and preservation failed', [error, cleanup]) from None
                        raise
                    if selected:
                        return response
                    locator = on_unmatched(response, error=None)
                    if not isinstance(locator, dict) or not locator:
                        raise ResidentError('TRANSPORT_UNMATCHED_NOT_PRESERVED')
                raise ResidentError('RESPONSE_NOT_REACHED')
            finally:
                self.inflight = False
    return Transport()
