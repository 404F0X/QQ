"""Shared full-frame TCP adapter; matching ping is readiness, not authentication."""
from .primary_authenticated_sdk_session import _OwnBootstrapCarrier
from .errors import InputError


class SsoFrameCarrier(_OwnBootstrapCarrier):
    """Reuse the maintained framing/partial-write/deadline/close implementation.

    connection_index is explicit Own policy; no Native index generator is claimed.
    """
    def __init__(self, connector, *, routing_number, connection_index, deadline, clock):
        if (type(routing_number) is not int or not 0 <= routing_number < 1 << 32 or
                type(connection_index) is not int or not 0 <= connection_index < 1 << 32):
            raise InputError('FRESH_CARRIER_UINT32_INPUTS')
        super().__init__(connector, uin=routing_number, ping_index=connection_index,
                         deadline=deadline, clock=clock)
