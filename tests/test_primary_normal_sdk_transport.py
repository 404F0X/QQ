"""Offline normal adapter checks; no SDK service, socket, or authentication claim."""
from contextlib import contextmanager
import threading
import unittest

from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
from qq_nt_replica.primary_normal_sdk_transport import NormalSdkTransport
from qq_nt_replica.primary_source_cold12 import SourceCold12Encoder, SourceCold12Options, SourceCold12Reserve
from test_primary_source_cold12 import Inputs
from test_primary_client_configuration_request import client_factory


class OfflineCarrier:
    def __init__(self):
        self.frames = []
        self.closed = 0
        self.reply = None

    def exchange(self, frame):
        self.frames.append(frame)
        if self.reply is None:
            raise AssertionError('offline replay response was not supplied')
        return self.reply(frame)

    def close(self):
        self.closed += 1


def adapter():
    return NormalSdkTransport(image_base=0x180000000, receiver_context=0,
        encoder=SourceCold12Encoder(Inputs(), routing_number=0, own_inputs=False),
        options=SourceCold12Options(123, b'', b'explicit-model-machine',
            SourceCold12Reserve(None, None, False, (), 101, b'')), carrier=OfflineCarrier())


@contextmanager
def constructed(transport):
    with client_factory(request_transport=transport.binding,
                        construction_setup=transport.construction_setup) as values:
        yield values


class NormalAdapter(unittest.TestCase):
    def close_fixture(self, owner):
        # client_factory's mock bridge deliberately cannot prove native unload.
        with self.assertRaises(ExceptionGroup) as caught:
            owner.close()
        def leaves(error):
            if isinstance(error, BaseExceptionGroup):
                return [leaf for child in error.exceptions for leaf in leaves(child)]
            return [str(error)]
        self.assertEqual(leaves(caught.exception), ['Windows signer bridge unload is not confirmed complete'])

    def test_actual_constructor_publishes_source_receiver_and_idle_close_is_once(self):
        transport = adapter()
        with constructed(transport) as (owner, kernel, physical):
            runtime, base = owner.signer.runtime, owner.signer.runtime.image_base
            receiver = runtime.memory.load(base + 0x6751AC0, 8)
            control = runtime.memory.load(base + 0x6751AC8, 8)
            self.assertEqual((receiver, receiver - control), (transport._receiver, 24))
            self.assertEqual(runtime.memory.load(receiver, 8), base + 0x41486F8)
            self.assertIs(transport._owner, owner)
            self.assertEqual(transport.binding.type(receiver), 0)
            self.assertIsNone(transport.step_once())
            self.assertEqual(transport._carrier.frames, [])
            transport.close(); transport.close()
            self.assertEqual(transport._carrier.closed, 1)
            self.assertEqual(transport.unsettled_count, 0)
            with self.assertRaises(InputError):
                transport.step_once()
            self.close_fixture(owner)
        self.assertTrue(all(not row['thread'].is_alive() for row in physical.rows.values()))

    def test_direct_callback_cannot_forge_actual_pending(self):
        transport = adapter()
        with constructed(transport) as (owner, kernel, physical):
            with self.assertRaisesRegex(PrimarySemanticUnavailable, 'actual running worker owner'):
                transport.binding.send_callback(transport._receiver,
                    b'trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey', b'MODEL', 7)
            self.assertEqual(transport.unsettled_count, 0)
            self.assertEqual(transport._carrier.frames, [])
            transport.close(); self.close_fixture(owner)

    def test_unbound_and_foreign_thread_do_not_exchange(self):
        transport = adapter()
        with self.assertRaises(InputError):
            transport.step_once()
        errors = []
        def foreign():
            try:
                transport.close()
            except BaseException as error:
                errors.append(error)
        thread = threading.Thread(target=foreign)
        thread.start(); thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], InputError)
        self.assertEqual(transport._carrier.closed, 0)
        transport.close()
        self.assertEqual(transport._carrier.frames, [])

    def test_carrier_close_failure_retains_original_debt_without_retry(self):
        transport = adapter()
        failure = RuntimeError('offline close outcome unknown')
        def failed_close():
            transport._carrier.closed += 1
            raise failure
        transport._carrier.close = failed_close
        for _ in range(2):
            with self.assertRaises(ExceptionGroup) as caught:
                transport.close()
            self.assertEqual(caught.exception.exceptions, (failure,))
        self.assertEqual(transport._carrier.closed, 1)
        self.assertEqual(transport._carrier.frames, [])
