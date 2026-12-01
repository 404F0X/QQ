"""Focused MODEL checks; no Windows owner, authentication or network."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from qq_nt_replica import primary_confirmed_uin as uin
from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_windows_signer import WindowsSigner


class ConfirmedUinModel(unittest.TestCase):
    def test_canonical_uint64_includes_native_short_inputs(self):
        for value in (b'0', b'1', b'12', b'123', b'18446744073709551615'):
            self.assertIs(uin.decimal_uin(value), value)
        for value in (b'', b'00', b'01', b'-1', b'1\0', b'18446744073709551616', '123', 123, bytearray(b'1')):
            with self.assertRaises(InputError):
                uin.decimal_uin(value)

    def test_same_context_and_short_branches_do_not_apply(self):
        runtime = SimpleNamespace(image_base=0, events=[], memory=SimpleNamespace(load=lambda *a: 100))
        for value, current, events in ((b'123', b'123', [('uin.same_context',)]),
                                       (b'0', b'123', []), (b'1', b'123', []), (b'12', b'123', [])):
            runtime.events.clear()
            with patch.object(uin, '_cstring', return_value=value), patch.object(uin._String, 'read', return_value=SimpleNamespace(value=lambda: current)):
                self.assertIsNone(uin._update_holder(runtime, 10))
            self.assertEqual(runtime.events, events)

    def owner(self):
        owner = object.__new__(WindowsSigner)
        owner._own_business_initialized = True
        owner._signer = SimpleNamespace(runtime=SimpleNamespace(image_base=100))
        owner._own_business_uin = b'111'
        return owner

    def test_windows_success_reads_config_instead_of_input(self):
        owner = self.owner()
        calls = []
        owner._operation = lambda *args: calls.append(args)
        with patch.object(uin._String, 'read', return_value=SimpleNamespace(value=lambda: b'111')) as read:
            owner.confirm_uin(b'12')
        self.assertEqual(calls, [('confirm_uin', b'12')])
        self.assertEqual(owner._own_business_uin, b'111')
        self.assertEqual(read.call_args.args[1], 100 + 0x67516B8)

    def test_windows_failure_does_not_publish_input(self):
        owner = self.owner()
        def failed(*args):
            raise RuntimeError('partial apply')
        owner._operation = failed
        with patch.object(uin._String, 'read') as read:
            with self.assertRaisesRegex(RuntimeError, 'partial apply'):
                owner.confirm_uin(b'222')
        read.assert_not_called()
        self.assertEqual(owner._own_business_uin, b'111')


if __name__ == '__main__':
    unittest.main()
