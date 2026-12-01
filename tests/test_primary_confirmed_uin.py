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




class UinHandoffModel(unittest.TestCase):
    def test_actual_exit_predicate(self):
        import ast, inspect, textwrap
        from qq_nt_replica.primary_sign import PrimaryRuntime
        node = ast.parse(textwrap.dedent(inspect.getsource(PrimaryRuntime._host129_serial_idle))).body[0].body[-1]
        code = compile(ast.fix_missing_locations(ast.Module(body=[node], type_ignores=[])), '<actual-predicate>', 'exec')
        setup = SimpleNamespace(state='completed')
        rows = [dict(method=m, status='completed', call_count=2) for m in ('sign_result', 'confirm_uin', 'confirm_uin')]
        signer = SimpleNamespace(calls=2, _public_direct_serial=12)
        runtime = SimpleNamespace(_main_generation=3, _host129_public_exit=(setup,2,10,3,0,'sign_result',rows))
        owner = SimpleNamespace(_operation_outcomes=rows)
        def check(): exec(code, dict(self=runtime,setup=setup,signer=signer,owner=owner,InputError=InputError,prior=runtime._host129_public_exit))
        check()
        for key, value in (('method','unknown'),('status','failed'),('call_count',3)):
            old=rows[-1][key]; rows[-1][key]=value
            with self.assertRaises(InputError): check()
            rows[-1][key]=old
        for obj,key in ((signer,'calls'),(signer,'_public_direct_serial'),(runtime,'_main_generation')):
            old=getattr(obj,key);setattr(obj,key,old+1)
            with self.assertRaises(InputError): check()
            setattr(obj,key,old)

    def test_source_installation_failure_boundaries(self):
        from contextlib import nullcontext
        from qq_nt_replica.primary_windows_signer_setup import IndependentWindowsSetup
        for installed in (False,True):
            previous,foreign=object(),object()
            original=InputError('idle rejection')
            def idle(setup):
                if not installed: raise original
            runtime=SimpleNamespace(raw_core_observations=previous,_host129_serial_idle=idle,
                _require_unused_host129_api_inputs=lambda s:None,_main_generation=1,_finish_host129_api_epoch=lambda s:False)
            environment=SimpleNamespace(raw_core_observations=previous)
            setup=object.__new__(IndependentWindowsSetup);setup.state='ready'
            setup.source=SimpleNamespace(phase=lambda p:nullcontext())
            setup.delegate=SimpleNamespace(_lock=nullcontext(),_stack_addresses=[])
            setup.owner=SimpleNamespace(signer=SimpleNamespace(runtime=runtime,environment=environment,calls=2,_public_direct_serial=1),
                _core_observations=previous,_operation_outcomes=[])
            with self.assertRaises(InputError) as caught:
                with setup.operation('sign_result'): runtime.raw_core_observations=foreign
            self.assertIs(environment.raw_core_observations,previous)
            if installed:
                self.assertIn('binding changed during operation',str(caught.exception))
                self.assertIs(runtime.raw_core_observations,foreign)
            else:
                self.assertIs(caught.exception,original)
                self.assertFalse(getattr(original,'__notes__',[]))
                self.assertIs(runtime.raw_core_observations,previous)


if __name__ == '__main__':
    unittest.main()
