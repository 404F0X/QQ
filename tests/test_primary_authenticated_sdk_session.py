"""Synthetic handoff/lifecycle checks, never authenticated B acceptance."""
from contextlib import contextmanager, nullcontext
import importlib.util
import ast
import ctypes
import hashlib
import io
import json
import os
from pathlib import Path
import pickle
import runpy
import sys
import stat
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from qq_nt_replica import primary_authenticated_sdk_session as subject
from qq_nt_replica.primary_signer import _RequestCompletionReceipt


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('authenticated_entry_test', ROOT / 'run_authenticated_sdk_session.py')
entry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entry)


class Timing(unittest.TestCase):
    def test_stack_timer_cancels_before_file_close_and_preserves_errors(self):
        for failure in (None,RuntimeError('MODEL business failure')):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as directory:
                calls=[];opened=[]
                def register(timeout,*,repeat,file,exit):
                    self.assertEqual((timeout,repeat,exit),(60,True,False))
                    self.assertFalse(file.closed);opened.append(file);calls.append('register')
                def cancel():
                    self.assertFalse(opened[0].closed);calls.append('cancel')
                with patch.object(entry.faulthandler,'dump_traceback_later',side_effect=register),patch.object(
                        entry.faulthandler,'cancel_dump_traceback_later',side_effect=cancel):
                    try:
                        with entry._python_stack_log(SimpleNamespace(path=Path(directory))):
                            calls.append('body')
                            if failure is not None:raise failure
                    except RuntimeError as error:
                        self.assertIs(error,failure)
                    else:self.assertIsNone(failure)
                self.assertEqual(calls,['register','body','cancel'])
                self.assertTrue(opened[0].closed)

    def test_stack_registration_failure_closes_file_and_never_enters_body(self):
        original=RuntimeError('MODEL registration failed');opened=[];calls=[]
        def register(*args,**kwargs):
            opened.append(kwargs['file']);raise original
        def cancel():
            self.assertFalse(opened[0].closed);calls.append('cancel')
        with tempfile.TemporaryDirectory() as directory,patch.object(
                entry.faulthandler,'dump_traceback_later',side_effect=register),patch.object(
                entry.faulthandler,'cancel_dump_traceback_later',side_effect=cancel):
            with self.assertRaises(RuntimeError) as caught:
                with entry._python_stack_log(SimpleNamespace(path=Path(directory))):
                    self.fail('registration failure entered business')
            self.assertIs(caught.exception,original)
            self.assertTrue(opened[0].closed);self.assertEqual(calls,['cancel'])

    def test_checkpoint_failures_do_not_hide_cancellation(self):
        phase=object.__new__(subject.FreshNormalSdkSession);phase._deadline=500
        for error in (RuntimeError('MODEL record failure'),KeyboardInterrupt(),SystemExit()):
            capture=SimpleNamespace(record=Mock(side_effect=error))
            with patch.object(phase,'_record',side_effect=error):
                for call in (lambda:entry._checkpoint(capture,'MODEL',deadline=500),
                             lambda:phase._checkpoint('MODEL')):
                    if isinstance(error,Exception):call()
                    else:
                        with self.assertRaises(type(error)) as caught:call()
                        self.assertIs(caught.exception,error)

    def test_main_stack_setup_precedes_business_and_covers_finally(self):
        for mode in ('success','business_error','register_error','open_error'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as directory:
                path=Path(directory);order=[];streams=[];original=RuntimeError('MODEL '+mode)
                capture=SimpleNamespace(path=path/'missing' if mode=='open_error' else path,
                    log_path=path/'private.log',available=True,exception=Mock())
                capture.close=lambda:order.append('capture.close')
                root=MagicMock();root.destroy.side_effect=lambda:order.append('root.destroy')
                tk=SimpleNamespace(Tk=lambda:root,Label=MagicMock(),TclError=RuntimeError)
                def register(*args,**kwargs):
                    streams.append(kwargs['file']);order.append('register')
                    if mode=='register_error':raise original
                def cancel():
                    self.assertFalse(streams[0].closed);order.append('cancel')
                def business(*args,**kwargs):
                    self.assertFalse(streams[0].closed);order.append('business')
                    if mode=='business_error':raise original
                    return SimpleNamespace(profile='MODEL',verified_install=True,next_sign_consumed=True)
                argv=['--run','--inputs',str(path/'inputs.json'),'--login-root',str(path),
                    '--bridge','MODEL','--worker-bridge','MODEL','--storage-root',str(path/'storage'),
                    '--loader-profile','MODEL','--trusted-capture-root',str(path)]
                with patch.dict(sys.modules,{'tkinter':tk,'trusted_login_capture':SimpleNamespace(LoginCapture=lambda *a,**k:capture)}),\
                        patch.object(entry,'_checked_inputs'),patch.object(entry,'_private_output',return_value=nullcontext()),\
                        patch.object(entry,'run',side_effect=business) as run,patch.object(entry,'_FAILURE',None),\
                        patch.object(entry,'_STAGE','entry'),patch.object(entry.faulthandler,'dump_traceback_later',side_effect=register) as dump,\
                        patch.object(entry.faulthandler,'cancel_dump_traceback_later',side_effect=cancel),\
                        patch.object(sys,'stdout',io.StringIO()),patch.object(sys,'stderr',io.StringIO()):
                    self.assertEqual(entry.main(argv),0 if mode=='success' else 1)
                if mode in ('success','business_error'):
                    run.assert_called_once();self.assertGreater(order.index('cancel'),order.index('root.destroy'))
                else:
                    run.assert_not_called()
                    if mode=='open_error':dump.assert_not_called()
                if streams:self.assertTrue(streams[0].closed)
                if mode in ('business_error','register_error'):
                    self.assertIs(capture.exception.call_args.args[1],original)

    def test_timing_privacy_and_failure_do_not_change_business(self):
        stream = io.StringIO()
        timing = entry._QrTiming(stream=stream, clock=iter(range(100)).__next__)
        timing('login.factory.begin')
        timing('login.factory.end')
        timing('fetch.prepare.begin', 0)
        timing.policy_event('OP_BEGIN', stage='SIGN', payload='synthetic-secret-payload')
        timing.policy_event('OP_END', stage='SIGN', raw_exception='synthetic-secret-error')
        timing('fetch.prepare.end', 0)
        timing('qr.paint.return')
        timing('state.EXPIRED', 1)
        rows = [json.loads(line) for line in stream.getvalue().splitlines()]
        self.assertEqual([r['label'] for r in rows], ['login.factory.begin', 'login.factory.end',
            'fetch.prepare.begin', 'qr.sign.begin', 'qr.sign.end', 'fetch.prepare.end',
            'qr.paint.return', 'state.EXPIRED'])
        self.assertTrue(all(set(r) <= {'label', 'monotonic', 'index'} for r in rows))
        self.assertEqual([r['monotonic'] for r in rows], list(range(8)))
        self.assertNotIn('synthetic-secret', stream.getvalue())
        before = stream.getvalue()
        timing.policy_event('OP_BEGIN', stage='SIGN', payload='synthetic-secret-outside-QR')
        self.assertEqual(stream.getvalue(), before)
        timing('synthetic-secret-label')
        self.assertFalse(timing.available)
        timing('fetch.prepare.begin', 0)
        self.assertEqual(stream.getvalue(), before)

        writer = Mock()
        writer.write.side_effect = OSError('synthetic-secret-disk-error')
        broken = entry._QrTiming(stream=writer, clock=lambda: 1.0)
        value = object()
        def business():
            broken('fetch.prepare.begin', 0)
            broken.policy_event('OP_BEGIN', stage='SIGN')
            return value
        self.assertIs(business(), value)
        self.assertFalse(broken.available)
        self.assertEqual(writer.write.call_count, 1)
        primary = ValueError('synthetic-business-first-error')
        try:
            broken('login.cleanup.begin')
            raise primary
        except ValueError as error:
            self.assertIs(error, primary)
        bad_clock = Mock(side_effect=RuntimeError('synthetic-secret-clock'))
        unavailable = entry._QrTiming(stream=io.StringIO(), clock=bad_clock)
        unavailable('fetch.prepare.begin', 0)
        unavailable('fetch.prepare.end', 0)
        self.assertFalse(unavailable.available)
        self.assertEqual(bad_clock.call_count, 1)
        # Execute only the four pinned error class definitions, not the login
        # package or algorithms, in an owned temporary test module.
        import types
        login = Path(os.environ['AUTHENTICATED_LOGIN_ROOT'])
        binding = json.loads((login / 'G/ENTRY-SOURCE-BINDING.json').read_bytes())
        pin = binding['modules']['candidate/independent_login_account_registration/common.py']
        raw = Path(pin['path']).read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), pin['sha256'])
        source = ast.parse(raw.decode('utf-8'))
        definitions = [node for node in source.body if isinstance(node, ast.ClassDef)
            and node.name in ('GlueError', 'InputError', 'StateError', 'DecodeError')]
        module = types.ModuleType('_controlled_glue_errors')
        module.__file__ = pin['path']
        exec(compile(ast.Module(body=definitions, type_ignores=[]), pin['path'], 'exec'), module.__dict__)
        ticket = types.ModuleType('_controlled_ticket_errors')
        qr = types.ModuleType('_controlled_qr_errors')
        for package, target, names in (
                ('T', ticket, ('LoginError', 'LoginInputError', 'LoginDecodeError')),
                ('Q', qr, ('QrError',))):
            refs = json.loads((login / package / 'ENTRY-SOURCE-BINDING.json').read_bytes())['modules']
            ref = next(v for k, v in refs.items() if k.endswith('/codec.py'))
            payload = Path(ref['path']).read_bytes()
            self.assertEqual(hashlib.sha256(payload).hexdigest(), ref['sha256'])
            defs = [n for n in ast.parse(payload.decode('utf-8')).body
                if isinstance(n, ast.ClassDef) and n.name in names]
            exec(compile(ast.Module(body=defs, type_ignores=[]), ref['path'], 'exec'), target.__dict__)
        previous = entry._FAILURE
        try:
            with patch.dict(sys.modules, {module.__name__: module}):
                api = types.ModuleType('_controlled_actual_G_exports')
                exports = ast.parse((Path(pin['path']).parent / '__init__.py').read_text(encoding='utf-8')).body[0]
                self.assertEqual(exports.module, 'common')
                for name in exports.names:
                    if hasattr(module, name.name):
                        setattr(api, name.asname or name.name, getattr(module, name.name))
                selected = {'test': {'path': str(Path(entry.__file__).parent /
                    'tests/test_primary_authenticated_sdk_session.py')}}
                for public_code in ('LOGIN_WTLOGIN_FRAME', 'LOGIN_WTLOGIN_COMMAND',
                        'LOGIN_TLV_0119_REQUIRED', 'LOGIN_TLV_0543_REQUIRED',
                        'LOGIN_TLV_0305_LENGTH', 'LOGIN_PROTO_VARINT_OVERFLOW',
                        'LOGIN_UID_FIELD_AMBIGUOUS'):
                    try:
                        try:
                            error = ticket.LoginDecodeError(public_code)
                            error.args = ('synthetic-secret-ticket-body',)
                            raise error
                        except ticket.LoginError as error:
                            raise api.StateError(error.code) from None
                    except api.StateError as error:
                        entry._FAILURE = {}
                        entry._remember_glue_failure(error, api, selected, login)
                    actual = entry._FAILURE['login_error_chain']
                    self.assertEqual(actual[0]['code'], public_code)
                    self.assertEqual(actual[1]['type'], 'LoginDecodeError')
                    self.assertNotIn('synthetic-secret', json.dumps(actual))
                try:
                    try:
                        try:
                            error = qr.QrError('QR_TEA_PADDING')
                            error.args = ('synthetic-secret-inner-body',)
                            raise error
                        except qr.QrError as error:
                            raise ticket.LoginDecodeError('LOGIN_SHARED_' + error.code) from None
                    except ticket.LoginError as error:
                        raise api.StateError(error.code) from None
                except module.StateError as error:
                    entry._FAILURE = None
                    entry._remember_failure(error, 'login_protocol')
                    entry._remember_glue_failure(error, api, selected, login)
                chain = entry._FAILURE['login_error_chain']
                self.assertEqual([r['type'] for r in chain], ['StateError', 'LoginDecodeError', 'QrError'])
                self.assertEqual(chain[0]['code'], 'LOGIN_SHARED_QR_TEA_PADDING')
                self.assertTrue(all(len(r.get('sites', [])) <= 2 for r in chain))
                self.assertTrue(all(set(r) <= {'type', 'code', 'sites'} for r in chain))
                self.assertNotIn('synthetic-secret', json.dumps(entry._FAILURE))
                self.assertNotIn(str(login), json.dumps(entry._FAILURE))
                entry._FAILURE = {}
                entry._remember_glue_failure(module.StateError('synthetic-secret-code'), api, selected, login)
                self.assertNotIn('code', entry._FAILURE['login_error_chain'][0])
                self.assertNotIn('synthetic-secret', json.dumps(entry._FAILURE))
        finally:
            entry._FAILURE = previous


class Lifecycle(unittest.TestCase):
    def session(self):
        with patch.object(subject, 'packet_inputs', return_value=(object(), object())):
            return subject.AuthenticatedSdkSession(object(), object(), bridge_path=Path('b'),
                worker_bridge_path=Path('w'), storage_root=Path('s'), loader_profile='explicit',
                connector=lambda **options: self.fail('no physical connector expected here'),
                deadline=time.monotonic() + 10)

    def test_entry_creates_only_parent_required_by_pinned_login_factory(self):
        from qq_nt_replica.errors import InputError
        from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
        login = os.environ.get('AUTHENTICATED_LOGIN_ROOT')
        output = os.environ.get('AUTHENTICATED_TEST_TEMP_ROOT')
        if not login or not output:
            self.skipTest('explicit login source and owned temporary root are required')
        login, output = Path(login), Path(output)
        binding = json.loads((login / 'DEPENDENCY-MATERIAL-CONTROL-RELEASE.json').read_bytes())
        pin = binding['final_map']['qq_nt_replica/primary_windows_signer.py']
        raw = Path(pin['path']).read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), pin['sha256'])
        parsed = ast.parse(raw.decode('utf-8'))
        functions = [node for node in parsed.body if isinstance(node, ast.FunctionDef)
            and node.name in ('_nonreparse', '_validated_paths')]
        self.assertEqual(len(functions), 2)
        namespace = dict(os=os, ctypes=ctypes, Path=Path, stat=stat,
            InputError=InputError, PrimarySemanticUnavailable=PrimarySemanticUnavailable)
        # Only the pinned pure path validator runs; no factory, DLL or owner.
        exec(compile(ast.Module(body=functions, type_ignores=[]), pin['path'], 'exec'), namespace)
        validate = namespace['_validated_paths']
        bridge = Path(json.loads((login / 'INPUTS.json').read_bytes())['artifacts']['caller_dll']['path'])
        with tempfile.TemporaryDirectory(dir=output) as directory:
            self.assertTrue(Path(directory).resolve().is_relative_to(output.resolve()))
            storage_root = Path(directory) / 'owned-runtime'
            leaf = storage_root / 'login'
            self.assertFalse(storage_root.exists())
            with self.assertRaises(InputError) as failure:
                validate(bridge, leaf, b'synthetic-profile', None, False)
            # The failure is the parent precondition, not a fake helper DLL gate.
            self.assertFalse(leaf.exists())
            entry._prepare_storage_root(storage_root)
            self.assertTrue(storage_root.is_dir())
            self.assertEqual(list(storage_root.iterdir()), [])
            result = validate(bridge, leaf, b'synthetic-profile', None, False)
            self.assertEqual(result, (bridge, leaf))
            self.assertTrue(leaf.is_dir())
            self.assertFalse((storage_root / 'sdk').exists())

    def test_refresh_selector_reads_source_feature_without_changing_guards(self):
        from qq_nt_replica.primary_signer import PrimarySigner
        from qq_nt_replica import primary_sign_lifecycle, primary_logger, primary_worker_consumer
        from contextlib import nullcontext
        signer = SimpleNamespace(runtime=object())
        with patch.object(primary_sign_lifecycle, 'public_call', side_effect=lambda owner: nullcontext()), \
                patch.object(primary_worker_consumer, '_logger', return_value=object()), \
                patch.object(primary_logger, 'feature') as feature:
            for value, expected in ((1, True), (0, False)):
                feature.return_value = value
                self.assertIs(PrimarySigner.device_refresh_is_async(signer), expected)
                feature.assert_called_with(signer.runtime, unittest.mock.ANY, 0x25)
                from qq_nt_replica import primary_response_refresh
                from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
                with patch.object(primary_response_refresh, 'refresh') as refresh:
                    selected = PrimarySigner.request_device_refresh_async if expected else PrimarySigner.request_device_refresh
                    rejected = PrimarySigner.request_device_refresh if expected else PrimarySigner.request_device_refresh_async
                    selected(signer)
                    refresh.assert_called_once_with(signer.runtime)
                    with self.assertRaises(PrimarySemanticUnavailable):
                        rejected(signer)
                    refresh.assert_called_once_with(signer.runtime)

    def test_session_dispatches_existing_api_for_both_source_modes(self):
        run = ast.parse(__import__('inspect').getsource(subject).strip())
        dispatch = next(n for n in ast.walk(run) if isinstance(n, ast.If) and
            isinstance(n.test, ast.Call) and isinstance(n.test.func, ast.Attribute) and
            n.test.func.attr == 'device_refresh_is_async')
        for mode in (False, True):
            owner = Mock()
            owner.device_refresh_is_async.return_value = mode
            exec(compile(ast.Module(body=[dispatch], type_ignores=[]), '<dispatch>', 'exec'),
                {'self': SimpleNamespace(_owner=owner)})
            (owner.request_device_refresh_async if mode else owner.request_device_refresh).assert_called_once_with()
            (owner.request_device_refresh if mode else owner.request_device_refresh_async).assert_not_called()


    def test_private_single_use_and_no_session_serialization(self):
        phase = self.session()
        self.assertEqual(repr(phase), '<AuthenticatedSdkSession private>')
        with self.assertRaises(TypeError):
            pickle.dumps(phase)
        phase.close()
        with self.assertRaises(subject.AuthenticatedSessionError):
            phase.run()
        read, write = os.pipe()
        original = os.dup(1)
        try:
            os.dup2(write, 1)
            with self.assertRaises(ValueError):
                with entry._private_output():
                    print('synthetic-private-python-output')
                    os.write(1, b'synthetic-private-descriptor-output')
                    raise ValueError('controlled private failure')
        finally:
            os.dup2(original, 1)
            os.close(original)
            os.close(write)
        try:
            self.assertEqual(os.read(read, 1024), b'')
        finally:
            os.close(read)
        previous = entry._FAILURE
        try:
            entry._FAILURE = None
            entry._remember_failure(ValueError('synthetic-secret-error-message'), 'sdk_factory')
            entry._remember_failure(RuntimeError('synthetic-close-message'), 'sdk_owner_close')
            self.assertEqual(entry._FAILURE,
                {'stage': 'sdk_factory', 'exception_type': 'ValueError'})
            self.assertNotIn('synthetic-secret', repr(entry._FAILURE))
        finally:
            entry._FAILURE = previous
        try:
            for state in ('POLL_CAP_REACHED', 'REGISTRATION_REJECTED', 'synthetic-secret-state'):
                entry._FAILURE = None
                try:
                    entry._require_online({'state': state, 'private': 'synthetic-secret-result'}, [])
                except entry.EntryError as error:
                    entry._remember_failure(error, 'login_protocol')
                public = entry._FAILURE
                self.assertEqual(public['stage'], 'login_protocol')
                self.assertEqual(public['exception_type'], 'EntryError')
                self.assertEqual(public['entry_source']['file'], 'run_authenticated_sdk_session.py')
                self.assertEqual(public['entry_source']['function'], '_require_online')
                self.assertIs(type(public['entry_source']['line']), int)
                self.assertGreater(public['entry_source']['line'], 0)
                if state == 'synthetic-secret-state':
                    self.assertNotIn('login_state', public)
                else:
                    self.assertEqual(public['login_state'], state)
                encoded = json.dumps(public)
                self.assertNotIn('synthetic-secret', encoded)
                self.assertNotIn(str(ROOT), encoded)
                self.assertNotIn('AUTH_ONLINE_REQUIRED', encoded)
            entry._require_online({'online_observed': True, 'state': 'ONLINE'}, [object()])
        finally:
            entry._FAILURE = previous

    def test_transport_failure_prevents_owner_retirement(self):
        phase = self.session()
        phase._transport, phase._owner = Mock(), Mock()
        phase._transport.close.side_effect = RuntimeError('controlled refusal')
        with self.assertRaises(RuntimeError):
            phase.close()
        phase._owner.close.assert_not_called()
        self.assertIsNotNone(phase._context)

    def test_normal_close_order_and_owner_refusal_retains(self):
        phase = self.session()
        order = []
        phase._transport = SimpleNamespace(close=lambda: order.append('transport'))
        def refuse():
            order.append('owner')
            raise RuntimeError('controlled refusal')
        phase._owner = SimpleNamespace(close=refuse)
        with self.assertRaises(RuntimeError):
            phase.close()
        self.assertEqual(order, ['transport', 'owner'])
        self.assertIsNotNone(phase._owner)
        normal = self.session()
        normal._transport = SimpleNamespace(close=lambda: order.append('transport_normal'))
        normal._owner = SimpleNamespace(close=lambda: order.append('owner_normal'))
        normal.close()
        self.assertIsNone(normal._context)
        self.assertEqual(normal._state, 'closed')
        self.assertEqual(order[-2:], ['transport_normal', 'owner_normal'])

    def test_login_close_failure_keeps_activation_and_core(self):
        owner, activation, core = Mock(), MagicMock(), Mock()
        owner.close.side_effect = RuntimeError('controlled refusal')
        with self.assertRaises(RuntimeError):
            entry._close_login(Mock(), Mock(), owner, activation, core)
        activation.__exit__.assert_not_called()
        core.close.assert_not_called()

    def test_old_guard_is_not_reopened_and_sdk_network_is_finite(self):
        domain = entry._NetworkDomain(time.monotonic() + 10)
        guard = Mock()
        domain.login, domain.stage = guard, 'login'
        domain.audit('socket.connect', ('login',))
        guard.audit.assert_called_once()
        domain.close_login()
        guard.stop.assert_called_once()
        with self.assertRaises(PermissionError):
            domain.audit('socket.connect', ('login',))
        domain.stage = 'sdk_connect'
        with self.assertRaises(PermissionError):
            domain.audit('socket.getaddrinfo', ('arbitrary.invalid', 8080, 0, 0, 0))
        connection = self.connect(domain, ('192.0.2.1', 8080))
        self.assertEqual(domain.stage, 'sdk_connected')
        with self.assertRaises(PermissionError):
            domain.audit('socket.connect', (connection, ('192.0.2.1', 8080)))
        with self.assertRaises(PermissionError):
            domain.connect_sdk(timeout=1)
        self.assertIsNone(domain.login)

    def connect(self, domain, resolved, check_nonresolved=False):
        from qq_nt_replica import primary_sso_socket
        spec = (entry.socket.AF_INET, entry.socket.SOCK_STREAM, entry.socket.IPPROTO_TCP)
        connection, wrapped = Mock(), object()

        def resolve(*args):
            domain.audit('socket.getaddrinfo', args)
            return [(*spec, '', resolved)]

        def create(*args):
            domain.audit('socket.__new__', (connection, *args))
            return connection

        def connect(address):
            if check_nonresolved:
                with self.assertRaises(PermissionError):
                    domain.audit('socket.connect', (connection, ('192.0.2.99', 8080)))
                self.assertEqual(domain.sdk_connects, 0)
            domain.audit('socket.connect', (connection, address))

        connection.connect.side_effect = connect
        with patch.object(entry.socket, 'getaddrinfo', side_effect=resolve) as resolver, \
                patch.object(entry.socket, 'socket', side_effect=create) as constructor, \
                patch.object(primary_sso_socket, 'SsoSocket', return_value=wrapped) as wrapper:
            self.assertIs(domain.connect_sdk(timeout=1), wrapped)
            resolver.assert_called_once_with('msfwifi.3g.qq.com', 8080,
                entry.socket.AF_UNSPEC, entry.socket.SOCK_STREAM, entry.socket.IPPROTO_TCP)
            constructor.assert_called_once_with(*spec)
            connection.connect.assert_called_once_with(resolved)
            wrapper.assert_called_once_with(connection, own_socket=True)
        return connection

    def test_authorized_dns_does_not_authorize_another_address(self):
        domain = entry._NetworkDomain(time.monotonic() + 10)
        domain.stage = 'sdk_connect'
        self.connect(domain, ('192.0.2.1', 8080), check_nonresolved=True)
        self.assertEqual(domain.sdk_connects, 1)

    def test_connect_primary_survives_close_double_fault(self):
        from qq_nt_replica import primary_sso_socket
        domain = entry._NetworkDomain(time.monotonic() + 10)
        domain.stage = 'sdk_connect'
        spec = (entry.socket.AF_INET, entry.socket.SOCK_STREAM, entry.socket.IPPROTO_TCP)
        connection = Mock()
        primary = OSError('synthetic-private-connect-error')
        cleanup = RuntimeError('synthetic-private-close-error')
        previous_failure, retained_start = entry._FAILURE, len(entry._RETAINED)

        def resolve(*args):
            domain.audit('socket.getaddrinfo', args)
            return [(*spec, '', ('192.0.2.1', 8080))]

        def create(*args):
            domain.audit('socket.__new__', (connection, *args))
            return connection

        def connect(address):
            domain.audit('socket.connect', (connection, address))
            raise primary

        def close():
            self.assertEqual(entry._FAILURE['stage'], 'sdk_connect')
            self.assertEqual(entry._FAILURE['exception_type'], 'OSError')
            self.assertEqual(entry._FAILURE['entry_source']['function'], 'connect_sdk')
            raise cleanup

        connection.connect.side_effect, connection.close.side_effect = connect, close
        try:
            entry._FAILURE = None
            with patch.object(entry.socket, 'getaddrinfo', side_effect=resolve), \
                    patch.object(entry.socket, 'socket', side_effect=create), \
                    patch.object(primary_sso_socket, 'SsoSocket') as wrapper:
                with self.assertRaises(BaseExceptionGroup) as failure:
                    domain.connect_sdk(timeout=1)
                self.assertIs(failure.exception.exceptions[0], primary)
                self.assertIs(failure.exception.exceptions[1], cleanup)
                wrapper.assert_not_called()
            connection.close.assert_called_once_with()
            self.assertEqual(domain.stage, 'closed')
            self.assertEqual(domain.sdk_connects, 1)
            self.assertIs(entry._RETAINED[-1][0], connection)
            self.assertIs(entry._RETAINED[-1][1], domain)
            self.assertNotIn('synthetic-private', repr(entry._FAILURE))
            with self.assertRaises(PermissionError):
                domain.connect_sdk(timeout=1)
        finally:
            # Test doubles own no OS handle; retain real failures in production.
            del entry._RETAINED[retained_start:]
            entry._FAILURE = previous_failure

    def test_unverified_completion_is_not_installation(self):
        phase = self.session()
        runtime = object()
        receipt = _RequestCompletionReceipt(1, 7, True, True, 'dispatched', True,
            True, True, True, True, True, False, True, True, True,
            operation_completed=True)
        signer = SimpleNamespace(runtime=runtime, _request_completion_serial=0,
            _last_request_completion=None)
        owner = SimpleNamespace(signer=signer, sign_result=Mock())
        request = SimpleNamespace(sdk_sequence=7, command=b'actual-source-command', payload=b'body')
        def step(**options):
            if options['max_requests']:
                signer._last_request_completion = receipt
            return ()
        phase._owner, phase._runtime = owner, runtime
        phase._transport = SimpleNamespace(_queue=[request], step=step)
        with self.assertRaisesRegex(subject.AuthenticatedSessionError, 'INSTALL_NOT_VERIFIED'):
            phase._receive_and_sign()
        owner.sign_result.assert_not_called()

    def test_actual_cache_return_branch_observed_fallback_does_not_count(self):
        from qq_nt_replica import primary_response_refresh as refresh
        runtime, cache = object(), object()
        saved = SimpleNamespace(value=SimpleNamespace(value=lambda: b'synthetic-installed'),
            clone=lambda: object(), destroy=Mock())
        with patch.object(refresh.Snapshot, 'capture', return_value=saved), \
                patch.object(refresh, 'expired', return_value=False), \
                patch.object(refresh, 'refresh_needed', return_value=False), \
                patch.object(refresh, '_predicate_message'):
            with subject._observe_cache_consumer(runtime, cache, b'synthetic-installed') as observed:
                result = refresh.signing_value(runtime, cache, b'fallback', {1: 1})
            self.assertEqual(result, b'synthetic-installed')
            self.assertTrue(observed['returned'])
            with subject._observe_cache_consumer(runtime, cache, b'synthetic-installed') as observed:
                refresh.signing_value(runtime, cache, b'synthetic-installed', {1: 0})
            self.assertFalse(observed['returned'])
            with patch.object(subject.inspect, 'getsourcelines', side_effect=OSError('controlled observer failure')):
                with subject._observe_cache_consumer(runtime, cache, b'synthetic-installed') as observed:
                    result = refresh.signing_value(runtime, cache, b'fallback', {1: 1})
                self.assertEqual(result, b'synthetic-installed')
                self.assertFalse(observed['available'])
            with subject._observe_cache_consumer(runtime, cache, b'synthetic-installed'):
                with self.assertRaisesRegex(ValueError, 'business failure'):
                    raise ValueError('business failure')

    def test_same_runtime_sign_requires_verified_receipt_and_real_consumer(self):
        phase = self.session()
        runtime = object()
        receipt = _RequestCompletionReceipt(1, 7, True, True, 'dispatched', True,
            True, True, True, True, True, True, True, True, True,
            operation_completed=True)
        cache = SimpleNamespace(runtime=runtime, value=b'synthetic-installed')
        signer = SimpleNamespace(runtime=runtime, _request_completion_serial=0,
            _last_request_completion=None, response_cache=cache)
        request = SimpleNamespace(sdk_sequence=7, command=b'source-command', payload=b'source-body')
        def step(**options):
            if options['max_requests']:
                signer._last_request_completion = receipt
            return ()
        owner = SimpleNamespace(signer=signer, sign_result=Mock())
        phase._owner, phase._runtime = owner, runtime
        phase._transport = SimpleNamespace(_queue=[request], step=step)
        with self.assertRaisesRegex(subject.AuthenticatedSessionError, 'NEXT_SIGN_NOT_PROVED'):
            phase._receive_and_sign()
        owner.sign_result.assert_called_once_with(b'source-command', b'source-body')


class RealInputShape(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        location = os.environ.get('AUTHENTICATED_LOGIN_ROOT')
        if not location:
            raise unittest.SkipTest('explicit pinned login source is required')
        cls.login_root = Path(location)
        cls.G = runpy.run_path(str(cls.login_root / 'G/entry.py'))['load_api']()
        cls.Q = sys.modules['independent_qr_login']
        cls.T = sys.modules['independent_login_ticket_exchange']

    def material(self):
        device = self.Q.QrDevice(bytes(range(16)), 'Windows', 'synthetic-test-device',
            self.Q.EcdhKeys.from_private_scalar(1))
        provenance = self.T.SessionProvenance(None, device, 0)
        return self.T.SessionMaterial(123456789, 'synthetic-uid', b'synthetic-d2',
            bytes(range(16)), b'synthetic-tgt', object(), object(), provenance)

    def test_normal_pure_pair_uses_existing_projection_and_requires_explicit_account_route(self):
        from dataclasses import FrozenInstanceError, replace
        from qq_nt_replica.primary_source_cold12 import store_own_type1_peer, SourceType1RequestInputs
        material = self.material()
        profile = self.Q.DesktopQrProfile.experimental51728()
        route = str(material.uin).encode('ascii')
        with patch.object(subject.OwnBootstrapSdkSession, '__init__', side_effect=AssertionError('must not construct binder')):
            request, reply = subject.normal_type1_inputs(material, profile, reply_routing=route)
        context, _ = subject.packet_inputs(material, profile)
        expected = SourceType1RequestInputs(route, store_own_type1_peer(context.tgt,context.d2,context.d2_key,lookup_key=route))
        self.assertEqual(request, expected)
        self.assertEqual(reply.routing_key, route)
        self.assertIs(reply.current, request.peer)
        self.assertIsNone(reply.previous)
        with self.assertRaises(FrozenInstanceError): request.lookup_key = b'other'
        with self.assertRaises(FrozenInstanceError): reply.routing_key = b'other'
        for wrong in (b'other-account', None, bytearray(route)):
            with self.assertRaisesRegex(subject.AuthenticatedSessionError, 'UNKNOWN_RECEIVED_ROUTING'):
                subject.normal_type1_inputs(material, profile, reply_routing=wrong)
        for wrong in (SimpleNamespace(**material.__dict__), replace(material,d2_key=b'bad')):
            with self.assertRaises(Exception): subject.normal_type1_inputs(wrong,profile,reply_routing=route)
        with self.assertRaises(Exception):
            subject.normal_type1_inputs(material,replace(profile,head_version='9.9.33-52230'),reply_routing=route)

    def test_exact_material_mapping_and_actual_51728_profile(self):
        material = self.material()
        context, profile = subject.packet_inputs(material, self.Q.DesktopQrProfile.experimental51728())
        self.assertEqual(context.uin, str(material.uin))
        self.assertIs(context.d2_key, material.d2_key)
        self.assertIs(context.guid, material.provenance.device.guid)
        self.assertEqual((context.app_id, context.sub_app_id, context.build_ver),
            (1600001604, 537376767, '9.9.33-51728'))
        self.assertEqual((profile.protocol_version, profile.reserve_variant), (12, 'nt'))
        self.assertNotIn('opaque_tlvs', context.__dict__)
        self.assertNotIn('returned_temp_password', context.__dict__)

    def test_foreign_session_bad_key_and_wrong_profile_rejected(self):
        from dataclasses import replace
        material = self.material()
        profile = self.Q.DesktopQrProfile.experimental51728()
        for wrong in (SimpleNamespace(**material.__dict__), replace(material, d2_key=b'bad')):
            with self.assertRaises(Exception):
                subject.packet_inputs(wrong, profile)
        with self.assertRaises(Exception):
            subject.packet_inputs(material, replace(profile, head_version='9.9.33-52230'))

    def test_profile_appid_admission_precedes_own_owner_and_side_effects(self):
        for value in (None, '', True, 0, -1, 1 << 32, '17'):
            profile = self.Q.DesktopQrProfile.experimental51728()
            # Model corrupted saved input without invoking a different profile's
            # constructor checks; production must still run canonical admission.
            object.__setattr__(profile, 'sub_app_id', value)
            owner, connector = Mock(), Mock()
            entropy = Mock(side_effect=AssertionError('entropy before admission'))
            with patch.object(subject.os, 'urandom', entropy):
                with self.assertRaisesRegex(Exception, 'QR_EXPERIMENT_PROFILE_SOURCE'):
                    subject.OwnBootstrapSdkSession(self.material(), profile, owner=owner,
                        records=(), session_id='MODEL', request_capi=Mock(), clock_inputs={},
                        random_environment=Mock(), state17_owner=None, cold12_inputs=Mock(),
                        own_cold12_inputs=True, appid_override=None, env_setting=Mock(),
                        connector=connector, ping_index=1, deadline=10, own_owner=False,
                        clock=lambda: 1, bind_profile_appid=True)
            self.assertEqual(owner.mock_calls, [])
            connector.assert_not_called()
            entropy.assert_not_called()


if __name__ == '__main__':
    unittest.main()


class FreshNormalPhaseDoubles(unittest.TestCase):
    """Orchestration doubles only; no SourceOwner, DLL, login or network."""
    @contextmanager
    def fixture(self, *, a2=True, existing=True, failure=None, owner_close_error=None,
                verified=True, mode1=True, owner_factory_error=None, configured_uin=None,
                cached_machine=None, sdk_machine=None, refresh=False, confirm_updates=True, carrier=None,
                session_uid=None):
        from contextlib import ExitStack
        from dataclasses import replace
        from qq_nt_replica.primary_source_cold12 import (SourceType1StoredPeer,
            SourceType1RequestInputs,SourceType1ReplyInputs,_TYPE1_COMMANDS,_COMMANDS)
        from qq_nt_replica.primary_signature_result import PrimarySignatureResult,SignInputMetadata
        from qq_nt_replica.primary_material import request_context_digest
        order=[]; opened={}; uin=2**32+123
        machine=bytes(range(16)).hex().encode('ascii')
        context=SimpleNamespace(guid=bytes(range(16)))
        material=SimpleNamespace(uin=uin,uid='MODEL-uid');profile=SimpleNamespace(sub_app_id=12345)
        peer=SourceType1StoredPeer(b'',b'',bytes(16))
        pair=(SourceType1RequestInputs(str(uin).encode(),peer),SourceType1ReplyInputs(str(uin).encode(),peer))
        from qq_nt_replica.primary_memory import PrimaryMemory
        from qq_nt_replica.primary_logger import _String
        runtime=SimpleNamespace(image_base=0x180000000,events=[],memory=PrimaryMemory())
        config=runtime.image_base+0x67516B0
        runtime.memory.map(config,bytearray(0x140),name='MODEL configuration',initialized=True)
        def install_string(address,value):
            if len(value)<=22:
                string=_String.construct(runtime,value)
            else:
                pointer=address+0x1000
                runtime.memory.map(pointer,bytearray(value+b'\0'),name='MODEL string payload',initialized=True)
                header=((len(value)|15)+2).to_bytes(8,'little')+len(value).to_bytes(8,'little')+pointer.to_bytes(8,'little')
                string=_String(runtime,header,b'\1'*24)
            string.write_to(address)
        install_string(config+8,b'0')
        install_string(config+0x108,b'0' if configured_uin is None else configured_uin)
        install_string(config+0x70,machine if sdk_machine is None else sdk_machine)
        opened['config']=config
        signer=SimpleNamespace(runtime=runtime,_request_completion_serial=0,_last_request_completion=None,
                               response_cache=SimpleNamespace(runtime=runtime,value=b'MODEL installed cache'))
        command=(_TYPE1_COMMANDS[0 if mode1 else 1] if a2 else _COMMANDS[1 if mode1 else 0])
        snapshot=SimpleNamespace(command=command,body=b'MODEL Source body',sdk_sequence=2**40+3,_runtime=runtime)
        snapshot._record,snapshot._node,snapshot._receiver=100,200,300
        snapshot._domain='MODEL-device'
        snapshot._producer,snapshot._epoch,snapshot._service=object(),object(),object()
        item=SimpleNamespace(snapshot=snapshot,wire_sequence=None,started=False,completion_attempted=False)
        class Resource:
            def __init__(self,name): self.name=name
            def close(self): order.append(self.name+'.close')
        owner=SimpleNamespace(signer=signer,own_business_identity=Mock(side_effect=lambda:
            (_String.read(runtime,config+8).value(),machine if cached_machine is None else cached_machine)))
        snapshot.validate=lambda actual:snapshot if actual is owner else None
        def pending(sequence,domain='online',command=command):
            other=SimpleNamespace(**vars(snapshot))
            other.sdk_sequence,other._domain,other.command=sequence,domain,command
            other.validate=lambda actual:other if actual is owner else None
            return SimpleNamespace(snapshot=other,wire_sequence=None,started=False,completion_attempted=False)
        opened['pending']=pending
        def close_owner():
            order.append('owner.close')
            if owner_close_error: raise owner_close_error
        owner.close=close_owner
        def confirm(route):
            order.append(('confirm',route))
            opened['writes_before_confirm']=list(runtime.memory.writes)
            if confirm_updates:
                install_string(config+0x108,route)
                install_string(config+8,route)
            if refresh: opened['normal']._queue.append(pending(snapshot.sdk_sequence+1))
            if 'on_confirm' in opened:opened['on_confirm'](opened['normal'])
        owner.confirm_uin=confirm
        owner.drain=lambda **kw:order.append('drain')
        owner.device_refresh_is_async=lambda:True
        def produce():
            order.append('producer');opened['normal']._queue.append(item)
        owner.request_device_refresh_async=produce
        owner.request_device_refresh=lambda:(_ for _ in ()).throw(AssertionError('wrong producer'))
        def sign(c,b):
            order.append('proof.sign')
            if 'on_sign' in opened:opened['on_sign'](opened['normal'])
            cache=signer.response_cache.value
            sha=lambda x:hashlib.sha256(x).hexdigest()
            token=b'MODEL caller-context distinct from command'
            # Independent expectation: real sign_body hashes extra+context+body,
            # then metadata hashes that digest. Never derive it from command.
            digest=hashlib.md5(cache+token+b).digest()
            return PrimarySignatureResult(b'S',cache,token,SignInputMetadata(id(runtime),sha(cache),len(cache),
                sha(c),sha(b),sha(digest),True))
        owner.sign_result=sign
        receipt=_RequestCompletionReceipt(1,snapshot.sdk_sequence,True,True,'dispatched',True,
            True,not mode1,True if not mode1 else None,True,verified,True,True,True,True,operation_completed=True)
        class Normal(Resource):
            def __init__(self,**kw):
                import threading
                super().__init__('normal');self.kw=kw;self.binding=object()
                self._lock=threading.RLock()
                self.construction_setup=lambda owner:order.append('normal.setup')
                self._queue=[item] if existing else [];opened['normal']=self
            def close(self):
                super().close()
                if carrier is not None:self.kw['carrier'].close()
            @property
            def unsettled_count(self):
                opened['count_reads']=opened.get('count_reads',0)+1
                return len(self._queue)
            def step_once(self,**kw):
                order.append(('step',kw))
                actual=self._queue[0]
                actual.started=True
                if 'on_step' in opened:opened['on_step'](self,actual)
                if failure:raise failure
                actual.completion_attempted=True;self._queue.pop(0)
                signer._request_completion_serial+=1
                actual_mode=actual.snapshot.command in (_TYPE1_COMMANDS[0],_COMMANDS[1])
                response_fields=dict(verification_performed=not actual_mode,
                    material_accepted=None if actual_mode else True)
                response_fields.update(opened.get('receipt_fields',{}).get(actual.snapshot.sdk_sequence,{}))
                signer._last_request_completion=replace(receipt,serial=signer._request_completion_serial,
                    sequence=actual.snapshot.sdk_sequence,**response_fields)
                if 'after_step' in opened:opened['after_step'](self,actual)
                return 'dispatched'
            def configure_session_uid(self,uid):
                order.append(('configure_uid',uid))
                opened['uid_pending']=tuple(self._queue)
        class Carrier(Resource):
            def __init__(self,*a,**kw):super().__init__('carrier');opened['carrier_kwargs']=kw
            def start(self):order.append('carrier.start')
        def factory(**kw):
            order.append('owner.open');opened['owner_kwargs']=kw
            kw['receiver_setup'](owner)
            if owner_factory_error:
                owner_factory_error.independent_windows_owner=owner
                raise owner_factory_error
            return owner
        @contextmanager
        def observer(*a):yield dict(available=True,returned=True)
        with ExitStack() as stack:
            patches=[patch.object(subject,'packet_inputs',return_value=(context,object())),
                patch.object(subject,'normal_type1_inputs',return_value=pair),
                patch.object(subject,'_observe_cache_consumer',side_effect=observer),
                patch('qq_nt_replica.primary_windows_cold12_inputs.WindowsCold12Inputs',side_effect=lambda:Resource('inputs')),
                patch('qq_nt_replica.primary_source_cold12.SourceCold12Encoder',side_effect=lambda *a,**kw:Resource('encoder')),
                patch('qq_nt_replica.primary_source_cold12_binding.fresh_options',side_effect=lambda *a,**kw:opened.update(options=(a,kw)) or object()),
                patch('qq_nt_replica.primary_sso_frame_carrier.SsoFrameCarrier',Carrier),
                patch('qq_nt_replica.primary_normal_sdk_transport.NormalSdkTransport',Normal),
                patch('qq_nt_replica.primary_windows_qimei_composition.open_windows_qimei_signer',side_effect=factory),
                patch('qq_nt_replica.primary_windows_qimei_context.WindowsQimeiContextObservations',side_effect=lambda **kw:Resource('qimei_context')),
                patch('qq_nt_replica.primary_windows_qimei_adapter.WindowsQimeiAdapterAPIBackend',return_value=object()),
                patch('qq_nt_replica.primary_qimei_request.WindowsAnsiConversion',return_value=lambda value:value),
                patch('qq_nt_replica.primary_windows_ownimage.OwnImageModuleSpec.for_loader_profile',return_value=object()),
                patch.object(subject.OwnBootstrapSdkSession,'__init__',side_effect=AssertionError('Own binder forbidden'))]
            for value in patches:stack.enter_context(value)
            storage=Path(stack.enter_context(tempfile.TemporaryDirectory()))/'sdk'
            phase=subject.FreshNormalSdkSession(material,profile,bridge_path='MODELbridge',worker_bridge_path='MODELworker',
                qimei_worker_bridge_path='MODELqimei',storage_root=storage,loader_profile='MODEL',
                connector=None if carrier is not None else Mock(side_effect=AssertionError('network forbidden')),
                deadline=time.monotonic()+60,connection_index=7,carrier=carrier,session_uid=session_uid)
            self.assertEqual(order,[])  # construction is pure admission
            yield phase,owner,opened,order,pair,item

    def test_injected_carrier_reuses_normal_without_constructing_connection(self):
        carrier=Mock(spec=('start','exchange','close'))
        with self.fixture(carrier=carrier) as (phase,owner,opened,order,pair,item):
            phase.run()
            self.assertIs(opened['normal'].kw['carrier'],carrier)
            self.assertNotIn('carrier_kwargs',opened)
            carrier.start.assert_called_once_with()
            phase.close()
            carrier.close.assert_called_once_with()
            with self.assertRaises(subject.AuthenticatedSessionError):
                subject.FreshNormalSdkSession(SimpleNamespace(uin=123),SimpleNamespace(sub_app_id=1),
                    bridge_path='b',worker_bridge_path='w',qimei_worker_bridge_path='q',storage_root='s',
                    loader_profile='model',connector=lambda **kw:None,carrier=carrier,
                    deadline=time.monotonic()+60,connection_index=7)

    def test_postproof_checkpoints_preserve_branch_and_pending_reads(self):
        for refresh in (False,True):
            with self.subTest(refresh=refresh),self.fixture(a2=False,mode1=False,refresh=refresh) as (phase,owner,opened,order,pair,item):
                records=[];phase._capture=SimpleNamespace(available=True,record=lambda label,**v:records.append((label,v)))
                prove=phase._prove_sign
                def observed_prove(receipt):
                    prove(receipt);opened['count_reads']=0
                with patch.object(phase,'_prove_sign',side_effect=observed_prove):result=phase.run()
                self.assertTrue(result.verified_install)
                labels=[label for label,values in records]
                expected=['fresh_normal.prove_sign.returned','fresh_normal.postproof_drain.begin',
                    'fresh_normal.postproof_drain.end','fresh_normal.natural_pending.begin','fresh_normal.natural_pending.end',
                    'fresh_normal.refresh_branch.enter' if refresh else 'fresh_normal.refresh_branch.skip']
                positions=[labels.index(label) for label in expected]
                self.assertEqual(positions,sorted(positions));self.assertEqual(labels[-1],'fresh_normal.run.return')
                for label,values in records:
                    if label in expected:self.assertEqual(values['deadline'],phase._deadline)
                if not refresh:self.assertEqual(opened['count_reads'],2)
                phase.close()

    def test_postproof_drain_error_checkpoint_keeps_original_exception(self):
        original=RuntimeError('MODEL postproof drain failed')
        with self.fixture(a2=False,mode1=False) as (phase,owner,opened,order,pair,item):
            records=[];phase._capture=SimpleNamespace(available=True,record=lambda label,**v:records.append((label,v)))
            prove=phase._prove_sign
            def observed_prove(receipt):
                prove(receipt);owner.drain=Mock(side_effect=original)
            with patch.object(phase,'_prove_sign',side_effect=observed_prove):
                with self.assertRaises(RuntimeError) as caught:phase.run()
            self.assertIs(caught.exception,original)
            labels=[label for label,values in records]
            self.assertIn('fresh_normal.postproof_drain.error',labels)
            self.assertNotIn('fresh_normal.postproof_drain.end',labels)
            self.assertNotIn('fresh_normal.refresh_branch.enter',labels)
            phase.close()

    def test_same_pending_binding_account_and_close_order(self):
        for a2,existing,mode1 in ((True,True,True),(True,True,False),(False,True,False)):
            with self.subTest(a2=a2,existing=existing,mode1=mode1), self.fixture(a2=a2,existing=existing,mode1=mode1) as (phase,owner,opened,order,pair,item):
                borrowed_capture=Mock()
                phase._capture=borrowed_capture
                result=phase.run()
                self.assertTrue(result.verified_install and result.next_sign_consumed)
                self.assertNotIn('producer',order)
                self.assertEqual(order.count('proof.sign'),1)
                self.assertLess(order.index('drain'),next(i for i,row in enumerate(order) if isinstance(row,tuple) and row[0]=='step'))
                self.assertLess(next(i for i,row in enumerate(order) if isinstance(row,tuple) and row[0]=='step'),order.index(('confirm',phase._route)))
                self.assertLess(order.index(('confirm',phase._route)),order.index('proof.sign'))
                step=next(row[1] for row in order if isinstance(row,tuple) and row[0]=='step')
                if a2:
                    self.assertIs(step['type1_request'],pair[0]);self.assertIs(step['type1_reply'],pair[1])
                else:self.assertNotIn('type1_request',step)
                self.assertEqual(opened['carrier_kwargs']['routing_number'],0)
                self.assertEqual(opened['carrier_kwargs']['connection_index'],7)
                self.assertEqual(opened['options'][1]['appid_override'],12345)
                kw=opened['owner_kwargs']
                self.assertEqual((kw['uin'],kw['machine_id']),(0,phase._machine))
                self.assertEqual(kw['inputs'].second,b'{"GUID":"'+phase._machine+b'"}')
                self.assertEqual((kw['inputs'].first,kw['inputs'].third,kw['inputs'].option),(b'',b'',1))
                self.assertEqual(kw['qimei_worker_bridge_path'],'MODELqimei')
                self.assertIs(kw['wait_for_material'],False)
                self.assertIs(kw['current_epoch'](owner.signer.runtime),kw['epoch'])
                self.assertIs(opened['owner_kwargs']['allow_qqprotect_registry'],True)
                self.assertFalse(phase.diagnostics['configuration_change_covered'])
                self.assertTrue(item.completion_attempted)
                phase.close();phase.close()
                borrowed_capture.close.assert_not_called()
                self.assertEqual(order[-5:],['normal.close','owner.close','qimei_context.close','encoder.close','inputs.close'])
                self.assertIsNone(kw['current_epoch'](owner.signer.runtime))

    def test_identity_checks_cold_then_public_confirmed_configuration(self):
        from qq_nt_replica.primary_logger import _String
        for capture_enabled in (False,True):
            with self.subTest(capture=capture_enabled), self.fixture() as (phase,owner,opened,order,pair,item):
                runtime=owner.signer.runtime;config=opened['config']
                before=list(runtime.memory.writes)
                read=_String.read;values=[]
                def observed_read(actual,address):
                    value=Mock(wraps=read(actual,address).value)
                    values.append(value)
                    return SimpleNamespace(value=value)
                if capture_enabled:phase._capture=SimpleNamespace(available=True,record=Mock())
                with patch.object(_String,'read',side_effect=observed_read) as reads:
                    phase.run()
                self.assertEqual(reads.call_args_list,[unittest.mock.call(runtime,config+0x108),
                    unittest.mock.call(runtime,config+0x70),unittest.mock.call(runtime,config+8),
                    unittest.mock.call(runtime,config+0x108),unittest.mock.call(runtime,config+8)])
                for value in values:value.assert_called_once_with()
                self.assertEqual(owner.own_business_identity.call_count,2)
                self.assertEqual(read(runtime,config+8).value(),phase._route)
                self.assertEqual(read(runtime,config+0x108).value(),phase._route)
                self.assertEqual(opened['writes_before_confirm'],before)
                self.assertEqual(order.count(('confirm',phase._route)),1)
                phase.close()

    def test_identity_rejects_each_mismatch_before_confirm_or_producer(self):
        cases=(dict(configured_uin=b'123'),dict(cached_machine=b'x'*32),dict(sdk_machine=b'y'*32),
               dict(cached_machine=bytearray(bytes(range(16)).hex().encode('ascii'))))
        for kwargs in cases:
            with self.subTest(field=next(iter(kwargs))), self.fixture(**kwargs) as (phase,owner,opened,order,pair,item):
                rows=[]
                phase._capture=SimpleNamespace(available=True,record=lambda event,**fields:rows.append((event,fields)))
                with self.assertRaisesRegex(subject.AuthenticatedSessionError,'FRESH_NORMAL_ACTUAL_IDENTITY'):
                    phase.run()
                identity=rows[0][1]
                self.assertEqual(rows[0][0],'fresh_normal.identity')
                expected=dict(configured_uin='configured_uin_matches_bootstrap',cached_machine='cached_machine_matches_guid',
                              sdk_machine='sdk_machine_matches_guid')[next(iter(kwargs))]
                for name in ('configured_uin_matches_bootstrap','cached_machine_matches_guid','sdk_machine_matches_guid'):
                    self.assertIs(identity[name],name!=expected)
                self.assertFalse(any(isinstance(row,tuple) and row[0]=='confirm' for row in order))
                self.assertNotIn('producer',order);self.assertNotIn('proof.sign',order)
                self.assertFalse(phase.diagnostics['verified_install'])
                self.assertFalse(phase.diagnostics['next_sign_consumed'])
                owner.own_business_identity.assert_called_once_with()
                phase.close()

    def test_error_never_claims_install_and_close_debt_preserves_references(self):
        for kwargs in (dict(failure=RuntimeError('MODEL SSO error')),dict(verified=False)):
            with self.fixture(**kwargs) as (phase,owner,opened,order,pair,item):
                with self.assertRaises(Exception) as caught:phase.run()
                self.assertIs(caught.exception.fresh_normal_phase,phase)
                self.assertFalse(phase.diagnostics['verified_install'])
                self.assertNotIn('proof.sign',order)
                self.assertFalse(any(isinstance(row,tuple) and row[0]=='confirm' for row in order))
                phase.close()
        original=RuntimeError('MODEL owner construction failed')
        cleanup=RuntimeError('MODEL owner close uncertain')
        with self.fixture(owner_factory_error=original,owner_close_error=cleanup) as (phase,owner,opened,order,pair,item):
            with self.assertRaises(RuntimeError) as caught:phase.run()
            self.assertIs(caught.exception,original);self.assertIs(phase._owner,owner)
            for _ in range(2):
                with self.assertRaises(RuntimeError) as caught:phase.close()
                self.assertIs(caught.exception,cleanup)
            self.assertEqual(order[-2:],['normal.close','owner.close'])
            self.assertIsNotNone(phase._encoder);self.assertIsNotNone(phase._inputs)

    def test_passive_capture_uses_only_primitives_and_actual_locals(self):
        rows=[]
        def primitive(value):
            if type(value) in (str,bytes,int,bool,float,type(None)):return
            if type(value) is dict:
                for k,v in value.items():self.assertIs(type(k),str);primitive(v)
                return
            if type(value) in (tuple,list):
                for v in value:primitive(v)
                return
            self.fail('nonprimitive capture object: '+type(value).__name__)
        def record(event,**fields):primitive(fields);rows.append((event,fields))
        capture=SimpleNamespace(available=True,record=record,close=Mock())
        with self.fixture() as (phase,owner,opened,order,pair,item):
            phase._capture=capture
            phase.run()
            self.assertEqual([r[0] for r in rows],['fresh_normal.identity','fresh_normal.pending','fresh_normal.completion','fresh_normal.confirmed',
                'fresh_normal.installed_cache','fresh_normal.sign_result','fresh_normal.proof'])
            identity=rows.pop(0)[1]
            self.assertEqual(identity,dict(configured_uin_matches_bootstrap=True,cached_machine_matches_guid=True,
                sdk_machine_matches_guid=True,types={name:'bytes' for name in
                    ('configured_uin','current_uin','cached_machine','sdk_machine')},
                lengths=dict(configured_uin=1,current_uin=1,cached_machine=32,sdk_machine=32)))
            self.assertTrue(rows.pop(2)[1]['configured_and_current_match_route'])
            pending=rows[0][1]['pending']
            self.assertEqual((pending['command'],pending['body'],pending['sdk_sequence']),
                (item.snapshot.command,item.snapshot.body,item.snapshot.sdk_sequence))
            self.assertEqual(pending['runtime_identity'],id(owner.signer.runtime))
            self.assertEqual(pending['producer_identity'],id(item.snapshot._producer))
            self.assertEqual(rows[1][1]['receipt']['sequence'],item.snapshot.sdk_sequence)
            self.assertEqual(rows[2][1]['value'],owner.signer.response_cache.value)
            signed=rows[3][1]
            self.assertEqual(signed['extra'],rows[2][1]['value'])
            self.assertNotEqual(signed['token'],signed['command'])
            self.assertTrue(signed['observer']['returned'])
            self.assertTrue(rows[4][1]['next_sign_consumed'])
            self.assertEqual(order.count('proof.sign'),1)
            phase.close();capture.close.assert_not_called()

    def test_passive_capture_failure_is_explicit_and_preserves_primary(self):
        primary=RuntimeError('MODEL original SSO error')
        secondary=RuntimeError('MODEL capture write failed')
        def record(event,**fields):
            if event=='fresh_normal.failure':raise secondary
        with self.fixture(failure=primary) as (phase,owner,opened,order,pair,item):
            phase._capture=SimpleNamespace(available=True,record=record)
            with self.assertRaises(RuntimeError) as caught:phase.run()
            self.assertIs(caught.exception,primary)
            self.assertIs(primary.fresh_normal_capture_failure,secondary)
            self.assertTrue(any('passive failure capture failed' in n for n in primary.__notes__))
            phase.close()
        write_error=RuntimeError('MODEL pending capture failed')
        with self.fixture() as (phase,owner,opened,order,pair,item):
            phase._capture=SimpleNamespace(available=True,record=Mock(side_effect=write_error))
            with self.assertRaises(RuntimeError) as caught:phase.run()
            self.assertIs(caught.exception,write_error)
            self.assertFalse(phase.diagnostics['verified_install'])
            self.assertNotIn('proof.sign',order)
            phase.close()

    def test_proof_rejects_extra_mismatch_and_command_based_digest(self):
        from dataclasses import replace
        for wrong in ('extra','command_digest'):
            with self.subTest(wrong=wrong), self.fixture() as (phase,owner,opened,order,pair,item):
                phase.run()
                original=owner.sign_result
                def corrupted(command,body):
                    result=original(command,body)
                    if wrong=='extra': return replace(result,extra=b'MODEL unrelated material')
                    digest=hashlib.md5(result.extra+command+body).digest()
                    return replace(result,metadata=replace(result.metadata,digest_sha256=hashlib.sha256(digest).hexdigest()))
                owner.sign_result=corrupted
                phase.diagnostics['next_sign_consumed']=False
                with self.assertRaisesRegex(subject.AuthenticatedSessionError,'NEXT_SIGN_NOT_PROVED'):
                    phase._prove_sign(owner.signer._last_request_completion)
                self.assertFalse(phase.diagnostics['next_sign_consumed'])
                phase.close()

    def test_normal_close_and_early_construction_failures_preserve_debt(self):
        with self.fixture() as (phase,owner,opened,order,pair,item):
            early=RuntimeError('MODEL encoder construction failed')
            with patch('qq_nt_replica.primary_source_cold12.SourceCold12Encoder',side_effect=early):
                with self.assertRaises(RuntimeError) as caught:phase.run()
            self.assertIs(caught.exception,early)
            self.assertIs(caught.exception.fresh_normal_phase,phase)
            phase.close()
            self.assertEqual(order,['inputs.close'])
        with self.fixture() as (phase,owner,opened,order,pair,item):
            phase.run()
            failure=RuntimeError('MODEL Normal close outcome uncertain')
            normal=phase._normal
            normal.close=Mock(side_effect=failure)
            for _ in range(2):
                with self.assertRaises(RuntimeError) as caught:phase.close()
                self.assertIs(caught.exception,failure)
            normal.close.assert_called_once()
            self.assertNotIn('owner.close',order)
            self.assertIs(phase._owner,owner)
            self.assertIsNotNone(phase._inputs)

    def test_missing_natural_bootstrap_and_failed_confirmation_are_distinct(self):
        with self.fixture(existing=False) as (phase,owner,opened,order,pair,item):
            with self.assertRaisesRegex(subject.AuthenticatedSessionError,'PENDING_NOT_ONE'):
                phase.run()
            self.assertNotIn('carrier.start',order)
            self.assertNotIn('producer',order)
            self.assertNotIn(('confirm',phase._route),order)
            phase.close()
        with self.fixture(confirm_updates=False) as (phase,owner,opened,order,pair,item):
            with self.assertRaisesRegex(subject.AuthenticatedSessionError,'CONFIRM_IDENTITY'):
                phase.run()
            self.assertTrue(phase.diagnostics['verified_install'])
            self.assertFalse(phase.diagnostics['next_sign_consumed'])
            self.assertNotIn('proof.sign',order)
            phase.close()

    def test_natural_refresh_reuses_owner_and_connection_after_confirm(self):
        with self.fixture(a2=False,mode1=False,refresh=True) as (phase,owner,opened,order,pair,item):
            phase.run()
            self.assertEqual(order.count('owner.open'),1)
            self.assertEqual(order.count('carrier.start'),1)
            self.assertEqual(order.count('proof.sign'),2)
            self.assertEqual(sum(isinstance(row,tuple) and row[0]=='step' for row in order),2)
            self.assertEqual(owner.signer._request_completion_serial,2)
            self.assertEqual(phase.diagnostics['natural_refresh_pending'],1)
            self.assertFalse(phase.diagnostics['type1'])
            for row in order:
                if isinstance(row,tuple) and row[0]=='step':self.assertNotIn('type1_request',row[1])
            phase.close()

    def test_refresh_batch_keeps_fifo_and_distinct_original_items(self):
        from qq_nt_replica.primary_source_cold12 import _TYPE1_COMMANDS,_COMMANDS
        with self.fixture() as (phase,owner,opened,order,pair,item):
            first=opened['pending'](81,'online',_TYPE1_COMMANDS[1])
            second=opened['pending'](82,'heartbeat',_COMMANDS[0])
            opened['on_confirm']=lambda normal:normal._queue.extend((first,second))
            completed=[]
            def after(normal,actual):
                completed.append(actual)
                if actual is first:self.assertIs(normal._queue[0],second)
            opened['after_step']=after
            phase.run()
            self.assertEqual([id(x) for x in completed],[id(item),id(first),id(second)])
            batch=phase.diagnostics['refresh_batch']
            self.assertEqual((batch['count'],batch['status'],batch['remaining_pending']),(2,'completed',0))
            self.assertEqual([row['sdk_sequence'] for row in batch['items']],[81,82])
            self.assertEqual([row['domain'] for row in batch['items']],['online','heartbeat'])
            for row in batch['items']:
                self.assertTrue(all(row[name] for name in ('started','completion_attempted','head_matches',
                    'snapshot_matches','binding_validated','completion_verified','installation_verified','next_sign_consumed')))
            steps=[row[1] for row in order if isinstance(row,tuple) and row[0]=='step']
            self.assertIs(steps[1]['type1_request'],pair[0])
            self.assertNotIn('type1_request',steps[2])
            self.assertEqual(order.count('proof.sign'),3)
            phase.close()

    def test_refresh_batch_failure_never_retries_or_drops_tail(self):
        with self.fixture() as (phase,owner,opened,order,pair,item):
            pending=[opened['pending'](n) for n in (81,82,83)]
            opened['on_confirm']=lambda normal:normal._queue.extend(pending)
            sent=[]
            failure=RuntimeError('MODEL uncertain second completion')
            def step(normal,actual):
                sent.append(actual.snapshot.sdk_sequence)
                if actual is pending[1]:
                    actual.completion_attempted=True
                    raise failure
            opened['on_step']=step
            with self.assertRaises(RuntimeError) as caught:phase.run()
            self.assertIs(caught.exception,failure)
            self.assertEqual(sent,[item.snapshot.sdk_sequence,81,82])
            self.assertEqual([id(x) for x in opened['normal']._queue],[id(pending[1]),id(pending[2])])
            batch=phase.diagnostics['refresh_batch']
            self.assertEqual((batch['status'],batch['remaining_pending']),('failed',2))
            self.assertFalse(batch['items'][1]['completion_verified'])
            self.assertFalse(batch['items'][2]['started'])
            self.assertEqual(phase.diagnostic_stage,'fresh_normal_refresh_exchange')
            phase.close()

    def test_refresh_without_install_does_not_borrow_bootstrap_receipt(self):
        from qq_nt_replica.primary_source_cold12 import _COMMANDS
        cases=(('empty_response',_COMMANDS[0],dict(wire_nonempty=False,decryption_authenticated=None,
                    business_parsed=None)),
               ('mode1_no_update',_COMMANDS[1],dict(decryption_authenticated=True,business_parsed=None)),
               ('no_update',_COMMANDS[0],dict(decryption_authenticated=None,business_parsed=None)))
        for classification,command,fields in cases:
            with self.subTest(classification=classification), self.fixture() as (phase,owner,opened,order,pair,item):
                update=opened['pending'](81,command=command)
                opened['on_confirm']=lambda normal:normal._queue.append(update)
                response_fields=dict(verification_performed=False,material_accepted=None,
                    cache_timestamp_written=False,cache_value_touched=False,cache_bound_touched=False,
                    cache_nonempty=None)
                response_fields.update(fields)
                opened['receipt_fields']={81:response_fields}
                result=phase.run()
                self.assertTrue(result.verified_install and result.next_sign_consumed)  # bootstrap scope
                row=phase.diagnostics['refresh_batch']['items'][0]
                self.assertEqual(row['classification'],classification)
                self.assertEqual(row['receipt_serial'],2)
                self.assertTrue(row['completion_verified'])
                self.assertFalse(row['installation_verified'])
                self.assertFalse(row['next_sign_consumed'])
                self.assertEqual(order.count('proof.sign'),1)
                phase.close()

    def test_refresh_new_tail_uses_next_fixed_batch_without_resending(self):
        for append_at in ('step','proof','drain'):
            with self.subTest(append_at=append_at), self.fixture(refresh=True) as (phase,owner,opened,order,pair,item):
                tail=opened['pending'](99,'heartbeat')
                if append_at=='step':
                    opened['after_step']=lambda normal,actual:normal._queue.append(tail) if actual is not item and actual is not tail else None
                elif append_at=='proof':
                    def sign(normal):
                        if owner.signer._request_completion_serial==2:normal._queue.append(tail)
                    opened['on_sign']=sign
                else:
                    def drain(**kw):
                        order.append('drain')
                        if owner.signer._request_completion_serial==2:opened['normal']._queue.append(tail)
                    owner.drain=drain
                phase.run()
                batches=phase.diagnostics['refresh_batches']
                self.assertEqual([batch['count'] for batch in batches],[1,1])
                self.assertEqual([batch['batch_index'] for batch in batches],[1,2])
                self.assertEqual([batch['items'][0]['sdk_sequence'] for batch in batches],
                                 [item.snapshot.sdk_sequence+1,99])
                self.assertEqual(owner.signer._request_completion_serial,3)
                self.assertEqual(opened['normal']._queue,[])
                self.assertTrue(tail.started and tail.completion_attempted)
                self.assertEqual(order.count('owner.open'),1)
                self.assertEqual(order.count('carrier.start'),1)
                phase.close()

    def test_followup_snapshot_still_validates_owner_epoch_and_head(self):
        for problem in ('binding','epoch','head','snapshot'):
            with self.subTest(problem=problem),self.fixture(refresh=True) as (phase,owner,opened,order,pair,item):
                tail=opened['pending'](99)
                opened['after_step']=lambda normal,actual:normal._queue.append(tail) if actual is not item and actual is not tail else None
                record=phase._record
                def observe(event,**fields):
                    if event=='batch_handoff' and fields['batch_index']==1:
                        if problem=='binding':
                            tail.snapshot.validate=lambda actual:(_ for _ in ()).throw(ValueError('MODEL changed binding'))
                        elif problem=='epoch':tail.snapshot._epoch=object()
                    if event=='batch' and fields['status']=='running' and fields['batch_index']==2:
                        if problem=='head':opened['normal']._queue.insert(0,opened['pending'](100))
                        elif problem=='snapshot':tail.snapshot=opened['pending'](101).snapshot
                    record(event,**fields)
                phase._record=observe
                with self.assertRaises((subject.AuthenticatedSessionError,ValueError)):phase.run()
                self.assertEqual(owner.signer._request_completion_serial,2)
                self.assertFalse(tail.started or tail.completion_attempted)
                phase.close()

    def test_followup_keeps_absolute_deadline_and_pending_on_exhaustion(self):
        with self.fixture(refresh=True) as (phase,owner,opened,order,pair,item):
            tail=opened['pending'](99)
            deadline=phase._deadline
            now=[time.monotonic()]
            opened['after_step']=lambda normal,actual:normal._queue.append(tail) if actual is not item else None
            record=phase._record
            def observe(event,**fields):
                record(event,**fields)
                if event=='batch_handoff':now[0]=deadline
            phase._record=observe
            with patch.object(subject.time,'monotonic',side_effect=lambda:now[0]):
                with self.assertRaisesRegex(subject.AuthenticatedSessionError,'FRESH_NORMAL_DEADLINE'):phase.run()
            self.assertEqual(phase._deadline,deadline)
            self.assertEqual(owner.signer._request_completion_serial,2)
            self.assertEqual(opened['normal']._queue,[tail])
            self.assertFalse(tail.started or tail.completion_attempted)
            self.assertEqual(phase.diagnostics['refresh_batch']['remaining_pending'],1)
            phase.close()

    def test_followup_cancellation_stops_without_replaying_completed_items(self):
        with self.fixture(refresh=True) as (phase,owner,opened,order,pair,item):
            tail=opened['pending'](99)
            opened['after_step']=lambda normal,actual:normal._queue.append(tail) if actual is not item and actual is not tail else None
            cancelled=KeyboardInterrupt('MODEL cancelled second batch')
            def step(normal,actual):
                if actual is tail:raise cancelled
            opened['on_step']=step
            with self.assertRaises(KeyboardInterrupt) as raised:phase.run()
            self.assertIs(raised.exception,cancelled)
            self.assertEqual(owner.signer._request_completion_serial,2)
            self.assertEqual(opened['normal']._queue,[tail])
            self.assertTrue(tail.started)
            self.assertFalse(tail.completion_attempted)
            self.assertEqual(phase.diagnostics['refresh_batches'][-1]['status'],'failed')
            with self.assertRaisesRegex(subject.AuthenticatedSessionError,'SINGLE_USE'):phase.run()
            phase.close()

    def test_refresh_checks_original_deadline_before_each_item(self):
        with self.fixture(refresh=True) as (phase,owner,opened,order,pair,item):
            tail=opened['pending'](99)
            opened['on_confirm']=lambda normal:normal._queue.append(tail)
            deadline=phase._deadline
            now=[time.monotonic()]
            record=phase._record
            def observe(event,**fields):
                record(event,**fields)
                if event=='batch_item':now[0]=deadline
            phase._record=observe
            with patch.object(subject.time,'monotonic',side_effect=lambda:now[0]):
                with self.assertRaisesRegex(subject.AuthenticatedSessionError,'FRESH_NORMAL_DEADLINE'):phase.run()
            self.assertEqual(phase._deadline,deadline)
            self.assertEqual(owner.signer._request_completion_serial,2)
            self.assertEqual(opened['normal']._queue,[tail])
            self.assertFalse(tail.started or tail.completion_attempted)
            self.assertEqual(phase.diagnostics['refresh_batch']['status'],'failed')
            phase.close()

    def test_source_refresh_events_use_existing_capture_once(self):
        with self.fixture() as (phase,owner,opened,order,pair,item):
            phase._runtime=owner.signer.runtime
            events=phase._runtime.events
            captured=[]
            def record(label, **fields):
                captured.append((label, fields))
                return {'event_index': len(captured)}
            phase._capture=SimpleNamespace(available=True,record=record)
            phase._bind_refresh_capture(phase._runtime)
            observation=dict(now=123,decision='backoff',claim_acquired=True)
            from qq_nt_replica.primary_response_refresh import _record_refresh_event
            _record_refresh_event(phase._runtime,'response.refresh',observation)
            events.clear()
            phase._record('checkpoint')
            phase._record('checkpoint')
            source=[fields for label,fields in captured if label=='fresh_normal.source_refresh']
            self.assertEqual(len(source),1)
            self.assertIs(source[0]['observation'],observation)
            self.assertEqual(source[0]['event_index'],0)
            import threading
            import trusted_login_capture as capture_api
            with tempfile.TemporaryDirectory() as directory:
                output=Path(os.environ.get('QQ_REFRESH_FOLLOWUP_OUTPUT',directory))
                capture=capture_api.LoginCapture.__new__(capture_api.LoginCapture)
                capture.path=capture.login_root=output
                capture._lock=threading.RLock()
                capture.sequence=0
                capture.closed,capture.available=False,True
                capture.observed,capture.failures,capture.unserialized=[],[],[]
                capture.dto_types,capture.reader_types=set(),set()
                path=output/'source-refresh.events.jsonl'
                phase._capture=capture
                _record_refresh_event(phase._runtime,'response.refresh',observation)
                events.clear()
                with path.open('w',encoding='utf-8') as capture._events:
                    phase._record('checkpoint')
                    phase._record('checkpoint')
                saved=[json.loads(line) for line in path.read_text(encoding='utf-8').splitlines()]
                source=[capture_api.decode_value(row['values'],output) for row in saved
                        if row['label']=='fresh_normal.source_refresh']
                self.assertEqual(len(source),1)
                self.assertEqual(source[0]['observation'],observation)
                self.assertTrue(capture.available)
                self.assertEqual(capture.failures+capture.unserialized,[])

    def test_refresh_snapshot_guards_and_uncertain_completion_refuse_send(self):
        for problem in ('owner','epoch','runtime','started','completion','head','snapshot'):
            with self.subTest(problem=problem), self.fixture() as (phase,owner,opened,order,pair,item):
                first,second=(opened['pending'](n) for n in (81,82))
                opened['on_confirm']=lambda normal:normal._queue.extend((first,second))
                if problem in ('owner','epoch'):
                    def invalid(actual):raise ValueError('MODEL '+problem+' changed')
                    first.snapshot.validate=invalid
                elif problem=='runtime':first.snapshot._runtime=object()
                elif problem=='started':first.started=True
                elif problem=='completion':first.completion_attempted=True
                else:
                    record=phase._record
                    def changed(event,**fields):
                        if event=='batch' and fields['status']=='running':
                            if problem=='head':opened['normal']._queue.reverse()
                            else:first.snapshot=opened['pending'](88).snapshot
                        record(event,**fields)
                    phase._record=changed
                with self.assertRaises((subject.AuthenticatedSessionError,ValueError)):phase.run()
                self.assertEqual(sum(isinstance(row,tuple) and row[0]=='step' for row in order),1)
                self.assertEqual(len(opened['normal']._queue),2)
                self.assertFalse(phase.diagnostics['refresh_batch']['items'][0]['completion_verified'])
                phase.close()

    def test_refresh_receipt_must_bind_current_completed_item(self):
        from dataclasses import replace
        cases=(dict(sequence=700),dict(serial=1),dict(operation_completed=False),dict(pending_consumed=False),
               dict(failure_type='MODELFailure'),dict(observation_failure_type='MODELObservation'))
        for fields in cases:
            with self.subTest(fields=fields), self.fixture(refresh=True) as (phase,owner,opened,order,pair,item):
                def corrupt(normal,actual):
                    if actual is not item:
                        owner.signer._last_request_completion=replace(owner.signer._last_request_completion,**fields)
                opened['after_step']=corrupt
                with self.assertRaisesRegex(subject.AuthenticatedSessionError,'COMPLETION_NOT_VERIFIED'):phase.run()
                self.assertFalse(phase.diagnostics['refresh_batch']['items'][0]['installation_verified'])
                self.assertEqual(order.count('proof.sign'),1)
                phase.close()

    def test_refresh_completion_must_remove_original_item(self):
        with self.fixture(refresh=True) as (phase,owner,opened,order,pair,item):
            def retained(normal,actual):
                if actual is not item:normal._queue.insert(0,actual)
            opened['after_step']=retained
            with self.assertRaisesRegex(subject.AuthenticatedSessionError,'COMPLETION_NOT_VERIFIED'):phase.run()
            self.assertEqual(len(opened['normal']._queue),1)
            self.assertTrue(opened['normal']._queue[0].completion_attempted)
            self.assertEqual(order.count('proof.sign'),1)
            phase.close()

    def test_qimei_carrier_error_uses_exception_capture_and_preserves_metadata(self):
        import threading
        import trusted_login_capture as capture_api
        from qq_nt_replica.primary_windows_qimei_carrier import WinInetFailure
        failure=WinInetFailure('HttpSendRequestA',12029,b'',False)
        failure.send_attempted=failure.remote_send_unknown=True
        failure.close_results=((101,True,None),)
        failure.__cause__=ValueError('synthetic carrier cause')
        failure.add_note('synthetic carrier context')
        metadata=dict(sequence=7,owner=b'synthetic owner',runtime=123,appid=b'synthetic app',
                      exception_type='WinInetFailure')
        payload=dict(metadata,exception=failure)
        phase=object.__new__(subject.FreshNormalSdkSession)
        phase._capture_lock=threading.RLock()
        phase._capture=None
        phase._qimei_provenance('carrier-error',payload)
        self.assertIs(payload['exception'],failure)
        capture_api.CAPTURE_ROOT.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='controlled-qimei-',dir=capture_api.CAPTURE_ROOT) as directory:
            inputs=Path(directory)/'INPUTS.json'
            inputs.write_text('{}',encoding='utf-8')
            capture=capture_api.LoginCapture(capture_api.CAPTURE_ROOT,login_root=ROOT,
                inputs=inputs,parameters=dict(synthetic_controlled_fixture=True))
            phase._capture=capture
            try:phase._qimei_provenance('carrier-error',payload)
            finally:capture.close()
            events=[json.loads(line) for line in (capture.path/'events.jsonl').read_text().splitlines()]
            self.assertEqual([row['label'] for row in events],['fresh_normal.qimei_exception','fresh_normal.qimei'])
            tree=capture_api.decode_value(events[0]['values'],capture.path)['exception']
            original=capture_api.decode_value(events[1]['values'],capture.path)
            self.assertEqual((tree['phase'],tree['error']),('HttpSendRequestA',12029))
            self.assertEqual(tree['close_results'],failure.close_results)
            self.assertTrue(tree['send_attempted'] and tree['remote_send_unknown'])
            self.assertFalse(tree['send_return_success'])
            self.assertIn('synthetic carrier context',tree['traceback'])
            self.assertEqual(tree['cause']['args'],('synthetic carrier cause',))
            self.assertEqual(original,dict(event_name='carrier-error',payload=metadata))
            self.assertIs(payload['exception'],failure)
            manifest=json.loads((capture.path/'manifest.json').read_text())
            self.assertEqual(manifest['unserialized'],[])
            self.assertEqual(manifest['capture_failures'],[])
            self.assertTrue(manifest['available'])
        phase._capture=SimpleNamespace(available=False,exception=Mock(),record=Mock())
        with self.assertRaisesRegex(subject.AuthenticatedSessionError,'^FRESH_NORMAL_CAPTURE_UNAVAILABLE$'):
            phase._qimei_provenance('carrier-error',payload)
        phase._capture.exception.assert_called_once_with('fresh_normal.qimei_exception',failure)
        phase._capture.record.assert_called_once_with('fresh_normal.qimei',event_name='carrier-error',payload=metadata)

    def test_refresh_item_metadata_is_private_and_capture_failure_keeps_original(self):
        with self.fixture(refresh=True) as (phase,owner,opened,order,pair,item):
            rows=[]
            phase._capture=SimpleNamespace(available=True,record=lambda event,**fields:rows.append((event,fields)))
            opened['on_step']=lambda normal,actual:setattr(actual,'wire_sequence',7291697)
            phase.run()
            row=next(fields for event,fields in rows if event=='fresh_normal.batch_item')
            self.assertEqual((row['phase'],row['count'],row['sdk_sequence']),('refresh',1,item.snapshot.sdk_sequence+1))
            self.assertEqual(row['wire_sequence'],7291697)
            self.assertNotEqual(row['wire_sequence'],row['sdk_sequence'])
            self.assertEqual(phase.diagnostics['refresh_batch']['items'][0]['wire_sequence'],row['wire_sequence'])
            self.assertTrue(row['binding_validated'] and row['completion_verified'])
            self.assertFalse(any('identity' in name or name in ('body','key','owner','runtime','epoch') for name in row))
            phase.close()
        with self.fixture(refresh=True) as (phase,owner,opened,order,pair,item):
            original=RuntimeError('MODEL refresh completion uncertain')
            capture_error=RuntimeError('MODEL batch capture failed')
            def step(normal,actual):
                if actual is not item:raise original
            def record(event,**fields):
                if event=='fresh_normal.batch_item':
                    self.assertIsNone(fields['wire_sequence'])
                if event=='fresh_normal.batch_item' or event=='fresh_normal.batch' and fields['status']=='failed':
                    raise capture_error
            opened['on_step']=step
            phase._capture=SimpleNamespace(available=True,record=record)
            with self.assertRaises(RuntimeError) as caught:phase.run()
            self.assertIs(caught.exception,original)
            self.assertIs(original.fresh_normal_capture_failure,capture_error)
            self.assertEqual(len(opened['normal']._queue),1)
            phase.close()

    def test_refresh_rejected_response_and_partial_update_remain_failures(self):
        for fields in (dict(transport_success=False),dict(decryption_authenticated=False),
                       dict(business_success=False),dict(material_accepted=False),
                       dict(business_parsed=False),dict(cache_bound_touched=False)):
            with self.subTest(fields=fields), self.fixture(a2=False,mode1=False,refresh=True) as (phase,owner,opened,order,pair,item):
                opened['receipt_fields']={item.snapshot.sdk_sequence+1:fields}
                with self.assertRaisesRegex(subject.AuthenticatedSessionError,'REFRESH_(RESPONSE_REJECTED|INSTALL_NOT_VERIFIED)'):
                    phase.run()
                self.assertEqual(order.count('proof.sign'),1)
                batch=phase.diagnostics['refresh_batch']
                self.assertEqual(batch['status'],'failed')
                self.assertTrue(batch['items'][0]['completion_verified'])
                self.assertFalse(batch['items'][0]['next_sign_consumed'])
                if fields==dict(cache_bound_touched=False):
                    self.assertEqual(batch['items'][0]['classification'],'cache_update_unverified')
                phase.close()

    def test_fresh_qimei_root_and_request_budget_do_not_fallback(self):
        with self.fixture() as (phase,owner,opened,order,pair,item):
            qroot=Path(phase._paths[3])/'qimei'
            qroot.mkdir(parents=True)
            with self.assertRaisesRegex(subject.AuthenticatedSessionError,'QIMEI_NEW_ABSOLUTE_ROOT'):
                phase.run()
            self.assertNotIn('owner.open',order)
            phase.close()
        with self.fixture() as (phase,owner,opened,order,pair,item):
            for _ in range(8): phase._qimei_provenance('carrier-call',{})
            with self.assertRaisesRegex(subject.AuthenticatedSessionError,'QIMEI_REQUEST_BUDGET'):
                phase._qimei_provenance('carrier-call',{})
            self.assertEqual(phase._qimei_calls,8)
            phase.close()

    def test_entry_requires_qimei_worker_and_connection_index_together(self):
        for worker,index in ((Path('MODEL'),None),(None,1),(Path('MODEL'),-1)):
            options=SimpleNamespace(timeout=60,sdk_timeout=60,qimei_worker_bridge=worker,connection_index=index)
            with self.assertRaisesRegex(entry.EntryError,'AUTH_FRESH_NORMAL_EXPLICIT_INPUTS'):
                entry.run(options,Mock())

    def test_admission_failure_constructs_no_owner(self):
        with (patch.object(subject,'packet_inputs',side_effect=ValueError('MODEL invalid material')),
              patch('qq_nt_replica.primary_windows_signer.open_windows_signer') as owner):
            with self.assertRaises(ValueError):
                subject.FreshNormalSdkSession(object(),object(),bridge_path='',worker_bridge_path='',qimei_worker_bridge_path='',storage_root='',
                    loader_profile='',connector=lambda **kw:None,deadline=time.monotonic()+60,connection_index=0)
            owner.assert_not_called()


class ResidentComposition(unittest.TestCase):
    """Real C lifecycle and L exchange; synthetic login, cores, socket and SDK work."""
    LOGIN = Path('G:/Hackergame/.codex-workflow/reports/pmhq-analysis-20261010/replica-primary-sign-core-20261019/main96-independent-qr-resident-login-20261119')

    @contextmanager
    def composition(self, *, exchanges=9, inflight=False, login_error=None,
                    login_close_error=None, sdk_error=None, sdk_close_error=None, raw_close_error=None,
                    sdk_timeout=60, policy_type=None, sdk_exit_error=None, sdk_core_error=None,
                    use_session_uid=False, online_observed=True):
        from contextlib import ExitStack
        from types import ModuleType
        order=[]; state=dict(order=order,raw=None,cores=[],kwargs=None,notices=[],records=[])
        material,profile=SimpleNamespace(uid='MODEL-live-uid'),object()
        def module(name,**values):
            value=ModuleType(name);value.__dict__.update(values);return value
        class QrError(RuntimeError):
            code='QR_SSO_CORRELATION'
        class ResidentError(RuntimeError):pass
        class Policy:
            def __init__(self,deadline):self.deadline=deadline;self.clock=time.monotonic
            def operation(self,name,timeout,call):
                state.setdefault('operations',[]).append((self,name,timeout))
                return call()
        if policy_type is not None:
            Policy=policy_type
        state['policy_type']=Policy
        def heartbeat(frame,*,sequence):
            if frame!=b'heartbeat':raise QrError()
            state['heartbeat_seen']=True
        class Wire:
            def __init__(self,**kwargs):
                self._buffer=bytearray(b'retained');self._heartbeat_pending=True;self._heartbeat_sequence=1
                self._status=dict(closed=False,close_attempted=False,close_unknown=False)
                self.responses=[b'heartbeat',b'\0\0\0\x08REPL',b'\0\0\0\x08REPL']
                self.sent=[];self.close_calls=0
            def connect(self,**kwargs):order.append('connect')
            def startup(self,*args,**kwargs):order.append('startup')
            def _send(self,frame,deadline,stage):self.sent.append((frame,deadline));order.append('send')
            def _receive(self,deadline,stage):return self.responses.pop(0)
            def close(self):
                self.close_calls+=1;self._status['close_attempted']=True;order.append('raw.close')
                if raw_close_error is not None:
                    self._status['close_unknown']=True;raise raw_close_error
                self._status['closed']=True
            def status(self):return dict(self._status)
        class Guard:
            def begin_startup(self):order.append('guard.begin')
            def stop(self):order.append('guard.stop')
            def audit(self,event,args):raise PermissionError('MODEL_NEW_NETWORK_DENIED')
            def resolve(self,*args):raise AssertionError('MODEL_DNS_FORBIDDEN')
            def socket(self,*args):raise AssertionError('MODEL_SOCKET_FORBIDDEN')
        class Owner:
            def confirm_uin(self,*args):raise AssertionError('MODEL_CONFIRM_NOT_EXPECTED')
            def close(self):
                order.append('login.owner.close')
                if login_close_error is not None:raise login_close_error
        owner=Owner()
        signer=SimpleNamespace(close_observer=lambda:order.append('login.observer.close'))
        class Core:
            def __init__(self,name):self.name=name;self.active=False;self.binding={};state['cores'].append(self)
            def activate(self):
                core=self
                class Activation:
                    def __enter__(activation):
                        if any(n=='qq_nt_replica' or n.startswith('qq_nt_replica.') for n in sys.modules):
                            raise AssertionError('MODEL_CORE_NAMESPACE_OVERLAP')
                        order.append(core.name+'.activate');core.active=True
                        activation.patch=patch.dict(sys.modules,login_modules if core.name=='login' else sdk_modules)
                        activation.patch.start();core.activation=activation;return core
                    def __exit__(activation,*exc):
                        if core.active:
                            if core.name=='sdk' and sdk_exit_error is not None and not state.get('sdk_exit_failed'):
                                state['sdk_exit_failed']=True
                                raise sdk_exit_error
                            order.append(core.name+'.exit');activation.patch.stop();core.active=False
                return Activation()
            def close(self):
                if self.active:raise AssertionError('MODEL_CORE_CLOSED_ACTIVE')
                if self.name=='sdk' and sdk_core_error is not None:raise sdk_core_error
                order.append(self.name+'.core.close')
        class Sdk:
            diagnostic_stage='sdk_refresh'
            def __init__(self,m,p,**kwargs):
                if m is not material or p is not profile:raise AssertionError('MODEL_DTO_IDENTITY')
                state['kwargs']=kwargs;self.carrier=kwargs['carrier']
                if kwargs['connector'] is not None:raise AssertionError('MODEL_NEW_CONNECTOR')
            def run(self):
                order.append('sdk.run');self.carrier.start()
                if sdk_error is not None:raise sdk_error
                for _ in range(2):self.carrier.exchange(b'\0\0\0\x08SDK!')
                return SimpleNamespace(profile='MODEL resident',verified_install=True,next_sign_consumed=True)
            def close(self):
                order.append('sdk.close');self.carrier.close()
                if sdk_close_error is not None:raise sdk_close_error
        login_modules={'qq_nt_replica':module('qq_nt_replica'),
            'qq_nt_replica.primary_windows_signer':module('login.signer',open_windows_signer=lambda **kw:owner),
            'qq_nt_replica.primary_windows_ownimage':module('login.image',OwnImageModuleSpec=SimpleNamespace(for_loader_profile=lambda _:object())),
            'qq_nt_replica.primary_signature_result':module('login.result',PrimarySignatureResult=type('SyntheticResult',(),{}))}
        sdk_modules={'qq_nt_replica':module('qq_nt_replica'),
            'qq_nt_replica.primary_authenticated_sdk_session':module('sdk.session',AuthenticatedSdkSession=Sdk,FreshNormalSdkSession=Sdk)}
        login_core=Core('login')
        adapter=SimpleNamespace(load_core=lambda:login_core,
            FreshIdentity=SimpleNamespace(create=lambda:SimpleNamespace(guid=bytes(16))),
            plan_factory=lambda *a,**kw:SimpleNamespace(options={},queue=object()))
        Q=SimpleNamespace(QrDevice=lambda *a:object(),EcdhKeys=SimpleNamespace(from_private_scalar=lambda _:object()),
                          QrError=QrError,decode_startup_heartbeat=heartbeat)
        G=SimpleNamespace(LoginContinuation=type('Continuation',(),{}))
        W=SimpleNamespace(FiniteTcpTransport=Wire)
        def resident_session(*args,transport,on_authenticated,notify,policy,**kwargs):
            state['session_policy']=policy
            transport.connect(deadline=policy.deadline);transport.startup()
            raw=getattr(transport,'raw',transport);state['raw']=raw;raw.exchanges=exchanges;raw.inflight=inflight
            try:
                on_authenticated(material,profile)
                if login_error is not None:raise login_error
            finally:
                transport.close();notify('STATUS','ONLINE_OBSERVED_CONNECTION_CLOSED')
            return dict(online_observed=online_observed,online=False,state='ONLINE_OBSERVED_CONNECTION_CLOSED',connection_closed=True)
        @contextmanager
        def diagnostics(*args):yield
        def observed_signer(*args,**kwargs):
            state['signer_policy']=args[-1]
            return signer
        capture=SimpleNamespace(dto_types=set(),record=lambda label,**values:state['records'].append((label,values)),
            configure=lambda *a:None,effective_parser=lambda *a:None,exception=lambda *a:None)
        G.LoginContinuation.accept_ticket_exchange=lambda:None
        with ExitStack() as stack:
            # Model a fresh entry process; restore the test runner's imports afterward.
            stack.enter_context(patch.dict(sys.modules))
            for name in tuple(sys.modules):
                if name=='qq_nt_replica' or name.startswith('qq_nt_replica.'):sys.modules.pop(name)
            stack.enter_context(patch.dict(sys.modules,{'resident':module('resident',ResidentError=ResidentError,Policy=Policy)}))
            envelope=runpy.run_path(str(self.LOGIN/'envelope.py'))
            stack.enter_context(patch.dict(sys.modules,{
                'envelope':module('envelope',Envelope=envelope['Envelope'],resident_transport=envelope['resident_transport']),
                'mode1_binding':module('mode1_binding',checked=lambda pin:None,compose_mode1=lambda core:None),
                'https_once':module('https_once',GetFaceOnce=lambda *a:object()),
                'network_guard':module('network_guard',NetworkGuard=Guard),
                'resident_core_composition':module('resident_core_composition',run_session=resident_session,login_diagnostics=diagnostics),
                'public_events':module('public_events',exception_origin=lambda *a:None),
                'core_result_r10':module('core_result_r10',CoreObservedSigner=observed_signer),
                'signature_core':module('signature_core',__file__=str(ROOT/'signature_core.py'),load_core=lambda:Core('sdk'))}))
            stack.enter_context(patch.object(entry,'_checked_inputs',return_value={}))
            stack.enter_context(patch.object(entry,'_load_login_components',return_value=(Q,object(),G,W,adapter)))
            stack.enter_context(patch.object(entry,'_remember_glue_failure'))
            stack.enter_context(patch.object(entry,'_RETAINED',[]))
            stack.enter_context(patch.object(sys,'addaudithook'))
            stack.enter_context(patch.object(entry.secrets,'randbelow',return_value=1))
            state['new_connection']=stack.enter_context(patch.object(entry._NetworkDomain,'connect_sdk',side_effect=AssertionError('MODEL_NEW_CONNECTION')))
            temp=Path(stack.enter_context(tempfile.TemporaryDirectory()))
            options=SimpleNamespace(timeout=600,sdk_timeout=sdk_timeout,qimei_worker_bridge=Path('q'),connection_index=1,
                use_login_session_uid=use_session_uid,
                login_root=self.LOGIN,inputs=temp/'inputs.json',storage_root=temp/'storage',bridge=Path('b'),
                worker_bridge=Path('w'),loader_profile='MODEL')
            state['call']=lambda **kw:entry.run(options,lambda *a:state['notices'].append(a),local_capture=capture,**kw)
            state['login_call']=lambda:entry._login_phase(options,entry._NetworkDomain(time.monotonic()+600),
                lambda *a:None,time.sleep,local_capture=capture)
            try:yield state
            finally:
                for core in reversed(state['cores']):
                    if core.active:core.activation.__exit__(None,None,None)

    def test_resident_login_shares_policy_and_changes_only_sign_budget(self):
        with self.composition() as state:
            state['call']()
            policy=state['signer_policy']
            self.assertIs(policy,state['session_policy'])
            self.assertIsInstance(policy,state['policy_type'])
            self.assertIsNot(type(policy),state['policy_type'])
            returned=object();callback=Mock(return_value=returned)
            self.assertIs(policy.operation('SIGN',45,callback),returned)
            callback.assert_called_once_with()
            self.assertEqual(state['operations'][-1][1:],('SIGN',120))
            policy.operation('FACTORY',180,lambda:None)
            self.assertEqual(state['operations'][-1][1:],('FACTORY',180))
            policy.operation('OTHER',7,lambda:None)
            self.assertEqual(state['operations'][-1][1:],('OTHER',7))

    def test_legacy_login_keeps_original_policy_and_sign_budget(self):
        with self.composition() as state:
            state['login_call']()
            policy=state['signer_policy']
            self.assertIs(policy,state['session_policy'])
            self.assertIs(type(policy),state['policy_type'])
            returned=object();callback=Mock(return_value=returned)
            self.assertIs(policy.operation('SIGN',45,callback),returned)
            callback.assert_called_once_with()
            self.assertEqual(state['operations'][-1][1:],('SIGN',45))

    def test_explicit_480_second_budget_enters_resident_run(self):
        with self.composition(sdk_timeout=480) as state,patch.object(entry.time,'monotonic',return_value=100):
            result=state['call']()
            self.assertTrue(result.verified_install)
            self.assertIn('sdk.run',state['order'])
            self.assertEqual(state['kwargs']['deadline'],580)
            self.assertEqual(state['raw'].sent,[(b'\0\0\0\x08SDK!',580)]*2)
            self.assertEqual(state['raw'].close_calls,1)
            state['new_connection'].assert_not_called()

    def test_sdk_budget_above_600_is_rejected_before_network(self):
        with self.composition(sdk_timeout=601) as state,patch.object(entry,'_NetworkDomain') as network:
            with self.assertRaisesRegex(entry.EntryError,'AUTH_TIMEOUT_RANGE'):
                state['call']()
            network.assert_not_called()
            entry._checked_inputs.assert_not_called()
            self.assertIsNone(state['raw'])
            self.assertEqual(state['order'],[])
            state['new_connection'].assert_not_called()

    def test_same_connection_after_login_cleanup_and_real_exchange_state(self):
        with self.composition() as state:
            result=state['call']()
            self.assertTrue(result.verified_install)
            self.assertEqual([label for label,values in state['records'] if label.startswith('entry.')],
                ['entry.phase.close.begin','entry.phase.close.end','entry.activation.exit.begin','entry.activation.exit.end',
                 'entry.core.close.begin','entry.core.close.end','entry.resident.finish.begin','entry.resident.finish.end'])
            raw=state['raw'];order=state['order'];kwargs=state['kwargs']
            self.assertEqual(raw.exchanges,11)
            self.assertTrue(state['heartbeat_seen'])
            self.assertFalse(raw._heartbeat_pending)
            self.assertEqual(raw._buffer,bytearray(b'retained'))
            self.assertEqual(raw.sent,[(b'\0\0\0\x08SDK!',kwargs['deadline'])]*2)
            self.assertEqual(order.count('connect'),1);self.assertEqual(order.count('startup'),1)
            self.assertEqual(raw.close_calls,1);state['new_connection'].assert_not_called()
            for first,second in zip(('login.observer.close','login.owner.close','login.exit','login.core.close',
                                    'sdk.activate','sdk.run','sdk.close','sdk.exit','sdk.core.close','raw.close'),
                                   ('login.owner.close','login.exit','login.core.close','sdk.activate','sdk.run',
                                    'sdk.close','sdk.exit','sdk.core.close','raw.close','guard.stop')):
                self.assertLess(order.index(first),order.index(second))
            self.assertEqual(state['notices'],[('STATUS','ONLINE_OBSERVED_TRANSPORT_RETAINED')])
            handoff=next(v for k,v in state['records'] if k=='normal.resident_login_handoff')
            self.assertFalse(handoff['result']['connection_closed'])
            self.assertFalse(handoff['result']['online'])
            self.assertTrue(handoff['result']['transport_borrow_released'])
            final=next(v for k,v in state['records'] if k=='normal.resident_transport_final')
            self.assertTrue(final['status']['closed'])

    def test_original_budget_and_inflight_failure_never_connect_elsewhere(self):
        for exchanges,inflight in ((11,False),(9,True)):
            with self.subTest(exchanges=exchanges,inflight=inflight),self.composition(exchanges=exchanges,inflight=inflight) as state:
                with self.assertRaisesRegex(RuntimeError,'TRANSPORT_CAP_OR_INFLIGHT'):state['call']()
                self.assertEqual(state['raw'].exchanges,exchanges)
                self.assertEqual(state['raw'].sent,[])
                self.assertEqual(state['raw'].close_calls,1)
                state['new_connection'].assert_not_called()

    def test_login_and_cleanup_failure_preserve_both_and_prevent_sdk(self):
        original=RuntimeError('MODEL login failed');cleanup=RuntimeError('MODEL login owner close failed')
        with self.composition(login_error=original,login_close_error=cleanup) as state:
            with self.assertRaises(BaseExceptionGroup) as caught:state['call']()
            self.assertEqual(caught.exception.exceptions,(original,cleanup))
            self.assertNotIn('sdk.activate',state['order'])
            self.assertNotIn('login.core.close',state['order'])
            self.assertEqual(state['raw'].close_calls,1)
            self.assertEqual(state['order'][-1],'guard.stop')

    def test_sdk_and_cleanup_failures_retain_physical_close_unknown(self):
        original=RuntimeError('MODEL sdk failed');cleanup=RuntimeError('MODEL sdk close failed')
        physical=RuntimeError('MODEL physical close failed')
        with self.composition(sdk_error=original,sdk_close_error=cleanup,raw_close_error=physical) as state:
            with self.assertRaises(BaseExceptionGroup) as caught:state['call']()
            self.assertIs(caught.exception.exceptions[0],original)
            self.assertEqual(caught.exception.exceptions[1].exceptions,(cleanup,physical))
            self.assertEqual([label for label,values in state['records'] if label.startswith('entry.')],
                ['entry.phase.close.begin','entry.phase.close.error','entry.resident.finish.begin','entry.resident.finish.error'])
            self.assertNotIn('sdk.core.close',state['order'])
            self.assertEqual(state['raw'].close_calls,1)
            final=next(v for k,v in state['records'] if k=='normal.resident_transport_final')
            self.assertFalse(final['status']['closed']);self.assertTrue(final['status']['close_unknown'])
            self.assertEqual(state['order'][-1],'guard.stop')

    def test_activation_and_core_close_error_checkpoints_preserve_exception(self):
        for stage,option in (('activation.exit','sdk_exit_error'),('core.close','sdk_core_error')):
            original=RuntimeError('MODEL '+stage)
            with self.subTest(stage=stage),self.composition(**{option:original}) as state:
                with self.assertRaises(RuntimeError) as caught:state['call']()
                self.assertIs(caught.exception,original)
                labels=[label for label,values in state['records'] if label.startswith('entry.')]
                self.assertIn('entry.'+stage+'.begin',labels)
                self.assertIn('entry.'+stage+'.error',labels)
                self.assertNotIn('entry.'+stage+'.end',labels)
                self.assertEqual(labels[-2:],['entry.resident.finish.begin','entry.resident.finish.end'])
                self.assertEqual(state['raw'].close_calls,1)

    def test_fixed_deadline_binding_thread_and_borrow_release(self):
        raw=SimpleNamespace(status=lambda:dict(closed=False,close_attempted=False),exchange=Mock(return_value=b'reply'),close=Mock())
        network=SimpleNamespace(deadline=300,close_login=Mock())
        carrier=entry._ResidentSdkCarrier(network,None);view=carrier.attach(raw)
        material,profile=object(),object();carrier.accept(material,profile);view.close();carrier.login_complete()
        with self.assertRaises(entry.EntryError):carrier.bind(object(),profile,200)
        carrier.bind(material,profile,200)
        with patch.object(entry.time,'monotonic',return_value=100):
            with patch.object(entry.threading,'get_ident',return_value=-1),self.assertRaises(entry.EntryError):
                carrier.start()
            carrier.start();carrier.exchange(b'\0\0\0\x04')
        with patch.object(entry.time,'monotonic',return_value=201),self.assertRaises(entry.EntryError):
            carrier.exchange(b'\0\0\0\x04')
        raw.exchange.assert_called_once_with(b'\0\0\0\x04',deadline=200)
        carrier.close();raw.close.assert_not_called();carrier.finish();carrier.finish();raw.close.assert_called_once_with()
        network.close_login.assert_called_once_with()

        domain=entry._NetworkDomain(time.monotonic()+30)
        guard=Mock();guard.audit.side_effect=PermissionError('MODEL_RESIDENT_NEW_NETWORK_DENIED')
        domain.login,domain.stage=guard,'resident_sdk'
        for event in ('socket.getaddrinfo','socket.__new__','socket.connect'):
            with self.assertRaisesRegex(PermissionError,'MODEL_RESIDENT_NEW_NETWORK_DENIED'):
                domain.audit(event,())
        self.assertEqual(guard.audit.call_count,3)
        guard.stop.assert_not_called()
        domain.close_login();guard.stop.assert_called_once_with()

    def test_custom_fresh_factory_cannot_fall_back_to_new_connection(self):
        def unsupported(material,profile,*,connector):raise AssertionError('unreachable')
        with self.composition() as state:
            with self.assertRaises(TypeError):state['call'](own_bootstrap_factory=unsupported)
            state['new_connection'].assert_not_called()
            self.assertEqual(state['raw'].close_calls,1)
