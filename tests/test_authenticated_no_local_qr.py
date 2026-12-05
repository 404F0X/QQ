"""Real main orchestration with business/capture ports; no QQ Native or network."""
from contextlib import contextmanager, nullcontext
import base64
import builtins
import importlib.util
import io
from pathlib import Path
import sys
import tempfile
from types import ModuleType, SimpleNamespace as NS
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('authenticated_no_local_qr_entry',ROOT/'run_authenticated_sdk_session.py')
entry=importlib.util.module_from_spec(spec);spec.loader.exec_module(entry)
PNG=b'\x89PNG\r\n\x1a\nMODEL-original-QR-bytes'


class NoLocalQr(unittest.TestCase):
    @contextmanager
    def fixture(self, *, gui=False, failure=None, png_save_error=False):
        from contextlib import ExitStack
        with tempfile.TemporaryDirectory() as directory,ExitStack() as stack:
            path=Path(directory);order=[];state=dict(order=order,records=[],exceptions=[],timing_events=[],tk_imports=[])
            class Capture:
                available=True
                def __init__(self,*args,**kwargs):
                    self.path=path;self.log_path=path/'private-output.log';state['capture']=self
                    if png_save_error:(path/'qr.png').write_bytes(b'previous-file')
                def record(self,label,**values):state['records'].append((label,values))
                def exception(self,label,error):state['exceptions'].append((label,error))
                def close(self):order.append('capture.close')
            class Timing:
                available=True
                def __init__(self,*args):order.append('timing.open')
                def __call__(self,label,*args):state['timing_events'].append(label)
                def close(self):order.append('timing.close')
            @contextmanager
            def stacks(capture):
                order.append('stack.enter')
                try:yield
                finally:order.append('stack.exit')
            class Window:
                def title(self,*args):pass
                def protocol(self,*args):order.append('window.protocol')
                def update(self):order.append('window.update')
                def update_idletasks(self):pass
                def deiconify(self):pass
                def winfo_screenwidth(self):return 800
                def winfo_screenheight(self):return 600
                def winfo_reqwidth(self):return 150
                def winfo_reqheight(self):return 150
                def geometry(self,*args):pass
                def lift(self):pass
                def attributes(self,*args):pass
                def after(self,*args):order.append('window.after');return 7
                def after_cancel(self,*args):order.append('window.after_cancel')
                def bell(self):order.append('window.bell')
                def destroy(self):order.append('window.destroy')
            class Label:
                def __init__(self,*args,**kwargs):pass
                def pack(self):pass
                def configure(self,**kwargs):pass
            fake_tk=ModuleType('tkinter')
            def window():order.append('window.create');return Window()
            def photo(**kwargs):state['photo']=kwargs;return object()
            fake_tk.Tk=window;fake_tk.Label=Label;fake_tk.PhotoImage=photo;fake_tk.TclError=RuntimeError
            real_import=builtins.__import__
            def imports(name,*args,**kwargs):
                if name=='tkinter' or name.startswith('tkinter.') or name=='_tkinter':
                    state['tk_imports'].append(name)
                    if not gui:raise AssertionError('headless main imported '+name)
                return real_import(name,*args,**kwargs)
            capture_module=ModuleType('trusted_login_capture');capture_module.LoginCapture=Capture
            stack.enter_context(patch.dict(sys.modules,{'trusted_login_capture':capture_module,'tkinter':fake_tk}))
            stack.enter_context(patch('builtins.__import__',side_effect=imports))
            stack.enter_context(patch.object(entry,'_checked_inputs',return_value={}))
            stack.enter_context(patch.object(entry,'_python_stack_log',side_effect=stacks))
            stack.enter_context(patch.object(entry,'_private_output',side_effect=lambda path:nullcontext()))
            stack.enter_context(patch.object(entry,'_QrTiming',Timing))
            stack.enter_context(patch.object(entry,'_FAILURE',None))
            sleep=stack.enter_context(patch.object(entry.time,'sleep'))
            def business(options,notify,pause,**kwargs):
                order.append('business.enter');state['options']=options
                self.assertEqual(order[-2],'stack.enter')
                self.assertIs(kwargs['local_capture'],state['capture'])
                if not gui:self.assertNotIn('window.create',order)
                notify('QR',PNG)
                notify('STATUS','PHONE_CONFIRMED')
                pause(2.)
                if failure:raise failure
                order.append('business.return')
                return NS(profile='MODEL',verified_install=True,next_sign_consumed=True)
            run=stack.enter_context(patch.object(entry,'run',side_effect=business))
            out,err=io.StringIO(),io.StringIO()
            stack.enter_context(patch.object(sys,'stdout',out));stack.enter_context(patch.object(sys,'stderr',err))
            argv=['--run','--inputs',str(path/'inputs.json'),'--login-root',str(path),
                '--bridge','MODEL-b','--worker-bridge','MODEL-w','--storage-root',str(path/'runtime'),
                '--loader-profile','MODEL','--trusted-capture-root',str(path),
                '--qr-timing-events',str(path/'timing.jsonl')]
            if not gui:argv.append('--no-local-qr-window')
            state.update(path=path,invoke=lambda:entry.main(argv),out=out,err=err,run=run,sleep=sleep)
            yield state

    def assert_cleanup(self,state):
        self.assertEqual(state['order'].count('capture.close'),2)
        self.assertEqual(state['order'].count('timing.close'),1)
        self.assertEqual(state['order'][-1],'stack.exit')
        self.assertLess(state['order'].index('capture.close'),state['order'].index('timing.close'))
        self.assertNotIn('qr.paint.return',state['timing_events'])
        self.assertEqual(state['tk_imports'],[])
        self.assertFalse(any(name.startswith('window.') for name in state['order']))

    def test_real_main_headless_saves_exact_png_and_exposes_readable_capture_path(self):
        with self.fixture() as s:
            self.assertEqual(s['invoke'](),0);self.assert_cleanup(s)
            self.assertEqual((s['path']/'qr.png').read_bytes(),PNG)
            label,fields=s['records'][0]
            self.assertEqual(label,'normal.qr_saved')
            self.assertEqual(Path(fields['png_path']).read_bytes(),PNG)
            self.assertIn(('normal.status',{'status':'PHONE_CONFIRMED'}),s['records'])
            s['sleep'].assert_called_once_with(.1)
            self.assertNotIn('MODEL-original-QR-bytes',s['out'].getvalue()+s['err'].getvalue())
            self.assertIn('capture_directory',s['out'].getvalue())

    def test_business_error_preserves_exception_and_all_existing_cleanup(self):
        failure=RuntimeError('MODEL-private-business-error')
        with self.fixture(failure=failure) as s:
            self.assertEqual(s['invoke'](),1);self.assert_cleanup(s)
            self.assertIs(s['exceptions'][0][1],failure)
            self.assertEqual((s['path']/'qr.png').read_bytes(),PNG)
            self.assertIn('AUTHENTICATED_SDK_SESSION_NOT_COMPLETED',s['err'].getvalue())
            self.assertNotIn(str(failure),s['err'].getvalue())

    def test_png_save_error_is_failure_and_does_not_overwrite_or_claim_saved(self):
        with self.fixture(png_save_error=True) as s:
            self.assertEqual(s['invoke'](),1);self.assert_cleanup(s)
            self.assertIsInstance(s['exceptions'][0][1],OSError)
            self.assertEqual((s['path']/'qr.png').read_bytes(),b'previous-file')
            self.assertFalse(any(label=='normal.qr_saved' for label,_ in s['records']))
            self.assertNotIn('business.return',s['order']);s['sleep'].assert_not_called()

    def test_default_gui_keeps_photo_attention_pump_and_window_cleanup(self):
        with self.fixture(gui=True) as s:
            self.assertEqual(s['invoke'](),0)
            self.assertEqual(s['tk_imports'],['tkinter'])
            self.assertEqual(s['photo']['data'],base64.b64encode(PNG))
            self.assertEqual(s['order'].count('window.create'),1)
            self.assertEqual(s['order'].count('window.after'),1)
            self.assertEqual(s['order'].count('window.destroy'),1)
            self.assertIn('qr.paint.return',s['timing_events'])
            self.assertEqual(s['order'][-1],'stack.exit')
            self.assertFalse((s['path']/'qr.png').exists())
            s['sleep'].assert_called_once_with(.1)


if __name__=='__main__':unittest.main()
