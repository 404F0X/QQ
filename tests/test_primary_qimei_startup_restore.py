import tempfile,threading,unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import patch
from qq_nt_replica.primary_windows_qimei_module_io import WindowsQimeiModuleIO
from qq_nt_replica.primary_qimei_cache import QimeiCacheCodec,QimeiCacheConstants
from qq_nt_replica.primary_qimei_context import QimeiContextProducer,ContextObservations
from qq_nt_replica.primary_qimei_records import StartupState,RecordObservations

class Restore(unittest.TestCase):
    def fixture(self,root,observer=None):
        io=object.__new__(WindowsQimeiModuleIO);epoch=object()
        codec=object.__new__(QimeiCacheCodec);codec.constants=QimeiCacheConstants(b'MDL!',bytes(4))
        io.factory=NS(root=root.resolve(),runtime=object(),epoch=epoch,current_epoch=lambda r:epoch,permit=lambda r,e:True,
            provenance_observer=observer,cache_codec=codec,context_producer=QimeiContextProducer(initialized=True,context=b''))
        io.startup=StartupState.cold();io.context_observations=ContextObservations({})
        io.thread=threading.get_native_id();io.closed=False;io.appid=b'model'
        return io
    def start(self,io):
        obs=RecordObservations({('base-path',):b'logical'})
        return io.startup.start(obs,selector=lambda:b'123456',reader=lambda s:io.read_startup(s,obs),observe=io.cold_observe)
    def write(self,io,name,plain):
        p=Path(io.factory.root)/name;p.mkdir();(p/'QimeiMain.cache').write_bytes(io.factory.cache_codec.encode_payload(plain,context=b'').value)
    def test_missing_and_matching_and_mismatch(self):
        for case in ('missing','matching','mismatch'):
            with tempfile.TemporaryDirectory() as root:
                seen=[];io=self.fixture(Path(root),lambda e,p:seen.append((e,p)))
                if case!='missing':
                    selected=b'313233343536' if case=='matching' else b'616263646566'
                    self.write(io,'identity1',b'{"0":"'+selected+b'","1":"aux"}')
                    self.write(io,'main',b'x'*16+b'q'*36+b'\0')
                self.assertEqual(self.start(io),case!='mismatch');self.assertEqual(io.startup.once,1)
                self.assertEqual(io.startup.main.get(1),b'q'*36+b'\0' if case=='matching' else b'')
                reads=[p['store'] for e,p in seen if e=='startup-read']
                self.assertEqual(reads,['identity1'] if case=='mismatch' else ['identity1','main'])
    def test_corrupt_default_none_and_io_error_primary(self):
        with tempfile.TemporaryDirectory() as root:
            io=self.fixture(Path(root));p=Path(root)/'identity1';p.mkdir();(p/'QimeiMain.cache').write_bytes(b'bad')
            self.assertTrue(self.start(io));self.assertEqual(io.startup.once,1)
        with tempfile.TemporaryDirectory() as root:
            io=self.fixture(Path(root));failure=PermissionError('denied')
            def sink(e,p):
                if e=='startup-error':raise ValueError('sink')
            io.factory.provenance_observer=sink
            with patch.object(Path,'open',side_effect=failure):
                with self.assertRaises(PermissionError) as caught:self.start(io)
            self.assertIs(caught.exception,failure);self.assertEqual(io.startup.once,0)
            self.assertIn('sink',failure.__notes__[0])

    def test_short_read_and_observer_failure_once(self):
        with tempfile.TemporaryDirectory() as root:
            io=self.fixture(Path(root));self.write(io,'identity1',b'{"0":"313233343536"}')
            with patch('os.fstat',return_value=NS(st_size=100000)):
                with self.assertRaisesRegex(Exception,'short startup cache read'):self.start(io)
            self.assertEqual(io.startup.once,0)
        with tempfile.TemporaryDirectory() as root:
            io=self.fixture(Path(root));failure=ValueError('post observer')
            def observe(e,p):
                if e=='startup-store-return':raise failure
            io.factory.provenance_observer=observe
            with self.assertRaises(ValueError) as caught:self.start(io)
            self.assertIs(caught.exception,failure);self.assertEqual(io.startup.once,0)
