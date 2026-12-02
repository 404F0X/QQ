import unittest
from types import SimpleNamespace
from unittest.mock import patch
from qq_nt_replica import primary_device_integrity as integrity
from qq_nt_replica.primary_memory import PrimaryMemory, UnknownMemory


class IntegrityLogUnknown(unittest.TestCase):
    def exercise(self, enabled=True, known=None, missing_dos=False, options=0x24):
        from test_primary_logger_bare_hex import ColdRepair
        from qq_nt_replica import primary_logger as logger
        from qq_nt_replica.primary_worker_loop import _ensure_logger
        runtime = ColdRepair().fixture()
        from qq_nt_replica.primary_custom_allocator import dispose_model_allocator
        self.addCleanup(dispose_model_allocator, runtime)
        memory = runtime.memory
        base = runtime.image_base
        _ensure_logger(runtime)
        pointer = memory.load(base + 0x67516A8, 8)
        for node in logger._Tree(runtime, pointer + 64).nodes():
            if memory.load(node + 32, 4) == 3:
                memory.store(node + 36, int(enabled), 4, source='MODEL feature configuration')
        memory.store(base + 0x6749CC0, options, 8, source='MODEL options')
        memory.store(base + 0x677BD88, 0x12345, 8, source='MODEL output')
        seen = []
        runtime.logger_output = logger.LoggerOutput(0x12345, lambda *args: seen.append(args[0]) or ())
        def mapped(address, data):
            memory.map(address, bytearray(data), name='fixture', initialized=True)
        mapped(0x1000, b'QQNT.dll\0')
        loaded = bytearray(0x300)
        loaded[0x3c:0x40] = (0x80).to_bytes(4, 'little')
        loaded[0x86:0x88] = (1).to_bytes(2, 'little')
        loaded[0x188:0x18e] = b'.text\0'
        loaded[0x194:0x198] = (0x200).to_bytes(4, 'little')
        mapped(0x2000, loaded)
        calls, logs, allocations = [], [], set()
        original_load = memory.load
        slot_reads = []
        def load(address, size):
            if address == 0x10030: slot_reads.append((address, size))
            return original_load(address, size)
        memory.load = load
        original_next = runtime._next
        def next_frame(iterator, name, size, *extra):
            if name == '2DF8D00.integrity_frame':
                if known is None: return size, 0x10000, None
                raw = bytearray(size); raw[0x30:0x38] = known.to_bytes(8, 'little')
                return size, 0x10000, bytes(raw)
            return original_next(iterator, name, size, *extra)
        runtime._next = next_frame
        before = set(runtime.allocations)
        def api(runtime, name, args, spans=()):
            calls.append(name)
            if name == 'GetModuleHandleA':
                if known is None:
                    with self.assertRaises(UnknownMemory): original_load(0x10030, 8)
                return 0x2000
            if name == 'GetModuleFileNameA':
                memory.write(args[1], b'fixture.dll\0', source='fixture')
                return 11
            if name == 'CreateFileA': return 7
            if name == 'ReadFile':
                if not missing_dos or args[2] != 64:
                    data = bytearray(args[2])
                    if args[2] == 64: data[:2] = b'MZ'
                    if args[2] == 264: data[6:8] = (1).to_bytes(2, 'little')
                    if args[2] == 40:
                        data[:6] = b'.text\0'
                        data[16:20] = (1000).to_bytes(4, 'little')
                    memory.write(args[1], bytes(data), source='fixture')
                memory.store(args[3], args[2], 4, source='fixture')
                return 1
            if name in ('SetFilePointer', 'CloseHandle'): return 1
            self.fail(name)
        with patch.object(integrity, '_api', api):
            if missing_dos:
                with self.assertRaises(UnknownMemory): integrity.inspect_module(runtime, 0x1000)
            else:
                self.assertEqual(integrity.inspect_module(runtime, 0x1000), 1)
                self.assertEqual(calls[-1], 'CloseHandle')
                self.assertEqual(set(runtime.allocations), before)
        if not enabled: self.assertEqual(slot_reads, [])
        return seen, calls

    def test_unknown_diagnostic_allows_file_parse_and_close(self):
        for options in (0, 0x18, 0x24):
            logs, calls = self.exercise(options=options)
            self.assertTrue(any(b'<unobserved>' in item for item in logs))
            self.assertEqual(calls.count('ReadFile'), 3)

    def test_known_argument_retains_value(self):
        logs, _ = self.exercise(known=0x123456789abcdef0)
        self.assertTrue(any(b'123456789abcdef0' in item for item in logs))

    def test_suppressed_diagnostic(self):
        self.assertEqual(self.exercise(enabled=False)[0], [])

    def test_required_api_output_stays_unknown(self):
        self.exercise(missing_dos=True)
