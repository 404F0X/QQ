import unittest
from types import SimpleNamespace
from unittest.mock import patch
from qq_nt_replica import primary_device_integrity as integrity
from qq_nt_replica.primary_memory import PrimaryMemory, UnknownMemory


class IntegrityLogUnknown(unittest.TestCase):
    def exercise(self, enabled=True, known=None, missing_dos=False):
        memory = PrimaryMemory()
        def mapped(address, data):
            memory.map(address, bytearray(data), name='fixture', initialized=True)
        mapped(0x1000, b'QQNT.dll\0')
        mapped(0x67516A8, (1).to_bytes(8, 'little'))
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
        def allocate(size):
            pointer = 0x100000 + len(calls) * 0x1000 + len(allocations) * 0x100
            mapped(pointer, bytes(size))
            allocations.add(pointer)
            return pointer
        def free(pointer):
            allocations.remove(pointer)
            memory.unmap(pointer)
        def next_frame(*args):
            return 0xA18, 0x10000, None
        runtime = SimpleNamespace(memory=memory, image_base=0, events=[],
            _temporaries=None, _next=next_frame, _operator_new=allocate, _free_allocation=free)
        def api(runtime, name, args, spans=()):
            calls.append(name)
            if name == 'GetModuleHandleA': return 0x2000
            if name == 'GetModuleFileNameA':
                memory.write(args[1], b'fixture.dll\0', source='fixture')
                return 11
            if name == 'CreateFileA': return 7
            if name == 'ReadFile':
                if not missing_dos or args[2] != 64:
                    data = bytearray(args[2])
                    if args[2] == 64: data[:2] = b'MZ'
                    memory.write(args[1], bytes(data), source='fixture')
                memory.store(args[3], args[2], 4, source='fixture')
                return 1
            if name in ('SetFilePointer', 'CloseHandle'): return 1
            self.fail(name)
        def ensure(runtime):
            if known is not None: memory.store(0x10030, known, 8, source='observed')
        def capture(runtime, line, template, *values):
            if line == 0x209:
                logs.append((template, values))
                if known is None:
                    with self.assertRaises(UnknownMemory): memory.load(0x10030, 8)
        with patch.object(integrity, '_api', api), patch.object(integrity, '_log', capture), \
             patch('qq_nt_replica.primary_worker_loop._ensure_logger', ensure), \
             patch('qq_nt_replica.primary_logger.feature', return_value=int(enabled)):
            if missing_dos:
                with self.assertRaises(UnknownMemory): integrity.inspect_module(runtime, 0x1000)
            else:
                self.assertEqual(integrity.inspect_module(runtime, 0x1000), 1)
                self.assertEqual(calls[-1], 'CloseHandle')
                self.assertFalse(allocations)
        if not enabled: self.assertEqual(slot_reads, [])
        return logs, calls

    def test_unknown_diagnostic_allows_file_parse_and_close(self):
        logs, calls = self.exercise()
        self.assertEqual(logs[0][0], b'%llx, %s')
        self.assertEqual(logs[0][1][1], b'<unobserved>')
        self.assertEqual(calls.count('ReadFile'), 2)

    def test_known_argument_retains_value(self):
        logs, _ = self.exercise(known=0x123456789abcdef0)
        self.assertEqual(logs[0], (b'%llx, %llx', (0x3E91B50, 0x123456789abcdef0)))

    def test_suppressed_diagnostic(self):
        self.assertEqual(self.exercise(enabled=False)[0], [])

    def test_required_api_output_stays_unknown(self):
        self.exercise(missing_dos=True)
