"""MODEL bytes checks against fixed52230 Source; no SDK/live assertions."""

import unittest
from dataclasses import FrozenInstanceError

from qq_nt_replica.errors import InputError, LibraryLimitError
from qq_nt_replica.primary_heartbeat_codec import (
    HeartbeatAggregate, HeartbeatDescriptor, HeartbeatReply, HeartbeatTaskRecord,
    encode_aggregate, encode_heartbeat, encode_task_record, encode_task_report,
    encode_task_ack, parse_heartbeat_reply,
)
from qq_nt_replica.wire import bytes_field, encode_u64


class HeartbeatEncoding(unittest.TestCase):
    def test_empty_source_aggregate_and_wrapper_omit_fields(self):
        aggregate = HeartbeatAggregate()
        self.assertEqual(encode_aggregate(aggregate), b'')
        self.assertEqual(encode_heartbeat(aggregate, 0, 0), b'')

    def test_aggregate_golden_order_and_binary_strings(self):
        aggregate = HeartbeatAggregate(1, b'a\0b', b'\xff', b'c', b'd', b'e', 300, b'\0')
        self.assertEqual(encode_aggregate(aggregate), bytes.fromhex(
            '080112036100621a01ff2201632a016432016538ac02420100'))

    def test_heartbeat_wraps_serialization_counter_and_current_period(self):
        self.assertEqual(encode_heartbeat(HeartbeatAggregate(f2=b'\0\xff'), 128, 3600),
                         bytes.fromhex('0a04120200ff10800118901c'))

    def test_string_lengths_use_varints_and_keep_all_bytes(self):
        value = bytes(range(256))
        self.assertEqual(encode_aggregate(HeartbeatAggregate(f8=value)), b'\x42\x80\x02' + value)

    def test_uint32_domain_and_no_silent_text_conversion(self):
        for value in (-1, 1 << 32, True, '1'):
            with self.subTest(value=value):
                with self.assertRaises(InputError):
                    encode_aggregate(HeartbeatAggregate(f1=value))
                with self.assertRaises(InputError):
                    encode_heartbeat(HeartbeatAggregate(), value, 0)
                with self.assertRaises(InputError):
                    encode_heartbeat(HeartbeatAggregate(), 0, value)
        for value in ('abc', bytearray(b'abc'), None):
            with self.assertRaises(InputError):
                encode_aggregate(HeartbeatAggregate(f8=value))
        self.assertEqual(encode_aggregate(HeartbeatAggregate(f7=0xffffffff)),
                         bytes.fromhex('38ffffffff0f'))

    def test_reply_values_are_immutable(self):
        descriptor = HeartbeatDescriptor(2, b'\0', b'\xff')
        reply = HeartbeatReply(b'x', (descriptor, descriptor))
        with self.assertRaises(FrozenInstanceError):
            descriptor.f1 = 3
        with self.assertRaises(FrozenInstanceError):
            reply.response_string = b'y'


class HeartbeatParsing(unittest.TestCase):
    def accepted(self, raw):
        result = parse_heartbeat_reply(raw)
        self.assertEqual(result.status, 0x100)
        self.assertIsNotNone(result.reply)
        return result.reply

    def test_golden_binary_string_append_last_id_and_ordered_duplicates(self):
        first = bytes.fromhex('080212036100621a01ff')
        last = bytes.fromhex('0810080212016112001a020078')
        raw = (bytes_field(1, b'old') + bytes_field(2, first) + bytes_field(2, first)
               + bytes_field(1, b'\0\xff') + bytes_field(2, last))
        reply = self.accepted(raw)
        self.assertEqual(reply.response_string, b'old\0\xff')
        self.assertEqual(reply.descriptors, (
            HeartbeatDescriptor(2, b'a\0b', b'\xff'),
            HeartbeatDescriptor(2, b'a\0b', b'\xff'),
            HeartbeatDescriptor(2, b'a', b'\0x')))

    def test_missing_nested_fields_allowed_but_empty_descriptor_rejected(self):
        self.assertEqual(self.accepted(bytes.fromhex('120120')).descriptors, (HeartbeatDescriptor(),))
        self.assertEqual(self.accepted(b'').descriptors, ())
        result = parse_heartbeat_reply(bytes.fromhex('1200'))
        self.assertEqual((result.status, result.reply), (0x102, None))

    def test_descriptor_id_low_dword_then_range_normalization(self):
        for value, expected in ((0, 0), (16, 16), (17, 0), (0xffffffff, 0), ((1 << 32) + 2, 2)):
            with self.subTest(value=value):
                reply = self.accepted(bytes_field(2, b'\x08' + encode_u64(value)))
                self.assertEqual(reply.descriptors[0].f1, expected)

    def test_known_fields_ignore_wire_bits_and_nonminimal_varints(self):
        raw = bytes.fromhex('0881007815030f8200')
        # top f1 wire0 still reads a String; top f2 wire5 still reads a descriptor.
        self.assertEqual(self.accepted(raw), HeartbeatReply(b'x', (HeartbeatDescriptor(2),)))
        tagged = encode_u64(((1 << 32) + 1) << 3) + b'\x01x'
        self.assertEqual(self.accepted(tagged).response_string, b'x')

    def test_tenth_varint_payload_is_not_restricted_to_one(self):
        descriptor = b'\x08' + b'\x82' + b'\x80' * 8 + b'\x02'
        self.assertEqual(self.accepted(bytes_field(2, descriptor)).descriptors[0].f1, 2)
        # Length is truncated to its low DWORD.
        self.assertEqual(self.accepted(b'\x0a' + encode_u64((1 << 32) + 1) + b'x').response_string, b'x')

    def test_source_statuses_and_no_partial_publication(self):
        cases = ((b'\x80', 0x102), (b'\x80' * 10 + b'\x00', 0x102),
                 (b'\x0a', 0x154), (b'\x0a\x80', 0x154), (b'\x0a\x02x', 0x154),
                 (b'\x12', 0x101), (b'\x12\x80', 0x102), (b'\x12\x02x', 0x101),
                 (bytes_field(2, b'\x08'), 0x150), (bytes_field(2, b'\x12'), 0x152),
                 (bytes_field(2, b'\x1a'), 0x153), (bytes_field(2, b'\x12\x02x'), 0x152),
                 (bytes_field(2, b'\x1a\x02x'), 0x153), (bytes_field(2, b'\x80'), 0x102))
        prefix = bytes.fromhex('0a017812020802')
        for raw, status in cases:
            with self.subTest(raw=raw.hex()):
                result = parse_heartbeat_reply(prefix + raw)
                self.assertEqual((result.status, result.reply), (status, None))

    def test_unknown_wire_types_consume_only_their_tags(self):
        for wire in (1, 3, 4, 5, 6, 7):
            with self.subTest(wire=wire):
                self.assertEqual(self.accepted(bytes([(3 << 3) | wire]) + b'\x0a\x01x').response_string, b'x')

    def test_unknown_varint_and_length_failures_continue_without_uniform_error(self):
        for prefix in (b'\x18', b'\x18\x80', b'\x1a', b'\x1a\x80'):
            with self.subTest(prefix=prefix.hex()):
                self.assertEqual(self.accepted(prefix), HeartbeatReply())
        # Ten continuation bytes consume ten bytes, then resume with a new tag.
        for tag in (b'\x18', b'\x1a'):
            self.assertEqual(self.accepted(tag + b'\x80' * 10 + b'\x0a\x01x').response_string, b'x')
        # Bad unknown length leaves the cursor after the length, so these bytes are tags.
        self.assertEqual(self.accepted(b'\x1a\x7f\x0a\x01x').response_string, b'x')
        self.assertEqual(parse_heartbeat_reply(b'\x1a\x7f\x80').status, 0x102)

    def test_descriptor_unknown_skips_use_same_nonuniform_continue_rules(self):
        for raw in (b'\x20', b'\x20\x80', b'\x22', b'\x22\x80',
                    b'\x22\x7f\x08\x02', b'\x20' + b'\x80' * 10 + b'\x08\x02',
                    b'\x22' + b'\x80' * 10 + b'\x08\x02', b'\x25\x08\x02'):
            with self.subTest(raw=raw.hex()):
                expected = 2 if raw.endswith(b'\x08\x02') else 0
                self.assertEqual(self.accepted(bytes_field(2, raw)).descriptors,
                                 (HeartbeatDescriptor(expected),))

    def test_known_zero_length_appends_nothing_and_unknown_length_skips(self):
        self.assertEqual(self.accepted(b'\x0a\x01x\x0a\x00').response_string, b'x')
        nested = bytes.fromhex('12016112016212001a01631a01641a00')
        self.assertEqual(self.accepted(bytes_field(2, nested)).descriptors,
                         (HeartbeatDescriptor(0, b'ab', b'cd'),))
        self.assertEqual(self.accepted(b'\x1a\x03\xff\x80\x80\x0a\x01x').response_string, b'x')

    def test_wrapped_span_clamps_copy_and_repeated_cursor_is_explicit_limit(self):
        # cursor 6 + requested fffffffch wraps to 2; trailing zero tags are
        # then consumed and unknown-varint skip reaches EOF.
        raw = b'\x0a' + encode_u64(0xfffffffc) + b'\0'
        self.assertEqual(self.accepted(raw).response_string, b'\0')
        # cursor 6 + requested fffffffah wraps to 0, a real Source cycle.
        with self.assertRaises(LibraryLimitError):
            parse_heartbeat_reply(b'\x0a' + encode_u64(0xfffffffa))
        for value in ('abc', bytearray(b'abc'), None):
            with self.assertRaises(InputError):
                parse_heartbeat_reply(value)


class TaskReportEncoding(unittest.TestCase):
    def test_record_golden_binary_fields_and_empty_omission(self):
        self.assertEqual(encode_task_record(HeartbeatTaskRecord(b'a\0', b'\xff')),
                         bytes.fromhex('0a0261001201ff'))
        self.assertEqual(encode_task_record(HeartbeatTaskRecord()), b'')

    def test_report_field10_order_duplicates_and_omit_empty_record(self):
        first = HeartbeatTaskRecord(b'\0', b'\xff')
        last = HeartbeatTaskRecord(b'b', b'')
        self.assertEqual(encode_task_report(HeartbeatAggregate(f1=1), b'r\0',
                                          (first, HeartbeatTaskRecord(), first, last)),
                         bytes.fromhex('0a0208011202720052060a01001201ff'
                                       '52060a01001201ff52030a0162'))

    def test_est_empty_result_keeps_nonempty_descriptor_f2(self):
        self.assertEqual(encode_task_report(HeartbeatAggregate(), b'',
                                          (HeartbeatTaskRecord(b'est\0', b''),)),
                         bytes.fromhex('52060a0465737400'))
        self.assertEqual(encode_task_report(HeartbeatAggregate(), b'opaque',
                                          (HeartbeatTaskRecord(),)), b'\x12\x06opaque')

    def test_ack_golden_and_empty_wrapper_omission(self):
        self.assertEqual(encode_task_ack(HeartbeatAggregate(f8=b'\xff'), b'\0'),
                         bytes.fromhex('0a034201ff120100'))
        self.assertEqual(encode_task_ack(HeartbeatAggregate(), b''), b'')
        self.assertEqual(encode_task_report(HeartbeatAggregate(), b'', ()), b'')

    def test_report_and_ack_reject_invalid_input_without_default_success(self):
        for value in (None, 'text', bytearray(b'x')):
            with self.assertRaises(InputError):
                encode_task_ack(HeartbeatAggregate(), value)
            with self.assertRaises(InputError):
                encode_task_report(HeartbeatAggregate(), value, ())
            with self.assertRaises(InputError):
                encode_task_record(HeartbeatTaskRecord(f2=value))
        for records in ({}, iter(()), (None,)):
            with self.assertRaises(InputError):
                encode_task_report(HeartbeatAggregate(), b'', records)


if __name__ == '__main__':
    unittest.main()
