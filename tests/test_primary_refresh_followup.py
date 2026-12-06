"""Controlled Source refresh observations; no owner construction or native IO."""
from collections import deque
import threading
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch

from qq_nt_replica import primary_response_refresh as refresh
from qq_nt_replica import primary_worker_consumer as consumer
from qq_nt_replica.primary_normal_sdk_transport import NormalSdkTransport


class RefreshObservations(unittest.TestCase):
    def test_refresh_observes_actual_clocks_claim_and_backoff(self):
        base = 0x180000000
        for case, clock_count, decision in (
                ('disabled', 0, 'not_initialized'), ('busy', 1, 'busy'),
                ('backoff', 1, 'backoff'), ('wrapped', 1, 'backoff'),
                ('null', 2, 'null_device'), ('async', 2, 'async_dispatch'),
                ('sync', 2, 'sync_dispatch')):
            with self.subTest(case=case):
                values = {base+0x67516D0: int(case != 'disabled'),
                          base+0x67518A0: int(case == 'busy'), base+0x67518A4: 5,
                          base+0x6751900: 60, base+0x67518A8: (-(1 << 63) if case == 'wrapped' else 100),
                          base+0x6751840: 0 if case == 'null' else 0x1234,
                          base+0x6751848: 0}
                stores = []
                def store(address, value, width, **kw):
                    stores.append((address, value, kw['source']))
                    values[address] = value
                runtime = NS(image_base=base, locks={}, events=[],
                             memory=NS(load=lambda address, width: values[address], store=store))
                seconds = iter((120 if case == 'backoff' else 0 if case == 'wrapped' else 200, 201))
                clock = Mock(side_effect=lambda: next(seconds))
                with patch('qq_nt_replica.primary_worker_loop._initialize'), \
                     patch('qq_nt_replica.primary_worker_loop._message'), \
                     patch.object(consumer, '_logger', return_value=0), \
                     patch.object(refresh, 'feature', return_value=1 if case == 'async' else 0) as feature, \
                     patch.object(refresh, '_synchronous') as synchronous, \
                     patch('qq_nt_replica.primary_worker_tasks.device_task', return_value=base+0x6751C58), \
                     patch('qq_nt_replica.primary_worker_tasks._enqueue') as enqueue:
                    refresh.refresh(runtime, now=clock)
                self.assertEqual(clock.call_count, clock_count)
                event = next(value for name, value in runtime.events if name == 'response.refresh')
                self.assertEqual(event['decision'], decision)
                self.assertEqual(feature.call_count, int(case in ('async', 'sync')))
                self.assertEqual(enqueue.call_count, int(case == 'async'))
                self.assertEqual(synchronous.call_count, int(case == 'sync'))
                self.assertEqual(runtime.locks[base+0x67519A8], 0)
                if clock_count == 2:
                    self.assertEqual((event['now'], event['timestamp_after']), (200, 201))
                    self.assertEqual(values[base+0x67518A8], 201)
                    self.assertEqual(event['backoff_threshold'], 60)  # retries % 5
                if case == 'backoff':
                    self.assertEqual((event['elapsed'], event['claim_acquired']), (20, True))
                    self.assertEqual(values[base+0x67518A0], 0)
                if case == 'wrapped':self.assertEqual(event['elapsed'], -(1 << 63))
                if case in ('disabled', 'busy'):
                    self.assertEqual(event['lasttime'], 'not_read')
                    self.assertFalse(event['claim_acquired'])

    def test_predicate_events_keep_short_circuit_reads_and_results(self):
        for value, expiry, threshold, bound, current, expired, needed, clocks in (
                (b'', 0, 300, b'x', b'y', True, None, 0),
                (b'MODEL-private', 90, 300, b'x', b'y', True, None, 1),
                (b'MODEL-private', 150, 300, b'x', b'y', False, True, 2),
                (b'MODEL-private', 1000, 300, b'x', b'', False, False, 2),
                (b'MODEL-private', 1000, 300, b'x', b'0', False, False, 2),
                (b'MODEL-private', 1000, 300, b'x', b'x', False, False, 2),
                (b'MODEL-private', 1000, 300, b'x', b'y', False, True, 2)):
            with self.subTest(expiry=expiry, current=current, value_empty=not value):
                runtime = NS(events=[], image_base=0, memory=NS(load=Mock(return_value=threshold)))
                bound_read = Mock(return_value=bound)
                def snapshot():
                    return NS(expiry=expiry, value=NS(value=lambda:value),
                              bound=NS(value=bound_read), destroy=Mock())
                getter = NS(value=lambda:current, destroy=Mock())
                getter.clone = lambda:getter
                clock = Mock(return_value=100)
                with patch.object(refresh, '_predicate_message'), \
                     patch('qq_nt_replica.primary_worker_loop._initialize'), \
                     patch.object(refresh._String, 'read', return_value=getter):
                    self.assertIs(refresh.expired(runtime, snapshot(), now=clock), expired)
                    if not expired:
                        self.assertIs(refresh.refresh_needed(runtime, snapshot(), now=clock), needed)
                self.assertEqual(clock.call_count, clocks)
                self.assertEqual(bound_read.call_count, int(not expired and expiry >= 400 and current not in (b'', b'0')))
                self.assertNotIn('MODEL-private', repr(runtime.events))
                if not expired:
                    event = next(value for name, value in runtime.events if name == 'response.refresh_needed')
                    self.assertEqual(event['threshold'], threshold)
                    self.assertEqual(event['now'], 100)

    def test_worker_release_and_real_enqueue_share_original_function(self):
        base, capture, device, table, frame = 0x180000000, 0x800, 0x900, 0xA00, 0x1000
        pair = base+0x6751840
        source_map = frame+0x100
        values = {capture:pair, pair:device, pair+8:0, device:table,
                  table+64:base+0xBEE3C0, source_map+16:0}
        order = []
        def store(address, value, width, **kw):
            values[address] = value
            if address == pair+0x60:order.append('release')
        runtime = NS(image_base=base, events=[], _temporaries=None,
                     _next=lambda *a:(0x298,frame,None),
                     memory=NS(load=lambda address,width:values[address], store=store,
                               map=Mock(), write=Mock(), unmap=Mock()))
        def invoke(*a):
            values[source_map+16]=1
            return 0
        with patch.object(consumer,'_invoke',side_effect=invoke), \
             patch.object(consumer,'_image',return_value={}), \
             patch.object(consumer,'consume_records',side_effect=lambda *a:order.append('submit')), \
             patch.object(consumer,'_destroy_tree'):
            consumer.consume(runtime,capture)
        self.assertEqual(order,['submit','release'])
        release = runtime.events[-1][1]
        producer = NS(function=capture-8,row={'task':base+0x6751C58},state=object())
        snapshot = NS(sdk_sequence=77,command=b'trpc.o3.ecdh_access.EcdhAccess.SsoSecureAccess',
                      _producer=producer,_domain='device',_epoch=object())
        transport = NormalSdkTransport.__new__(NormalSdkTransport)
        transport._lock,transport._queue = threading.RLock(),deque()
        transport._closed,transport._owner,transport._receiver=False,object(),123
        transport._runtime,transport._base=runtime,base
        with patch('qq_nt_replica.primary_request_transport.capture_pending_request',return_value=snapshot):
            self.assertEqual(transport._enqueue(123,snapshot.command,b'MODEL',77),'queued')
        event=runtime.events[-1][1]
        self.assertEqual(event['sdk_sequence'],77)
        self.assertEqual(event['snapshot_identity'],id(snapshot))
        self.assertEqual(event['producer_identity'],id(producer))
        self.assertEqual(event['task_rva'],0x6751C58)
        self.assertEqual(event['batch_identity'],id(producer.state))
        self.assertEqual(event['consumer_function_rva'],release['consumer_function_rva'])
        self.assertTrue(release['submitted'])
