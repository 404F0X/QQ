"""Focused Own UID / passive queue MODELs; no Native owner, login or network."""
from collections import deque
from dataclasses import replace
from types import SimpleNamespace as NS
from unittest.mock import Mock, patch
import threading
import time
import unittest

from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_normal_sdk_transport import NormalSdkTransport, _Pending
from qq_nt_replica.primary_source_cold12 import SourceCold12Options, SourceCold12Reserve
import test_primary_authenticated_sdk_session as model
entry,subject=model.entry,model.subject


class SessionUid(unittest.TestCase):
    def normal(self):
        n=object.__new__(NormalSdkTransport)
        import os
        n._identity=(os.getpid(),threading.get_native_id())
        n.binding=object()
        r=NS(request_transport=n.binding,_active_main=None,_active_failed=False,_execute_depth=0,_program_calls=[])
        n._runtime=r
        n._owner=NS(_check_owner=Mock(),_state='open',_busy=False,_threads=None,signer=NS(runtime=r,failed=False))
        n._closed=n._stepping=False;n._lock=threading.RLock();n._queue=deque()
        n._options=SourceCold12Options(123,b'',b'machine',SourceCold12Reserve(b'context',None,True,(),1,b'end'))
        return n

    def test_public_config_only_copies_reserve16_and_same_value_noops(self):
        n=self.normal();original=n._options;item=_Pending(object());n._queue.append(item)
        n.configure_session_uid('Own-用户'.encode())
        changed=n._options
        self.assertIsNot(changed,original);self.assertIsNone(original.reserve.field16)
        self.assertEqual(replace(changed,reserve=replace(changed.reserve,field16=None)),original)
        n.configure_session_uid(changed.reserve.field16)
        self.assertIs(n._options,changed);self.assertEqual(list(n._queue),[item])
        with self.assertRaises(InputError):n.configure_session_uid(b'other')
        self.assertIs(n._options,changed)

    def test_invalid_busy_foreign_closed_or_half_attempted_never_mutates(self):
        for uid in (None,'text',b'',b'\xff',b'a\0b',bytearray(b'uid')):
            n=self.normal();original=n._options
            with self.subTest(uid=uid),self.assertRaises(InputError):n.configure_session_uid(uid)
            self.assertIs(n._options,original)
        for state in ('closed','step','busy','foreign','started','completion','wire'):
            n=self.normal();original=n._options
            if state=='closed':n._closed=True
            if state=='step':n._stepping=True
            if state=='busy':n._owner._busy=True
            if state=='foreign':n._identity=(0,0)
            if state in ('started','completion','wire'):
                n._queue.append(_Pending(object(),started=state=='started',
                    completion_attempted=state=='completion',wire_sequence=1 if state=='wire' else None))
            with self.subTest(state=state),self.assertRaises(InputError):n.configure_session_uid(b'uid')
            self.assertIs(n._options,original)

    def test_fresh_default_anonymous_and_opt_in_after_proof_drain_before_refresh(self):
        harness=model.FreshNormalPhaseDoubles()
        for uid in (None,'MODEL-uid'):
            with self.subTest(uid=uid),harness.fixture(refresh=True,session_uid=uid) as (p,o,opened,order,pair,item):
                p.run()
                # Original fresh_options still constructs anonymous bootstrap input.
                self.assertEqual(set(opened['options'][1]),{'appid_override','env_setting','appid_service'})
                calls=[v for v in order if isinstance(v,tuple) and v[0]=='configure_uid']
                self.assertEqual(calls,[] if uid is None else [('configure_uid',b'MODEL-uid')])
                if uid:
                    index=order.index(calls[0]);self.assertEqual(order[index-1],'drain')
                    self.assertGreater(index,order.index('proof.sign'))
                    self.assertEqual(order[index+1][0],'step')
                    self.assertEqual(len(opened['uid_pending']),1)
        for uid in ('other','',b'MODEL-uid','\ud800','MODEL\0uid'):
            with self.subTest(uid=repr(uid)),self.assertRaises(subject.AuthenticatedSessionError):
                with harness.fixture(session_uid=uid):self.fail('admission accepted invalid UID')

    def test_cli_invalid_combinations_reject_before_login_and_selector_is_not_acceptance(self):
        for q,index,factory in ((None,None,None),('q',None,None),(None,1,None),('q',1,object())):
            options=NS(use_login_session_uid=True,qimei_worker_bridge=q,connection_index=index)
            with patch.object(entry,'_login_phase',side_effect=AssertionError('login forbidden')) as login:
                with self.assertRaisesRegex(entry.EntryError,'REQUIRES_FRESH_LOGIN'):
                    entry.run(options,Mock(),own_bootstrap_factory=factory)
                login.assert_not_called()
        m,p=NS(uid='Own-uid'),object()
        with self.assertRaises(entry.EntryError):entry._accepted_login_session_uid(NS(exchange=Mock()),m,p)
        c=entry._ResidentSdkCarrier(NS(deadline=time.monotonic()+60),None)
        c.raw=object();c.login_view=NS(released=True);c.accept(m,p);c.login_complete()
        with self.assertRaises(entry.EntryError):entry._accepted_login_session_uid(c,m,p)
        c.bind(m,p,time.monotonic()+30)
        self.assertEqual(entry._accepted_login_session_uid(c,m,p),'Own-uid')
        with self.assertRaises(entry.EntryError):entry._accepted_login_session_uid(c,NS(uid='Own-uid'),p)
        with self.assertRaises(entry.EntryError):entry._require_online({'online_observed':False},[(m,p)])

    def test_enqueue_timestamp_and_queue_projection_preserve_fifo_without_validation(self):
        n=self.normal();n._receiver=123
        snapshots=[NS(command=b'trpc.o3.ecdh_access.EcdhAccess.SsoSecureAccess',sdk_sequence=i,
            _domain='MODEL',_producer=object(),validate=Mock(side_effect=AssertionError('Native forbidden'))) for i in (11,12)]
        with patch('qq_nt_replica.primary_request_transport.capture_pending_request',side_effect=snapshots), \
                patch('qq_nt_replica.primary_normal_sdk_transport.time.monotonic',side_effect=(10.,20.)):
            for s in snapshots:n._enqueue(123,s.command,b'body',s.sdk_sequence)
        p=object.__new__(subject.FreshNormalSdkSession);p._normal=n
        before=tuple(n._queue);observed=p._pending_observation()
        self.assertEqual(observed['remaining_pending'],len(observed['remaining_items']))
        self.assertEqual([r['sdk_sequence'] for r in observed['remaining_items']],[11,12])
        self.assertEqual([r['enqueued_monotonic'] for r in observed['remaining_items']],[10.,20.])
        self.assertEqual([r['producer_identity'] for r in observed['remaining_items']],[id(s._producer) for s in snapshots])
        self.assertEqual(tuple(n._queue),before)
        for s in snapshots:s.validate.assert_not_called()
        self.assertEqual(_Pending(snapshots[0],enqueued_monotonic=1.),_Pending(snapshots[0],enqueued_monotonic=2.))

    def test_public_entry_passes_uid_only_after_real_handoff_and_bind(self):
        harness=model.ResidentComposition()
        with harness.composition(use_session_uid=True) as state:
            state['call']()
            self.assertEqual(state['kwargs']['session_uid'],'MODEL-live-uid')
            self.assertTrue(state['kwargs']['carrier'].ready)
            fields=next(f for label,f in state['records'] if label=='normal.session_uid_configuration')
            self.assertEqual(fields['input_source'],'accepted_login_handoff')
        with harness.composition(use_session_uid=False) as state:
            state['call']();self.assertNotIn('session_uid',state['kwargs'])
        with harness.composition(use_session_uid=True,online_observed=False) as state:
            with self.assertRaises(entry.EntryError):state['call']()
            self.assertIsNone(state['kwargs']);self.assertNotIn('sdk.run',state['order'])

    def test_new_tail_identity_is_saved_at_batch_finally_and_final_drain_without_execution(self):
        harness=model.FreshNormalPhaseDoubles()
        with harness.fixture(refresh=True) as (p,o,opened,order,pair,item):
            appended=opened['pending'](99,'MODEL-tail');appended.enqueued_monotonic=123.
            def append(n,actual):
                if actual is not item:n._queue.append(appended)
            opened['after_step']=append;events=[]
            p._record=lambda label,**fields:events.append((label,fields))
            with self.assertRaisesRegex(subject.AuthenticatedSessionError,'REMAINS_PENDING'):p.run()
            self.assertEqual(opened['normal']._queue,[appended]);self.assertFalse(appended.started)
            for label in ('batch','batch_handoff'):
                fields=[f for name,f in events if name==label][-1]
                self.assertEqual(fields['remaining_pending'],len(fields['remaining_items']))
                self.assertEqual(fields['remaining_items'][0]['sdk_sequence'],99)
                self.assertEqual(fields['remaining_items'][0]['enqueued_monotonic'],123.)


if __name__=='__main__':unittest.main()
