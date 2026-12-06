"""MODEL tail snapshots and suspension seam; no public Owner/Native proof."""
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

from qq_nt_replica.primary_memory import PrimaryMemory
from qq_nt_replica.primary_main_stage_observation import MainStageObservation, _stage_order
from qq_nt_replica import primary_main_rest as rest


class MainTailObservationModel(unittest.TestCase):
    def fixture(self):
        memory=PrimaryMemory()
        pointers={cell:0x10000+index*0x100 for index,cell in enumerate((85,84,290,81,80,141,83,86,7,8,8346))}
        data={85:bytes(8),84:b'A'*16,290:b'B'*71,81:b'C'*75,80:b'D'*4,
              141:b'E'*8,83:b'F'*16,86:b'G'*3,7:b'H'*96,8:(96).to_bytes(4,'little'),8346:b'H'*96}
        for cell,raw in data.items():memory.map(pointers[cell],bytearray(raw),name='MODEL field',initialized=True)
        vm=NS(memory=memory,cells=NS(value=pointers.__getitem__),pc=65833,block=1645,
              image_base=0x180000000,host_calls=[],halted=False)
        observation=MainStageObservation.__new__(MainStageObservation)
        observation.index=4
        return observation,vm,pointers

    def test_five_pairs_final_order_and_immutable_snapshot_fields(self):
        observation,vm,pointers=self.fixture()
        order=_stage_order((2353,5821,62638))
        self.assertEqual(order[:4],(2353,5821,9563,62638))
        self.assertEqual(order[4:],(65833,65839)*5+(66545,))
        for offset in range(0,80,16):
            vm.memory.store(pointers[85],offset,8,source='MODEL offset')
            vm.pc=65833
            stage,pre=observation._tail_snapshot(vm,65833,4)
            self.assertEqual((stage,pre[0]),('M16_PRE',offset))
            self.assertEqual(tuple(map(len,pre[2])),(71,75,4,8,16) if offset==0 else ())
            self.assertEqual(pre[3],b'G'*3 if offset==64 else b'')
            vm.memory.write(pointers[84],b'Z'*16,source='MODEL host result')
            self.assertIs(type(pre[1]),bytes)
            observation.index+=1;vm.pc=65839
            vm.host_calls.append((65833,vm.image_base+0x359253D,(84,),205))
            self.assertEqual(observation._tail_snapshot(vm,65839,4),('M16_POST',(offset,b'Z'*16)))
            observation.index+=1
        vm.pc,vm.block=66545,1664
        self.assertEqual(observation._tail_snapshot(vm,66545,4),('MAIN_FINAL96',(96,b'H'*96,b'H'*96)))
        # Host129 consumed count remains three after all tail snapshots.
        self.assertEqual(tuple(word for word in order if word in (2353,5821,62638)),(2353,5821,62638))

    def test_wrong_offset_hostcall_or_frame_refuses_snapshot(self):
        for problem in ('offset','hostcall','frame','length'):
            with self.subTest(problem=problem):
                observation,vm,pointers=self.fixture()
                word=65833
                if problem=='offset':vm.memory.store(pointers[85],16,8,source='MODEL invalid offset')
                elif problem=='hostcall':word=vm.pc=65839;vm.host_calls=[(65833,1,(84,),205)]
                elif problem=='frame':vm.block=1644
                else:
                    word=vm.pc=66545;vm.block=1664
                    vm.memory.store(pointers[8],95,4,source='MODEL invalid length')
                with self.assertRaises(ValueError):observation._tail_snapshot(vm,word,4)

    def test_literal_tail_hook_places_pre_and_resumed_post_once(self):
        observation,vm,pointers=self.fixture()
        events=[]
        class Boundary(Exception):pass
        class Pending(Exception):pass
        def jump(block):
            self.assertEqual(block,1646)
            raise Boundary()
        vm._jump=jump
        def observe(actual,word):
            events.append(('observe',word,actual.memory.read(pointers[84],16)))
        def host(*args):
            vm.host_calls.append((65833,vm.image_base+0x359253D,(84,),205))
            events.append(('host',))
            raise Pending()
        with patch('qq_nt_replica.primary_main_stage_observation.observe_main_stage',side_effect=observe), \
             patch.object(rest,'_tail_host',side_effect=host):
            with self.assertRaises(Pending):rest._main_tail(vm,lambda word:events.append(('tick',word)))
            self.assertEqual(vm.pc,65839)
            vm.memory.write(pointers[84],b'R'*16,source='MODEL resumed host result')
            with self.assertRaises(Boundary):rest._main_tail(vm,lambda word:events.append(('tick',word)))
        self.assertEqual([event[1] for event in events if event[0]=='observe'],[65833,65839])
        self.assertLess(events.index(('observe',65833,b'A'*16)),events.index(('tick',65833)))
        self.assertLess(events.index(('observe',65839,b'R'*16)),events.index(('tick',65839)))
