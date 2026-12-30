"""Packet-driven reward state reconstructed from automatic_rewards.RewardState."""
from collections import deque
import time
from .reward_codec import (RewardPacketError, read_login_resources,
                           read_currency_update, read_inventory,
                           read_weal_state, read_multipliers)


class RewardState:
    def __init__(self,login_decoder=None):
        self.ruby = None
        self.multipliers = None
        self.inventory = {}
        self.inventory_known = False
        self.conditions = []
        self.checkins = []
        self.exchanges = []
        self.responses = deque(maxlen=64)
        self.serial = 0
        self.decode_errors = set()
        # Keep default state shape bytecode-compatible; injected strategy is
        # only stored when explicitly requested by the source lobby adapter.
        if login_decoder is not None:
            self._login_decoder=login_decoder

    def observe(self, msg, body):
        if msg not in (1003,1010,1102,1109,1154,1172,1392,1394,1615,2504,2505,2508,2509):
            return
        self.serial += 1
        self.responses.append((self.serial,msg,body))
        try:
            if msg == 1003:
                state = getattr(self,'_login_decoder',read_login_resources)(body)
                self.ruby = state['ruby']
                self.multipliers = state['multipliers']
            elif msg == 1010:
                value = read_currency_update(body,self.ruby)
                if value is not None:
                    self.ruby = value
            elif msg in (1102,1109):
                rows = read_inventory(body,added=msg==1102)
                if msg == 1109:
                    self.inventory = {}
                    self.inventory_known = True
                for row in rows:
                    self.inventory[row['unique_id']] = row
            elif msg in (2505,2508):
                weals = read_weal_state(body,full=msg==2508)
                self.conditions = weals['conditions']
                checkins = {} if msg==2508 else {r['weal_id']:r for r in self.checkins}
                checkins.update({r['weal_id']:r for r in weals['checkins']})
                self.checkins = list(checkins.values())
                exchanges = {} if msg==2508 else {r['weal_id']:r for r in self.exchanges}
                exchanges.update({r['weal_id']:r for r in weals['exchanges']})
                self.exchanges = list(exchanges.values())
            elif msg == 2509:
                self.multipliers = read_multipliers(body)
        except RewardPacketError:
            self.decode_errors.add(msg)
            if msg in (1003,1010):
                self.ruby = None
            if msg in (1003,2509):
                self.multipliers = None
            if msg == 1109:
                self.inventory_known = False
            if msg in (2505,2508):
                self.conditions = []
                self.checkins = []
                self.exchanges = []

    def exp_active(self, epoch=None):
        if self.multipliers is None:
            return None
        now = time.time() if epoch is None else epoch
        return any(row['kind']==2 and row['ratio']>0 and row['time_type']==1
                   and (0 < row['value'] <= 2678400 or row['value']>now)
                   for row in self.multipliers)

    def win_exp_active(self):
        if self.multipliers is None:
            return None
        return any(row['kind']==2 and row['ratio']>0 and row['time_type']==2
                   and row['value']>0 for row in self.multipliers)
