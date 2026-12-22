"""Read protected public profile pins and bind an independent first capture."""
from copy import deepcopy

from native_exact import RID, digest, need, oid

PATH = '.github/native-exact-profile.json'


def slot(schedule):
    target = schedule['target']
    return [target[k] for k in ('repository_id', 'pr', 'pr_node_id', 'head_sha')]


class Profile:
    def __init__(self, contract, policy, read_blob, first_observation, resolvers, public_validators):
        pin = policy['native_exact_profile_sha256']
        data = read_blob(PATH)
        need(oid(pin, 64) and type(data) is bytes and 0 < len(data) <= 30_000 and digest(data) == pin,
             'protected native replay profile differs')
        self.c, self.observer, self.resolvers = contract, first_observation, resolvers
        self.public_validators = public_validators
        profile = contract.parse(data)
        need(contract.canonical(profile) == data and type(profile) is dict
             and set(profile) == {'schema','slots'} and profile['schema'] == 'canary-native-profile/v1'
             and type(profile['slots']) is list and 1 <= len(profile['slots']) <= 2,
             'protected native replay profile is not canonical')
        self.rows = profile['slots']

    def select(self, schedule):
        key = slot(schedule)
        matches = [r for r in self.rows if r['slot'] == key]
        need(key[0] == RID and len(matches) == 1, 'no exact protected native public profile')
        row = matches[0]
        need(set(row) == {'slot','scope','policy','resolution','public_validator'}
             and digest(self.c.canonical(row['scope'])) == schedule['scope']
             and row['public_validator'] in self.public_validators
             and row['resolution'] in self.resolvers, 'protected public replay inputs differ')
        return row

    def __call__(self, schedule, proof_hash):
        row = self.select(schedule)
        need(self.public_validators[row['public_validator']](schedule,proof_hash) is True,
             'capture is not approved for public retention')
        return deepcopy(row['scope']), deepcopy(row['policy']), self.resolvers[row['resolution']]

    def terminal(self, schedule):
        # The source is owner-qualified, not derived from a proposed tag or a later editable row.
        result = self.observer(schedule)
        need(type(result) is dict and set(result) == {'issue','value'} and oid(result['issue'],64)
             and type(result['value']) is dict and set(result['value']) == {'capture','common'}
             and oid(result['value']['common'],64), 'independent first capture unavailable')
        self(schedule,digest(self.c.canonical(result['value']['capture'])))
        return deepcopy(result['value'])

    def check_first(self, schedule, value, issue):
        if hasattr(self.observer,'check_first'):
            return self.observer.check_first(schedule,value,issue)
        result = self.observer(schedule)
        need(type(result) is dict and set(result) == {'issue','value'}
             and result['issue'] == digest(self.c.canonical(issue)) and result['value'] == value,
             'independent original first capture or issuance differs')
