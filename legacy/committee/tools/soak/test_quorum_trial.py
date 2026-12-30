"""Offline assertions for the handoff performed with one stopped replica."""
import copy
import unittest

from quorum_trial import authorization
from genesis import Failure


class QuorumTrialTests(unittest.TestCase):
    def setUp(self):
        self.signers = {'validator': ('a', 'v1'), 'observer': None,
                        'replica-2': ('b', 'v2'), 'replica-3': ('c', 'v3'), 'replica-4': ('d', 'v4')}
        self.change = {'next': {'validators': [{'identity': k} for k in 'efgh']},
                       'old_authorizations': [{'key': k} for k in 'abc'],
                       'new_acknowledgments': [{'key': k} for k in 'efg']}

    def check(self, change):
        return authorization({'command': {'Handoff': change}}, self.signers)

    def test_both_complete_quorums_required(self):
        self.assertEqual(self.check(self.change), {'old_approvals': 3, 'new_approvals': 3})
        for field in ('old_authorizations', 'new_acknowledgments'):
            short = copy.deepcopy(self.change)
            short[field].pop()
            with self.subTest(field), self.assertRaises(Failure):
                self.check(short)

    def test_exclude_the_stopped_validator_even_if_its_offline_approval_exists(self):
        for approved in ('abd', 'abcd', 'aaa'):
            old = [{'key': k} for k in approved]
            with self.subTest(approved), self.assertRaises(Failure):
                self.check(dict(self.change, old_authorizations=old))

    def test_incoming_authorizations_are_distinct_and_match_the_committee(self):
        for approved in ('eee', 'efgk', 'efb'):
            new = [{'key': k} for k in approved]
            with self.subTest(approved), self.assertRaises(Failure):
                self.check(dict(self.change, new_acknowledgments=new))
