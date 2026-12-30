"""Local committee selection and progress checks, without network connections."""
import copy
import unittest
from unittest.mock import patch

from genesis import Failure
import network
import rotate


class Rotation(unittest.TestCase):
    def test_manifest_order_and_epoch_bindings(self):
        for total in (1, 4):
            base = dict(validators=total, validator_keys=[str(n)*64 for n in range(1, total+1)],
                        currency='a'*64, domain='b'*64, source_digest='c'*64)
            original = network.signers(base)
            self.assertEqual(network.active_signers(base, None), original)
            pairs = [(str(i+4)*64, f'e2-v{i}') for i in range(1, total+1)]
            roles = rotate.roster(reversed(pairs))
            manifest = dict(base, epoch=2, signers={k: list(v) if v else None for k, v in roles.items()})
            self.assertEqual(network.active_signers(base, manifest), roles)
            for change in (dict(epoch=3), dict(epoch=True), dict(currency='d'*64), dict(domain='d'*64)):
                with self.assertRaises(Failure):
                    network.active_signers(base, {**manifest, **change})
            for name in ('v1', '../v1', 'e1-v1', 'e2-v10'):
                bad = copy.deepcopy(manifest)
                bad['signers']['validator'][1] = name
                with self.assertRaises(Failure):
                    network.active_signers(base, bad)
            if total > 1:
                bad = copy.deepcopy(manifest)
                bad['signers']['replica-2'] = bad['signers']['validator']
                with self.assertRaises(Failure):
                    network.active_signers(base, bad)

    def test_certified_heads_must_match(self):
        import json
        initial = dict(currency='a'*64, domain='b'*64)
        a = dict(initial, height=1, epoch=1, pool_epoch=1, configuration='c'*64,
                 last_error=None, latest_execution_receipt=1, checkpoint='d'*64)
        b = dict(a, checkpoint='e'*64)
        with patch.object(network, 'get', side_effect=[json.dumps(a), json.dumps(b)]):
            with self.assertRaisesRegex(Failure, 'Diverged checkpoints'):
                rotate.wait_tip({'validator': {}, 'observer': {}}, {}, initial, 1, 1, 'c'*64)
