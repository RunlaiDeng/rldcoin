"""Recompute an existing public vector. No network, live wallet or nonce search."""
from hashlib import sha256
import json
from pathlib import Path
import unittest

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from check_mint import CONTEXT, PROTOCOL, check_mint
from genesis import Failure


class CrossCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Public four-validator S1 fixture, compact_export settlement_trial sample.
        vector = json.loads((Path(__file__).resolve().parents[1] /
                             'v5/evidence/committee/four-vector.json').read_bytes())
        cls.expected = vector['result']
        currency = bytes.fromhex(vector['currency'])
        domain = bytes.fromhex('2443e8c47ef6e3ba7ece1fbde160735da284f245042b2d7168778b8aaa3f5b4f')
        grant = bytes.fromhex('010619e5decf511d9f38bf26e1025a0a98f68d296da656a38cb6dd39e5820adb')
        anchor = bytes.fromhex('888721e221412d9b1ed5a235a4d1e1d293f53e62cb0248a14424ad7c57a25a03')
        cover = bytes.fromhex('44f55d9c8ca9761a2912b4ebfa0afd1309f9ab8bba2944fe8942ea3b1bc99265')
        seed = MLDSA65PrivateKey.from_seed_bytes(bytes([50]) * 32)
        public = seed.public_key().public_bytes_raw()
        author = sha256(b'RLD-RESEARCH-PQ-KEY-ID-V1\x01' + public).digest()

        def key(data):
            return b'\x58\x20' + data

        prefix = key(grant) + b'\x00' + key(domain) + key(anchor) + b'\x82\x01\x81' + key(author)
        prefix += key(cover) + key(vector['nonce'].to_bytes(32, 'big'))
        suffix = bytes.fromhex('1a6b49d200') + key(bytes(32))
        message = b'\x8c\x68RLD-MINT' + PROTOCOL + key(currency) + prefix + suffix
        signature = b'\x05\x01' + public + seed.sign(message, CONTEXT)
        wire = b'\x82' + key(author) + b'\x59' + len(signature).to_bytes(2, 'big') + signature
        fields = key(domain) + key(bytes([61]) * 32) + b'\x82\x01\x81\x8a' + prefix + wire + suffix
        operation = b'\x87\x6dRLD-OPERATION' + PROTOCOL + key(currency) + fields + b'\x80'
        cls.blocks = b'\x83\x84\x81\x81\x86' + key(currency) + fields + b'\x80\x80'
        cls.plan = dict(currency=currency.hex(), domain=domain.hex(), parties=[author.hex()],
                        operations=[sha256(operation).hexdigest()])

    def test_known_public_work_and_signature(self):
        self.assertEqual(check_mint(self.blocks, self.plan)['digest'], self.expected)

    def test_rejects_incomplete_or_mismatched_mint(self):
        with self.assertRaises(Failure):
            check_mint(self.blocks[:-1], self.plan)
        with self.assertRaises(Failure):
            check_mint(self.blocks, dict(self.plan, parties=[self.plan['domain']]))
        altered = self.blocks[:-50] + bytes([self.blocks[-50] ^ 1]) + self.blocks[-49:]
        op = b'\x87\x6dRLD-OPERATION' + PROTOCOL + altered[5:-1]
        with self.assertRaisesRegex(Failure, 'signature'):
            check_mint(altered, dict(self.plan, operations=[sha256(op).hexdigest()]))


if __name__ == '__main__':
    unittest.main()
