"""Deterministic test identities only, not accepted by any production network."""
from hashlib import sha256
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from routes import decode, ident, label


class RouteTests(unittest.TestCase):
    def setUp(self):
        self.currency = "11" * 32
        self.domain = "22" * 32
        signer = MLDSA65PrivateKey.from_seed_bytes(bytes(32))
        public = signer.public_key().public_bytes_raw()
        self.key = sha256(b"RLD-RESEARCH-PQ-KEY-ID-V1\x01" + public).hexdigest()
        self.expected = {self.key, "33" * 32, "44" * 32}
        data = ident(self.currency) + ident(self.key) + b"\x18\x18\x81" + ident(self.domain) + b"\x80"
        msg = b"\x87\x78\x19RLD-CONTACT-ADVERTISEMENT" + label(b"RLD-PAYMENT-CTRL-5") + data
        sig = signer.sign(msg, b"RLD-V5-RESEARCH-REPLAY-MLDSA65-CBOR5")
        self.row = b"\x86" + data + b"\x82" + ident(self.key) + b"\x59\x14\x8f\x05\x01" + public + sig

    def test_announcement(self):
        self.assertEqual(decode(b"\x81" + self.row, self.currency, self.domain, self.expected),
                         {self.key: 24})

    def test_scope_and_shape(self):
        for vector in [b"\x82" + self.row * 2, b"\x81" + self.row + b"x",
                       b"\x81" + self.row[:-1], b"\x81" + self.row.replace(
                           ident(self.domain), ident("ff"*32), 1)]:
            with self.assertRaises(ValueError):
                decode(vector, self.currency, self.domain, self.expected)
        with self.assertRaises(InvalidSignature):
            decode(b"\x81" + self.row[:-1] + bytes([self.row[-1] ^ 1]),
                   self.currency, self.domain, self.expected)
