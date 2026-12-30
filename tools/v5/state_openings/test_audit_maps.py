"""Offline mutation tests for either supported state export format."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_maps as maps


def flipped(raw, n=0):
    return raw[:n] + bytes([raw[n] ^ 1]) + raw[n+1:]


def changed(value):
    return flipped(bytes.fromhex(value)).hex()


class Encoding(unittest.TestCase):
    def test_canonical_record_codec(self):
        for value in (0, 23, 24, 255, 256, 65535, 65536, 2**32-1, 2**32, 2**64-1, 2**64,
                      maps.REWARD, maps.CAP, ["x", b"abc", 24, [0, 1]]):
            self.assertEqual(maps.decode(maps.cbor(value)), value)
        self.assertEqual(maps.cbor(2**64), b"\xc2\x49\x01" + bytes(8))
        for raw in (b"", b"\x18\x17", b"\x19\x00\x18", b"\x1f", b"\x81", b"\x01\x00",
                    b"\xc2\x41\x01", b"\xc2\x49" + bytes(9), b"\xc2\x50" + b"\xff"*16,
                    b"\xff", b"\x5f\xff", b"\xa0", b"\x81"*9 + b"\x01"):
            with self.assertRaises(ValueError):
                maps.decode(raw)
        with self.assertRaises(ValueError):
            maps.parse(b'{"entry":1,"entry":2}')

    def test_compressed_prefix_depths(self):
        keys = [bytes([first]) + bytes(31) for first in (0, 1, 2, 128)]
        self.assertEqual(list(maps.geometry(keys, 1)), [
            (0, bytes(32), False, 3, 4), (6, bytes(32), False, 2, 3),
            (7, bytes(32), True, 0, 1)])
        self.assertEqual(list(maps.geometry([bytes(32), bytes(31)+b"\1"], 1)),
                         [(255, bytes(32), True, 0, 1)])


class Trace(unittest.TestCase):
    source = None

    @classmethod
    def setUpClass(cls):
        if cls.source is None:
            raise unittest.SkipTest("pass a state_export trace to run the integration tests")
        cls.raw = maps.read(cls.source, maps.LIMIT)
        cls.prefix = cls.raw[:maps.PREFIX]
        cls.snapshots = maps.parse(cls.raw[maps.PREFIX:])
        cls.rows = maps.check_prefix(cls.prefix)

    def evaluate(self, altered):
        data = self.prefix + json.dumps(altered, separators=(",", ":")).encode()
        return maps.audit(data, require_empty_top=self.strict)

    def test_real_headers_openings_and_balances(self):
        report = maps.audit(self.raw, self.reference, self.report, require_empty_top=self.strict)
        self.assertEqual(report["records"], {"outputs": 11, "services": 9, "counters": 7})
        self.assertEqual(report["voter_paths"], 8)
        self.assertEqual(report["headers"], 7)
        self.assertEqual(report["empty_tables_without_witness"], 0 if self.strict else 4)
        self.assertEqual(report["checked_empty_top"], 4 if self.strict else 0)
        self.assertEqual(report["amounts"]["source_unspent_atoms"], str(maps.REWARD - 98))
        self.assertEqual(report["amounts"]["destination_credit_atoms"], "87")
        self.assertEqual(report["amounts"]["recipient_atoms"], "86")
        self.assertEqual(report["amounts"]["destination_fee_atoms"], "1")
        self.assertFalse(report["ledger_authority"])
        with self.assertRaises(ValueError):
            maps.audit(self.raw, flipped(self.prefix), require_empty_top=self.strict)
        if self.report:
            wrong = deepcopy(self.report)
            wrong["amounts"]["recipient_atoms"] = "87"
            with self.assertRaises(ValueError):
                maps.audit(self.raw, self.reference, wrong, require_empty_top=self.strict)
            for field in ("mint", "mint_root", "source_root", "destination_tip", "controller"):
                wrong = deepcopy(self.report)
                wrong[field] = 1 if field == "mint_root" else changed(wrong[field])
                with self.assertRaises(ValueError):
                    maps.audit(self.raw, self.reference, wrong, require_empty_top=self.strict)

    def test_eight_key_paths_seven_headers_and_each_amount(self):
        offsets = [712*i+j for i in range(8) for j in (0, 64, 131, 135, 136, 168, 711)]
        offsets += [maps.OPENINGS + i*maps.ROW + j for i in range(7)
                    for j in (32, 64, 96, 128, 160, 192, 224, 256, 291, 307, 323, 339,
                              355, 371, 403, 435, 467)]
        for offset in offsets:
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                maps.audit(flipped(self.raw, offset), require_empty_top=self.strict)

    def test_each_raw_record_and_each_proof(self):
        for i, snapshot in enumerate(self.snapshots):
            for group in snapshot["sets"]:
                for item in group["records"]:
                    with self.subTest(i=i, table=group["name"]):
                        raw = item["raw"]
                        raw[-1] ^= 1
                        with self.assertRaises(ValueError):
                            maps.check_state(snapshot, self.rows[i], i, require_empty_top=self.strict)
                        raw[-1] ^= 1
                        for layer in ("entry", "top"):
                            membership = item["proof"][layer]
                            for section, key in (("entry", "key"), ("entry", "value"),
                                                 ("path", "index"), ("path", "count")):
                                value = membership[section][key]
                                membership[section][key] = value + 1 if type(value) is int else changed(value)
                                with self.assertRaises(ValueError):
                                    maps.check_state(snapshot, self.rows[i], i, require_empty_top=self.strict)
                                membership[section][key] = value
                            if membership["path"]["depths"]:
                                for component in ("depths", "counts", "siblings"):
                                    vector = membership["path"][component]
                                    value = vector[0]
                                    vector[0] = value + 1 if type(value) is int else changed(value)
                                    with self.assertRaises(ValueError):
                                        maps.check_state(snapshot, self.rows[i], i, require_empty_top=self.strict)
                                    vector[0] = value

    def test_shape_order_and_completeness(self):
        for field in ("root", "currency", "domain", "configuration", "sequence"):
            copy = deepcopy(self.snapshots)
            value = copy[0][field]
            copy[0][field] = True if field == "sequence" else changed(value)
            with self.assertRaises(ValueError):
                self.evaluate(copy)
        for mutation in ("duplicate", "swap", "delete", "wrong_tag", "boolean_index"):
            copy = deepcopy(self.snapshots)
            group = copy[3]["sets"][0]["records"]
            if mutation == "duplicate":
                group[1] = group[0]
            elif mutation == "swap":
                group.reverse()
            elif mutation == "delete":
                group.pop()
            elif mutation == "wrong_tag":
                group[0]["proof"]["collection"] = "services"
            else:
                group[0]["proof"]["entry"]["path"]["index"] = False
            with self.assertRaises(ValueError):
                self.evaluate(copy)
        for raw in (self.raw[:-1], self.raw + b"{}", self.prefix):
            with self.assertRaises(ValueError):
                maps.audit(raw, require_empty_top=self.strict)

    def test_explicit_empty_format(self):
        with self.assertRaises(ValueError):
            maps.audit(self.raw, require_empty_top=not self.strict)
        for i, table in ((0, 1), (5, 0), (5, 1), (6, 1)):
            copy = deepcopy(self.snapshots)
            group = copy[i]["sets"][table]
            if self.strict:
                proof = group.pop("empty_top")
                with self.assertRaises(ValueError):
                    self.evaluate(copy)
                for field in ("count", "index", "depths", "counts", "siblings"):
                    wrong = group["empty_top"] = deepcopy(proof)
                    path = wrong["path"]
                    if field in ("count", "index"):
                        path[field] += 1
                    elif field == "siblings":
                        path[field][0] = changed(path[field][0])
                    else:
                        path[field][0] += 1
                    with self.assertRaises(ValueError):
                        self.evaluate(copy)
                wrong = group["empty_top"] = deepcopy(proof)
                currency = bytes.fromhex(copy[i]["currency"])
                tag = copy[i]["domain"] + "/" + group["name"]
                empty = maps.tagged("RLD-MAP-PREFIX-EMPTY-1", currency, tag)
                wrong["entry"]["value"] = maps.tagged("RLD-MAP-PREFIX-ROOT-1", currency, tag, 1, empty).hex()
            else:
                group["empty_top"] = copy[i]["sets"][2]["records"][0]["proof"]["top"]
            with self.assertRaises(ValueError):
                self.evaluate(copy)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("trace", type=Path)
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--require-empty-top", action="store_true")
    args = parser.parse_args()
    Trace.source = args.trace
    Trace.reference = maps.read(args.reference, maps.PREFIX) if args.reference else None
    Trace.report = maps.parse(maps.read(args.report, 16384)) if args.report else None
    Trace.strict = args.require_empty_top
    unittest.main(argv=[sys.argv[0], "-v"])
