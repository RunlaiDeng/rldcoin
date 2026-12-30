#!/usr/bin/env python3
"""Synthetic SQLite C03/C04 fixture. No chain, network, keys or real assets."""
from collections import Counter
from contextlib import closing
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ATOMS = 10**24
CAP = 4_096_000_000 * ATOMS
INITIAL = 100 * ATOMS
FEE_RESERVE = 4  # Synthetic atoms, not a fee rate.
ORDER_AMOUNT = 60 * ATOMS
SCHEMA = "rld-preauth-disk-fixture-v1"
DOMAIN = "research-B"
TECHNICAL_PAUSE = "paused_missing_or_inconsistent_local_evidence"
RECEIVERS = {"order-x": "merchant-x", "order-y": "merchant-y"}
ATOM_RE = re.compile(r"0|[1-9][0-9]{0,33}", re.ASCII)


class EvidencePause(Exception):
    """No authoritative local fixture state can be recovered safely."""


def check(test, explanation):
    if not test:
        raise EvidencePause(explanation)


def atoms(raw):
    check(type(raw) is str and ATOM_RE.fullmatch(raw), "invalid atom encoding")
    value = int(raw)
    check(value <= CAP, "amount outside fixture bound")
    return value


def create_synthetic_store(path):
    path = path.resolve()
    if path.exists():
        raise EvidencePause("never reset an existing fixture")
    with closing(sqlite3.connect(path, timeout=6, isolation_level=None)) as db:
        check(db.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal", "requires WAL")
        db.execute("PRAGMA synchronous=FULL")
        db.executescript("""
            BEGIN IMMEDIATE;
            CREATE TABLE ledger (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1), schema_tag TEXT NOT NULL,
                domain TEXT NOT NULL, budget TEXT NOT NULL, reserve TEXT NOT NULL,
                fees TEXT NOT NULL);
            CREATE TABLE orders (
                id TEXT PRIMARY KEY, recipient TEXT NOT NULL, amount TEXT NOT NULL,
                terminal TEXT NOT NULL CHECK(terminal IN ('open','paid','revoked')));
            CREATE TABLE balances (recipient TEXT PRIMARY KEY, amount TEXT NOT NULL);
        """)
        db.execute("INSERT INTO ledger VALUES(1,?,?,?,?,?)",
                   (SCHEMA, DOMAIN, str(INITIAL), str(FEE_RESERVE), "0"))
        for oid, recipient in RECEIVERS.items():
            db.execute("INSERT INTO orders VALUES(?,?,?,'open')",
                       (oid, recipient, str(ORDER_AMOUNT)))
        db.execute("COMMIT")


def open_research_store(path):
    # Read/write existing only: never resurrect budget by creating a new
    # database when an old decision or the database itself is unavailable.
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=rw",
                         uri=True, timeout=6, isolation_level=None)
    try:
        db.execute("PRAGMA busy_timeout=6000")
        db.execute("PRAGMA synchronous=FULL")
        check(db.execute("PRAGMA journal_mode").fetchone()[0] == "wal", "not the checked WAL fixture")
        return db
    except BaseException:
        db.close()
        raise


def snapshot(db):
    rows = db.execute("SELECT singleton,schema_tag,domain,budget,reserve,fees FROM ledger").fetchall()
    check(len(rows) == 1 and rows[0][:3] == (1, SCHEMA, DOMAIN), "unknown local store")
    budget, reserve, fees = map(atoms, rows[0][3:])
    rows = db.execute("SELECT id,recipient,amount,terminal FROM orders").fetchall()
    orders = {oid: (who, atoms(amount), terminal) for oid, who, amount, terminal in rows}
    check(len(orders) == len(rows), "duplicate authorization records")
    check(set(orders) == set(RECEIVERS), "incomplete authorizations")
    expected = {}
    paid = 0
    for oid, (who, amount, terminal) in orders.items():
        check((who, amount) == (RECEIVERS[oid], ORDER_AMOUNT), "changed established terms")
        check(terminal in ("open", "paid", "revoked"), "unknown terminal")
        if terminal == "paid":
            expected[who] = expected.get(who, 0) + amount
            paid += 1
    rows = db.execute("SELECT recipient,amount FROM balances").fetchall()
    actual = {who: atoms(amount) for who, amount in rows}
    check(len(actual) == len(rows), "duplicate balance records")
    check(actual == expected, "balances disagree with local terminal records")
    check(budget + sum(actual.values()) == INITIAL, "principal not conserved")
    check(reserve + fees == FEE_RESERVE and paid == fees, "fees not conserved")
    return {"budget": budget, "reserve": reserve, "fees": fees, "orders": orders, "balances": actual}


def decide(path, action, oid, claimant, requested, target, crash):
    # All inputs are synthetic, including the fixture's local confirmation.
    # This is not authentication, a signing endpoint or a public service.
    with closing(open_research_store(path)) as db:
        db.execute("BEGIN" if action == "status" else "BEGIN IMMEDIATE")
        before = snapshot(db)
        if action == "status":
            db.execute("COMMIT")
            return {"result": "local_fixture_snapshot", **before}
        if action == "remote-queued-revoke":
            db.execute("COMMIT")
            return {"result": "remote_queued_only"}
        if target != DOMAIN or oid not in before["orders"]:
            db.execute("COMMIT")
            return {"result": "outside_local_authorization"}
        who, amount, terminal = before["orders"][oid]
        if (claimant, requested) != (who, amount):
            db.execute("COMMIT")
            return {"result": "changed_terms"}
        if terminal == "paid":
            db.execute("COMMIT")
            return {"result": "already_paid"}
        if terminal == "revoked":
            db.execute("COMMIT")
            return {"result": "already_revoked"}
        if action == "revoke":
            db.execute("UPDATE orders SET terminal='revoked' WHERE id=?", (oid,))
            result = "revoked"
        else:
            check(action == "pay", "unknown fixture action")
            if before["budget"] < amount or before["reserve"] < 1:
                db.execute("COMMIT")
                return {"result": "insufficient_budget_or_fee"}
            db.execute("UPDATE ledger SET budget=?,reserve=?,fees=? WHERE singleton=1",
                       (str(before["budget"]-amount), str(before["reserve"]-1), str(before["fees"]+1)))
            db.execute("INSERT INTO balances VALUES(?,?) ON CONFLICT(recipient) DO UPDATE SET amount=excluded.amount",
                       (who, str(before["balances"].get(who, 0)+amount)))
            db.execute("UPDATE orders SET terminal='paid' WHERE id=?", (oid,))
            result = "paid"
        snapshot(db)
        if crash == "before-commit":
            # Only the fixture worker can reach the hook; no exception cleanup,
            # process-shutdown handlers or application rollback execute.
            from os import _exit
            _exit(71)
        db.execute("COMMIT")
        if crash == "after-commit":
            from os import _exit
            _exit(72)
        return {"result": result}


def worker(path, action, oid, who, amount, target, crash):
    print("READY", flush=True)
    check(sys.stdin.readline() == "go\n", "closed in-process test barrier")
    try:
        print(json.dumps(decide(Path(path), action, oid, who, atoms(amount), target, crash), sort_keys=True))
    except (sqlite3.DatabaseError, EvidencePause, OSError):
        print(json.dumps({"result": TECHNICAL_PAUSE}))
        return 4
    return 0


def command(path, action, oid="order-x", who=None, amount=ORDER_AMOUNT, target=DOMAIN, crash="none"):
    if who is None:
        who = RECEIVERS.get(oid, "")
    options = ["-O"] * sys.flags.optimize
    if sys.dont_write_bytecode:
        options.append("-B")
    return [sys.executable, *options, str(Path(__file__).resolve()), "--worker", str(path),
            action, oid, who, str(amount), target, crash]


def run_one(*args, **kwargs):
    completed = subprocess.run(command(*args, **kwargs), input="go\n", text=True,
                               capture_output=True, timeout=12, check=False)
    lines = completed.stdout.splitlines()
    if lines == ["READY"] and completed.returncode in (71, 72):
        return completed.returncode, None
    if (len(lines) != 2 or lines[0] != "READY"):
        raise AssertionError((completed.returncode, lines, completed.stderr))
    return completed.returncode, json.loads(lines[1])


def race(commands):
    ps = [subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
          for args in commands]
    try:
        for p in ps:
            if p.stdout.readline() != "READY\n":
                raise AssertionError("child did not reach the barrier")
        for p in ps:
            p.stdin.write("go\n")
            p.stdin.flush()
        outcomes = []
        for p in ps:
            output, err = p.communicate(timeout=12)
            if p.returncode != 0:
                raise AssertionError((p.returncode, output, err))
            outcomes.append(json.loads(output)["result"])
        return Counter(outcomes)
    finally:
        for p in ps:
            if p.poll() is None:
                p.kill()
                p.communicate()


class DurableCases(unittest.TestCase):
    def test_full_issuance_precision(self):
        self.assertEqual(atoms(str(CAP)), CAP)
        with self.assertRaises(EvidencePause):
            atoms(str(CAP + 1))

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "synthetic.db"
        create_synthetic_store(self.db)

    def result(self, action, **kwargs):
        code, response = run_one(self.db, action, **kwargs)
        self.assertEqual(code, 0)
        return response

    def totals(self, budget, reserve, fees, balance):
        result = self.result("status")
        self.assertEqual((result["budget"], result["reserve"], result["fees"]), (budget, reserve, fees))
        self.assertEqual(sum(result["balances"].values()), balance)
        return result

    def test_real_processes_contend_for_one_budget_then_cold_retry(self):
        outcomes = race([command(self.db, "pay", "order-x"), command(self.db, "pay", "order-y")])
        self.assertEqual(outcomes, Counter({"paid": 1, "insufficient_budget_or_fee": 1}))
        initial = self.totals(40*ATOMS, 3, 1, ORDER_AMOUNT)
        winner, = [oid for oid, row in initial["orders"].items() if row[2] == "paid"]
        self.assertEqual(self.result("pay", oid=winner)["result"], "already_paid")
        self.assertEqual(initial, self.totals(40*ATOMS, 3, 1, ORDER_AMOUNT))

    def test_concurrent_duplicate_claim_and_wrong_domain_share_no_new_debit(self):
        self.assertEqual(self.result("pay", target="research-S")["result"], "outside_local_authorization")
        self.totals(INITIAL, FEE_RESERVE, 0, 0)
        outcomes = race([command(self.db, "pay"), command(self.db, "pay")])
        self.assertEqual(outcomes, Counter({"paid": 1, "already_paid": 1}))
        committed = self.totals(40*ATOMS, 3, 1, ORDER_AMOUNT)
        self.assertEqual(self.result("pay", target="research-S")["result"], "outside_local_authorization")
        self.assertEqual(committed, self.totals(40*ATOMS, 3, 1, ORDER_AMOUNT))

    def test_missing_claimant_and_unknown_order_cannot_use_default_terms(self):
        opening = self.result("status")
        for action in ("pay", "revoke"):
            with self.subTest(action=action):
                self.assertEqual(self.result(action, who="")["result"], "changed_terms")
                self.assertEqual(self.result(action, oid="other")["result"], "outside_local_authorization")
                self.assertEqual(self.result("status"), opening)

    def test_death_before_commit_does_not_leave_partial_balance_or_fee(self):
        self.assertEqual(run_one(self.db, "pay", crash="before-commit"), (71, None))
        self.totals(INITIAL, FEE_RESERVE, 0, 0)
        self.assertEqual(self.result("pay")["result"], "paid")
        self.totals(40*ATOMS, 3, 1, ORDER_AMOUNT)

    def test_death_after_commit_before_ack_does_not_repeat_any_effect(self):
        self.assertEqual(run_one(self.db, "pay", crash="after-commit"), (72, None))
        committed = self.totals(40*ATOMS, 3, 1, ORDER_AMOUNT)
        self.assertEqual(self.result("pay")["result"], "already_paid")
        self.assertEqual(self.result("pay", amount=ORDER_AMOUNT+1)["result"], "changed_terms")
        self.assertEqual(committed, self.totals(40*ATOMS, 3, 1, ORDER_AMOUNT))

    def test_remote_queued_revocation_cannot_replace_locally_final_decision(self):
        self.assertEqual(self.result("remote-queued-revoke")["result"], "remote_queued_only")
        self.totals(INITIAL, FEE_RESERVE, 0, 0)
        self.assertEqual(self.result("pay")["result"], "paid")
        self.assertEqual(self.result("revoke")["result"], "already_paid")
        self.totals(40*ATOMS, 3, 1, ORDER_AMOUNT)
        self.assertEqual(self.result("revoke", oid="order-y")["result"], "revoked")
        self.assertEqual(self.result("pay", oid="order-y")["result"], "already_revoked")
        self.totals(40*ATOMS, 3, 1, ORDER_AMOUNT)

    def test_real_local_pay_revoke_race_has_exactly_one_terminal(self):
        outcomes = race([command(self.db, "pay"), command(self.db, "revoke")])
        if outcomes == Counter({"paid": 1, "already_paid": 1}):
            self.assertEqual(self.totals(40*ATOMS, 3, 1, ORDER_AMOUNT)["orders"]["order-x"][2], "paid")
        else:
            self.assertEqual(outcomes, Counter({"revoked": 1, "already_revoked": 1}))
            self.assertEqual(self.totals(INITIAL, FEE_RESERVE, 0, 0)["orders"]["order-x"][2], "revoked")

    def test_missing_or_inconsistent_cold_state_pauses_instead_of_reset(self):
        missing = Path(self.temp.name) / "unavailable.db"
        self.assertEqual(run_one(missing, "pay"), (4, {"result": TECHNICAL_PAUSE}))
        self.assertFalse(missing.exists())
        self.assertEqual(self.result("pay")["result"], "paid")
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("DELETE FROM balances")  # Explicit synthetic corruption, not an API.
            db.commit()
        self.assertEqual(run_one(self.db, "pay"), (4, {"result": TECHNICAL_PAUSE}))

    def test_conflicting_cold_order_rows_cannot_overwrite_a_revocation(self):
        # Simulate an incorrect restore without the fixture's primary key.
        with closing(sqlite3.connect(self.db)) as db:
            db.executescript("""
                ALTER TABLE orders RENAME TO original;
                CREATE TABLE orders AS
                    SELECT id,recipient,amount,'revoked' AS terminal FROM original WHERE id='order-x'
                    UNION ALL SELECT * FROM original;
            """)
        for action in ("status", "pay", "revoke"):
            self.assertEqual(run_one(self.db, action), (4, {"result": TECHNICAL_PAUSE}))
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT budget,fees FROM ledger").fetchone(), (str(INITIAL), "0"))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM balances").fetchone(), (0,))

    def test_duplicate_cold_balances_cannot_hide_in_a_snapshot(self):
        self.assertEqual(self.result("pay")["result"], "paid")
        with closing(sqlite3.connect(self.db)) as db:
            db.executescript("""
                ALTER TABLE balances RENAME TO original;
                CREATE TABLE balances AS SELECT * FROM original UNION ALL SELECT * FROM original;
            """)
        for action in ("status", "pay"):
            self.assertEqual(run_one(self.db, action), (4, {"result": TECHNICAL_PAUSE}))


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--worker":
        sys.exit(worker(*sys.argv[2:]))
    unittest.main(argv=[sys.argv[0]], verbosity=2)

