#!/usr/bin/env python3
"""Local SQLite write-contention acceptance for the existing synthetic fixture."""

from contextlib import closing
from pathlib import Path
import tempfile
import unittest

from preauthorization_durable_fixture import (
    ATOMS,
    FEE_RESERVE,
    INITIAL,
    ORDER_AMOUNT,
    TECHNICAL_PAUSE,
    create_synthetic_store,
    open_research_store,
    run_one,
)


class BusyBoundary(unittest.TestCase):
    def test_committed_read_remains_available_and_busy_writer_does_not_debit(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "synthetic.db"
            create_synthetic_store(path)
            code, opening = run_one(path, "status")
            self.assertEqual(code, 0)
            self.assertEqual(opening["budget"], INITIAL)
            self.assertEqual(opening["reserve"], FEE_RESERVE)
            with closing(open_research_store(path)) as holder:
                holder.execute("BEGIN IMMEDIATE")
                try:
                    # A local service owns the writer lock throughout both
                    # separate workers. A status read has no write requirement.
                    self.assertEqual(run_one(path, "status"), (0, opening))
                    self.assertEqual(
                        run_one(path, "pay"),
                        (4, {"result": TECHNICAL_PAUSE}),
                    )
                    self.assertEqual(run_one(path, "status"), (0, opening))
                finally:
                    holder.execute("ROLLBACK")
            self.assertEqual(run_one(path, "pay"), (0, {"result": "paid"}))
            code, paid = run_one(path, "status")
            self.assertEqual(code, 0)
            self.assertEqual(
                (paid["budget"], paid["reserve"], paid["fees"], paid["balances"]),
                (40 * ATOMS, FEE_RESERVE - 1, 1, {"merchant-x": ORDER_AMOUNT}),
            )
            self.assertEqual(paid["orders"]["order-x"][2], "paid")
            self.assertEqual(paid["orders"]["order-y"][2], "open")
            self.assertEqual(run_one(path, "pay"), (0, {"result": "already_paid"}))
            self.assertEqual(run_one(path, "status"), (0, paid))


if __name__ == "__main__":
    unittest.main(verbosity=2)
