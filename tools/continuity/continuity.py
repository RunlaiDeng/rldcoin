"""Check a council succession against independent RLD research replay reports."""
import argparse
import json
from pathlib import Path
import sys
import time

from economy import simulate
import governance as gov


def save(path, record):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(record, stream, indent=2, sort_keys=True)
        stream.write("\n")


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="action", required=True)
    fingerprint = commands.add_parser("fingerprint", help="canonical ID for independent comparison")
    fingerprint.add_argument("record", type=Path)
    budget = commands.add_parser("budget", help="zero-issuance stress test")
    budget.add_argument("plan", type=Path)
    budget.add_argument("--details", action="store_true")
    for action in ("observe", "check", "confirm"):
        p = commands.add_parser(action)
        p.add_argument("--head", required=True, help="independently retained current council ID")
        for name in ("current", "proposal", "evidence", "out"):
            p.add_argument("--" + name, type=Path, required=True)
        if action == "observe":
            continue
        p.add_argument("--checkpoint", required=True, help="trusted pre-handoff checkpoint")
        p.add_argument("--notice-id", required=True, help="pinned local notice ID")
        for name in ("notice", "votes", "draft", "before"):
            p.add_argument("--" + name, type=Path, required=True)
        if action == "confirm":
            p.add_argument("--receipt", type=Path, required=True)
            p.add_argument("--receipt-id", required=True)
            p.add_argument("--after", type=Path, required=True)
            p.add_argument("--tip", type=Path, required=True)
            p.add_argument("--confirmed-checkpoint", required=True)
    return cli


def run(args):
    if args.action == "fingerprint":
        return {"id": gov.digest(gov.load(args.record))}
    if args.action == "budget":
        plan = gov.load(args.plan)
        gov.fields(plan, ("policy", "scenario"), "budget plan")
        result = simulate(plan["policy"], plan["scenario"])
        rows = result["periods"] if args.details else result.pop("periods")
        result["first_month_recurring_transactions"] = rows[0]["minimum_recurring_transactions"]
        result["last_month_recurring_transactions"] = rows[-1]["minimum_recurring_transactions"]
        return result

    current = gov.load(args.current)
    proposal = gov.load(args.proposal)
    common = (current, args.head, proposal, args.evidence)
    if args.action == "observe":
        summary = gov.inspect(*common)
        notice = dict(proposal=gov.digest(proposal), first_seen=int(time.time()))
        earliest, expiry = gov.publication_window(proposal, notice["first_seen"])
        save(args.out, notice)
        return dict(notice_id=gov.digest(notice), notice=notice, forecast=summary,
                    earliest_check=earliest, expires_at=expiry,
                    statements={side: {role: gov.message(proposal, side, role).decode("ascii")
                                       for role in gov.BOARDS} for side in gov.SIDES})

    notice = gov.load(args.notice)
    gov.require(gov.digest(notice) == args.notice_id, "untrusted notice")
    before = gov.load(args.before)
    now = int(time.time())
    if args.action == "confirm":
        receipt = gov.load(args.receipt)
        gov.require(type(receipt) is dict and gov.digest(receipt) == args.receipt_id,
                    "untrusted preflight receipt")
        checked = gov.uint(receipt.get("checked_at"))
        gov.require(checked <= now, "receipt from the future")
    else:
        checked = now
    review = gov.preflight(*common, notice, gov.load(args.votes), gov.load(args.draft),
                           before, args.checkpoint, checked)
    if args.action == "check":
        save(args.out, review)
        return dict(receipt_id=gov.digest(review), preflight=review, committed=False)
    gov.require(gov.digest(review) == args.receipt_id, "preflight inputs changed")
    successor = gov.successor(current, proposal, review, gov.load(args.after),
                              args.confirmed_checkpoint, before, gov.raw(args.tip))
    save(args.out, successor)
    return dict(next_head=gov.digest(successor), generation=successor["generation"],
                checkpoint=successor["checkpoint"])


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        report = run(args)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 2 if report.get("first_shortfall_period") else 0
    except (ValueError, OSError, RecursionError) as exc:
        print(f"Rejected: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
