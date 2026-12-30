"""Pins and claim construction for a 2,048-order bridge only."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "bridge"))
import policy as base
from policy import digest, require, flow_policy, order_policy
PROFILE = "RLD-V5-BRIDGE-2048-1"

KEYS = {
    131073: "be60477a3dafacadbfd8f93a781824f34f28e1d3edddcf5c5135efb0d9d59358",
    524292: "d3a0b70161460b00419da9ec76922fa4271d3ca00ac6be08db4e19c8b59fd399",
}


def keys(directory, n, m):
    require(n in KEYS and m in flow_policy.KEYS, "unreviewed shape")
    require(digest(directory / "order.vk") == KEYS[n], "expected the 2048-order key")
    require(digest(directory / "flow.vk") == flow_policy.KEYS[m], "unrecognized payment key")
    return digest(directory / "vk")


def statement(order, flow, pins, n, m):
    require(n in KEYS, "unreviewed roster")
    fields = base.statement(order, flow, pins, n, m)[len(base.TAG):]
    return PROFILE.encode("ascii") + fields
