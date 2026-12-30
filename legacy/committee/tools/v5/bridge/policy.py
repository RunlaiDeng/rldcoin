"""Trusted inputs to a joint ORDER-2 + FLOW-1 statement."""
import hashlib
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import flow_policy
import order_policy

TAG = b"RLD-V5-BRIDGE-1"


def require(good, message):
    if not good:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def keys(directory, n, m):
    require(n in order_policy.KEYS and m in flow_policy.KEYS, "unreviewed child shape")
    require(digest(directory / "order.vk") == order_policy.KEYS[n], "unrecognized order compiler")
    require(digest(directory / "flow.vk") == flow_policy.KEYS[m], "unrecognized flow compiler")
    return digest(directory / "vk")


def statement(order, flow, pins, n, m):
    require(n in order_policy.KEYS and m in flow_policy.KEYS, "unreviewed child shape")
    require(len(pins) == 4, "currency, home, configuration and tip required")
    ids = [bytes.fromhex(flow_policy.check_id(x)) for x in pins]
    header = b"\x85\x78\x1eRLD-PUBLIC-INVENTORY-ADMISSION\x72RLD-PAYMENT-CTRL-5"
    journal = header + b"".join(b"\x58\x20" + x for x in ids[:3])
    require(len(journal) == 154, "journal framing")

    def limbs(raw):
        return b"".join(bytes(4) + raw[i:i+4] for i in range(0, len(raw), 4))

    prefix = order_policy.TAG + limbs(hashlib.sha256(journal).digest()) + bytes(8) + n.to_bytes(8, "big")
    require(order.startswith(prefix) and len(order) == len(order_policy.TAG) + 192, "order policy")
    require(flow.startswith(flow_policy.TAG + m.to_bytes(8, "big"))
            and len(flow) == len(flow_policy.TAG) + 104, "flow policy")
    return TAG + order[len(order_policy.TAG):] + flow[len(flow_policy.TAG):] + limbs(b"".join(ids))
