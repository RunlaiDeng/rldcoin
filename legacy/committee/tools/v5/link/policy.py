"""Join locally derived BRIDGE-2048 and MERKLE statements for LINK-1.

The zero-based row must come from the same trusted sorted admission stream.
The child verifiers and the link circuit still have to authenticate the data.
"""
from struct import Struct

TAG = b"RLD-V5-LINK-1"
COMBINED = b"RLD-V5-BRIDGE-2048-1"
MEMBERSHIP = b"RLD-V5-MERKLE-1"
GOLDILOCKS = 0xFFFFFFFF00000001


def _fields(raw, tag, layout):
    if (not isinstance(raw, bytes) or len(raw) != len(tag) + layout.size
            or not raw.startswith(tag)):
        raise ValueError("unexpected child claim type or length")
    return layout.unpack_from(raw, len(tag))


def statement(combined: bytes, membership: bytes, index: int) -> bytes:
    c = _fields(combined, COMBINED, Struct(">69Q"))
    m = _fields(membership, MEMBERSHIP, Struct(">58I"))
    if max(c) >= GOLDILOCKS:
        raise ValueError("noncanonical field element")
    if c[8] != 0 or c[9] not in (131073, 524292) or c[24] not in (2, 4, 8, 16):
        raise ValueError("unsupported combined shape")
    if type(index) is not int or not 0 <= index < c[9]:
        raise ValueError("sorted row outside inventory")
    for start in (10, 15):
        edge = c[start:start+5]
        if not any(edge) or edge[0] >= 1 << 32 or max(edge[1:]) >= 1 << 56:
            raise ValueError("noncanonical inventory endpoint")
    if c[10:15] >= c[15:20]:
        raise ValueError("unordered inventory endpoints")
    for start in (0, 37, 45, 53, 61):
        identifier = c[start:start+8]
        if not any(identifier) or max(identifier) >= 1 << 32:
            raise ValueError("noncanonical combined identifier")
    if m[32] > 1 or m[33] >= 65536:
        raise ValueError("invalid pool or slot")
    for start in (0, 8, 16, 24, 34, 42, 50):
        if not any(m[start:start+8]):
            raise ValueError("zero membership identifier")
    if c[37:61] != m[:24] or c[:8] != m[50:58]:
        raise ValueError("different admission descriptor or journal")
    return TAG + Struct(">128Q").pack(*c, *m, index)
