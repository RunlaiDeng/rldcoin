"""Deterministic economic tree layout for the public paired payment.

The builder has no record data. Amounts, key prefixes, committee and CBOR
shape describe this one research route. IDs, owners, covers, sibling
digests, signed roots and the previous proof are witness or public inputs.
Every counted map is built bottom up. Opaque subtrees can occur only
outside outputs, services and counters.
"""
from hashlib import sha256
import json
from pathlib import Path
import struct

PINS = json.loads((Path(__file__).resolve().parents[1] / "evidence/paired/policy.json").read_bytes())
C = bytes.fromhex(PINS["currency"])
SRC = bytes.fromhex("2443e8c47ef6e3ba7ece1fbde160735da284f245042b2d7168778b8aaa3f5b4f")
DST = bytes.fromhex(PINS["destination"])
NAMES = ("fee_policies outputs grants segments controllers births coupon_uses families decisions "
         "redemptions services covers mints applied incidents funding resolutions counters").split()
PAY = 10**24
ZERO = bytes(32)
# Coordinates inside an authenticated SHA row: block selector, six blocks, digest.
STRIDE, PRIOR = 420, 30000


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def text(s):
    raw = s.encode("ascii")
    return (bytes([96+len(raw)]) if len(raw)<24 else bytes([120,len(raw)])) + raw


def tagged(name, n):
    return bytes([131+n])+text(name)+text("RLD-PAYMENT-CTRL-5")+b"\x58\x20"+C


def integer(n):
    if n < 24:
        return bytes([n])
    if n < 256:
        return bytes([24,n])
    if n <= 0xffffffff:
        return b"\x1a"+n.to_bytes(4,"big")
    require(n > 2**64-1, "unexpected amount width")
    v = n.to_bytes(16,"big").lstrip(b"\0")
    return bytes([194,64+len(v)])+v


def field(key):
    return list(b"\x58\x20")+list(key)


def split(entries):
    a, b = entries[0][0], entries[-1][0]
    bit = 256 - (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).bit_length()
    k = next(i for i,(key,_) in enumerate(entries) if key[bit//8] & (128 >> (bit%8)))
    prefix = (int.from_bytes(a,"big") >> (256-bit) << (256-bit)).to_bytes(32,"big")
    return bit, k, prefix


def top_keys(domain):
    return sorted((sha256(tagged("RLD-COLLECTION",2)+b"\x58\x20"+domain+text(name)).digest(), name)
                  for name in NAMES)


class Layout:
    def __init__(self, *, intermediate=False):
        self.intermediate=intermediate
        self.maximum = 127 if intermediate else 63
        self.start = 55000 if intermediate else PRIOR
        self.cache = {}
        self.rows = []
        self.equal = []
        self.high = []
        self.sources = {}
        self.siblings = []
        self.records = []
        checkpoints = ((0,SRC),(1,SRC),(2,SRC),(3,SRC),(5,DST)) if intermediate else ((4,SRC),(6,DST))
        for i, domain in checkpoints:
            self.domain(i,domain)
        require(len(self.rows) <= self.maximum, "too many hash nodes")

    def bind(self, left, right):
        require(len(left)==len(right), "relation width")
        self.equal.extend(zip(left,right))

    def free(self, name):
        return [(name,i) for i in range(32)]

    def hash(self, msg):
        if self.intermediate and tuple(msg) in self.cache:
            return self.cache[tuple(msg)]
        size = len(msg)
        blocks = (size+72)//64
        require(3<=blocks<=6, "hash size")
        padded = list(msg)+[128]+[0]*(64*blocks-size-9)+list((8*size).to_bytes(8,"big"))
        row = [0,0,0,blocks-3]+padded+[0]*(384-len(padded))
        self.rows.append(row)
        base = 256+(len(self.rows)-1)*STRIDE
        for i, part in enumerate(row):
            if type(part) is tuple:
                self.sources.setdefault(part,base+i)
        out=list(range(base+388,base+420))
        self.cache[tuple(msg)] = out
        return out

    def branch(self, tag, depth, prefix, left, nl, right, nr):
        return self.hash(list(tagged("RLD-MAP-PREFIX-NODE-1",7)+text(tag)+integer(depth))
                         +field(prefix)+field(left)+[nl]+field(right)+[nr])

    def leaf(self, tag, key, value):
        return self.hash(list(tagged("RLD-MAP-LEAF",2)+text(tag)+b"\x82")+field(key)+field(value))

    def root(self, tag, n, node):
        return self.hash(list(tagged("RLD-MAP-PREFIX-ROOT-1",3)+text(tag)+integer(n))+field(node))

    def domain(self, checkpoint, domain):
        def previous(offset,width=32):
            return list(range(self.start+offset,self.start+offset+width))
        src = checkpoint < 5
        height = checkpoint+1 if src else checkpoint-4
        outputs = ([PAY],[PAY-5],[PAY-10],[1,1,PAY-100],[1,1,PAY-100],[],[1,86])[checkpoint]
        services = ([],[5],[5,5],[5,5,1],[5,5,1],[],[])[checkpoint]
        cfg = bytes.fromhex(PINS[("source" if src else "destination")+"_configuration"])
        pos = 2288 + checkpoint*468
        self.bind(previous(pos,64),C+domain)
        self.bind(previous(pos+192),cfg)
        issued = PAY if src else 0
        for index, val in ((0,issued),(1,sum(outputs)),(2,sum(services))):
            self.bind(previous(pos+292+index*16,16),val.to_bytes(16,"big"))
        if not src:
            for index, val in ((400,86),(416,1)):
                self.bind(previous(index,16),val.to_bytes(16,"big"))

        def record(group, j, value):
            name=(checkpoint,group,j)
            def seal(raw):
                digest=self.hash(raw)
                self.records.append((name,(digest[0]-256-388)//STRIDE))
                return digest
            def key_at(offset):
                # Only the very same service persists across these heights.
                origin = (j+1,group,j) if self.intermediate and group=="services" else name
                return self.free((origin,offset))
            if group == "counters":
                pace=(b"\x85"+integer(1800000000)*2+b"\x01\x01" if src else b"\x85\x00\x00\x00\x01")
                message=(tagged("RLD-COUNTERS",6)+bytes([height,int(src and height>=4)])+integer(issued)
                         +b"\x00"+pace+b"\x58\x20"+ZERO+b"\x58\x20"+cfg)
                return ZERO,seal(message)
            is_output=group=="outputs"
            key=key_at(67 if is_output else 68)
            if not src:
                self.bind(key,previous(352 if j==0 else 320))
            head = tagged("RLD-OUTPUT",4) if is_output else tagged("RLD-SERVICE",11)
            owner = list(b"\x82\x01\x81")
            raw = list(head)+field(key)+owner+field(key_at(104 if is_output else 105))
            if is_output:
                raw += field(domain)
            else:
                raw += field(DST if j==1 else SRC)+field(ZERO if j==2 else key_at(173))
            raw += [129,130]+field(key_at(174 if is_output else 209))+list(integer(value))
            if not is_output:
                raw += [1,1]+owner+field(key_at(249))+owner+field(key_at(286))
                raw += list(integer(100 if j==2 else 50))+field(key_at(322))
            return key,seal(raw)

        groups = {}
        for group, amounts in (("outputs",outputs),
                               ("services",services),("counters",[issued])):
            tag = domain.hex()+"/"+group
            records = [record(group,j,a) for j,a in enumerate(amounts)]
            leaves = [self.leaf(tag,key,record_id) for key,record_id in records]
            if not records:
                tree=self.hash(tagged("RLD-MAP-PREFIX-EMPTY-1",1)+text(tag))
            elif len(records)==1:
                tree=leaves[0]
            else:
                # Fixed shapes, dynamic keys. Pin all prefix bits through
                # each split, including the child's direction bit.
                if group=="services":
                    shape=[(1,0),(7,0xc4),(7,0xc6)] if len(records)==3 else [(1,0),(1,0x80)]
                    depth,inner,sub=0,6,0xc4
                else:
                    shape=[(2,0),(3,0x40),(3,0x60)] if src else [(2,0),(2,0x40)]
                    depth,inner,sub=1,2,0x40
                for (key,_),(width,value) in zip(records,shape,strict=True):
                    self.high.append((key[0],width,value))
                right = leaves[1] if len(leaves)==2 else self.branch(
                    tag,inner,bytes([sub])+ZERO[1:],leaves[1],1,leaves[2],1)
                tree=self.branch(tag,depth,ZERO,leaves[0],1,right,len(leaves)-1)
            groups[group]=self.root(tag,len(records),tree)

        top=domain.hex()+"/state"
        def build(entries):
            if len(entries)==1:
                key,name=entries[0]
                return self.leaf(top,key,groups[name])
            depth,k,prefix=split(entries)
            def side(a,b):
                if any(n in groups for _,n in a):
                    return build(a)
                example = next(n for _,n in b if n in groups)
                token=(checkpoint,example,depth)
                self.siblings.append(token)
                return self.free(token)
            left,right=entries[:k],entries[k:]
            return self.branch(top,depth,prefix,side(left,right),k,side(right,left),len(right))
        self.bind(self.root(top,len(NAMES),build(top_keys(domain))), previous(pos+128))

    def encode(self):
        def token(x):
            return self.sources[x] if type(x) is tuple else x
        rows = [self.rows[0]]*(self.maximum-len(self.rows))
        fields = [token(x) for r in self.rows+rows for x in r]
        fields += [len(self.equal)] + [token(x) for eq in self.equal for x in eq]
        fields += [len(self.high)] + [token(x) for check in self.high for x in check]
        return struct.pack(">"+str(len(fields))+"H",*fields)

    def witness(self, states, body):
        require(len(body)==5564 and len(states)==7, "expected complete trace")
        free={}
        def group(i,g):
            return next(s for s in states[i]["sets"] if s["name"]==g)
        for token in self.siblings:
            i,g,d=token
            part=group(i,g)
            proof=part["records"][0]["proof"]["top"] if part["records"] else part["empty_top"]
            path=proof["path"]
            free[token]=bytes.fromhex(path["siblings"][path["depths"].index(d)])
        for k in self.sources:
            token,index=k
            if token in free:
                continue
            (i,g,j),offset=token
            free[token]=bytes(group(i,g)["records"][j]["raw"][offset:offset+32])
        result=bytearray()
        def resolve(item):
            if type(item) is tuple:
                return free[item[0]][item[1]]
            if item<256:
                return item
            if item>=self.start:
                return body[item-self.start]
            return result[item-256]
        for row in self.rows:
            data=bytes(map(resolve,row))
            end=4+(data[3]+3)*64
            size=int.from_bytes(data[end-8:end],"big")//8
            result.extend(data+sha256(data[4:4+size]).digest())
        for (i,g,j),r in self.records:
            raw=bytes(group(i,g)["records"][j]["raw"])
            require(result[STRIDE*r+4:STRIDE*r+4+len(raw)]==raw, f"unexpected {g} record")
        for a,b in self.equal:
            require(resolve(a)==resolve(b), "state root, policy or amount mismatch")
        for a,n,v in self.high:
            require(resolve(a) >> (8-n)==v >> (8-n), "wrong branch prefix")
        return bytes(result)+bytes(result[:STRIDE])*(self.maximum-len(self.rows))
