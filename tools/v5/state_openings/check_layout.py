"""Replay the static byte constraints over actual economic witnesses without a prover."""
from hashlib import sha256
from pathlib import Path
import argparse
import struct

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import layout
import audit_maps as maps
from layout import require, PRIOR, STRIDE


def check(code, body, witness, *, rows=63, start=PRIOR):
    require(len(body)==5564 and len(witness)==STRIDE*rows,"witness length")
    def at(token):
        if token < 256:
            return token
        if token >= start:
            return body[token-start]
        return witness[token-256]
    stream=iter(struct.unpack(">"+str(len(code)//2)+"H",code))
    for i in range(rows):
        message=witness[i*STRIDE:(i+1)*STRIDE]
        require(message[:388]==bytes(at(next(stream)) for _ in range(388)), "preimage mismatch")
        size=int.from_bytes(message[:4],"big")
        require(size < 4, "wrong length selector")
        end=4+64*(size+3)
        padding=int.from_bytes(message[end-8:end],"big")
        require(padding % 8 == 0, "partial byte")
        n=padding//8
        actual=message[4:4+n]
        require(n < end-12 and message[4+n:end-8]==b"\x80"+bytes(end-n-13)
                and not any(message[end:388]),"noncanonical padding")
        require(sha256(actual).digest()==message[388:],"wrong record hash")
    for _ in range(next(stream)):
        require(at(next(stream))==at(next(stream)), "unbound root or record")
    for _ in range(next(stream)):
        x,n,v=at(next(stream)),next(stream),next(stream)
        require(x>>(8-n)==v>>(8-n),"wrong direction")
    require(next(stream,None) is None,"trailing code")


def run(data,report,*,intermediate=False):
    doc=maps.audit(data,report=report,require_empty_top=True)
    # Only the fields consumed by this layer. The actual prior proof is
    # mandatory in rld-economic and is checked recursively in the circuit.
    body=bytearray(5564)
    amounts=doc["amounts"]
    body[320:384]=bytes.fromhex(amounts["recipient_output"]+amounts["destination_fee_output"])
    body[400:416]=(86).to_bytes(16,"big")
    body[416:432]=(1).to_bytes(16,"big")
    body[2288:]=data[maps.OPENINGS:maps.PREFIX]
    program=layout.Layout(intermediate=intermediate)
    code=program.encode()
    w=bytearray(program.witness(maps.parse(data[maps.PREFIX:]),body))
    check(code,body,w,rows=program.maximum,start=program.start)
    changes=0
    tips=[0,1,2,3,5] if intermediate else [4,6]
    ids=[415,431] if intermediate else [320,352,415,431]
    for region, offsets in ((w,[i*STRIDE+j for i in range(program.maximum) for j in (3,4,387,388)]),
                           (body,ids+[2288+i*468+j for i in tips
                                                    for j in (0,32,128,192,307,323,339)])):
        for index in offsets:
            region[index]^=1
            try:
                check(code,body,w,rows=program.maximum,start=program.start)
            except ValueError:
                changes+=1
            else:
                raise ValueError("accepted modified witness")
            finally:
                region[index]^=1
    return dict(layout_sha256=sha256(code).hexdigest(),unique_hashes=len(program.rows),
                rows=len(w)//STRIDE, rejected_changes=changes, host_check_only=True)


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    ap.add_argument("trace",type=Path)
    ap.add_argument("report",type=Path)
    ap.add_argument("--intermediate",action="store_true")
    args=ap.parse_args()
    print(layout.json.dumps(run(maps.read(args.trace,maps.LIMIT),maps.parse(maps.read(args.report,16384)),intermediate=args.intermediate),indent=2))
