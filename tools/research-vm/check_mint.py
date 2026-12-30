"""Cross-implementation check of the first public Mint in a verified capture."""
from hashlib import sha256
from io import BytesIO

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from genesis import Failure, require

CONTEXT = b'RLD-V5-RESEARCH-REPLAY-MLDSA65-CBOR5'
PROTOCOL = b'\x72RLD-PAYMENT-CTRL-5'


def work_digest(currency, mint):
    """Independently derive the two tagged inputs from the signed Mint bytes."""
    def field(tag):
        prefix = b'\x84' + bytes([96 + len(tag)]) + tag + PROTOCOL + b'\x58\x20' + currency
        return sha256(prefix + b'\x59' + len(mint).to_bytes(2, 'big') + mint).digest()

    return Argon2id(salt=field(b'RLD-WORK-SALT')[:16], length=32, iterations=3,
                    lanes=1, memory_cost=65536).derive(field(b'RLD-WORK-PASSWORD'))


def check_mint(blocks, plan):
    """Read only the fixed first operation after the native full-ledger replay."""
    stream = BytesIO(blocks)

    def take(n):
        value = stream.read(n)
        require(len(value) == n, 'Truncated Mint')
        return value

    def expect(value):
        require(take(len(value)) == value, 'Unexpected Mint encoding')

    def key():
        expect(b'\x58\x20')
        return take(32)

    def number():
        tag = take(1)[0]
        require(tag <= 27, 'Expected an unsigned integer')
        if tag < 24:
            return tag
        value = int.from_bytes(take(1 << (tag - 24)), 'big')
        require(value >= (24, 256, 65536, 1 << 32)[tag - 24], 'Unexpected unsigned width')
        return value

    # [3 blocks][Committed][Batch][1 operation][Operation]
    expect(b'\x83\x84\x81\x81\x86')
    currency = key()
    op_start = stream.tell()
    domain = key()
    require(currency.hex() == plan['currency'] and domain.hex() == plan['domain'],
            'Unexpected Mint domain')
    key()  # operation nonce
    expect(b'\x82\x01\x81\x8a')  # Mint variant, one Work tuple with ten fields
    start = stream.tell()
    key()  # grant
    slot = number()
    require(key() == domain, 'Unexpected work home')
    key()  # anchor
    expect(b'\x82\x01\x81')  # single-party payout
    author = key()
    require(author.hex() == plan['parties'][0], 'Different work author')
    key()  # cover
    nonce = key()
    before_sig = stream.tell()
    expect(b'\x82')
    require(key() == author, 'Work signature key mismatch')
    expect(b'\x59' + (5263).to_bytes(2, 'big') + b'\x05\x01')
    public, signature = take(1952), take(3309)
    require(sha256(b'RLD-RESEARCH-PQ-KEY-ID-V1\x01' + public).digest() == author,
            'Wrong ML-DSA-65 key commitment')
    after_sig = stream.tell()
    mint_time = number()
    require(key() == bytes(32), 'Unexpected initial work window')
    end = stream.tell()
    expect(b'\x80\x80')  # no cover changes or additional authorizations
    context = PROTOCOL + b'\x58\x20' + currency
    operation = b'\x87\x6dRLD-OPERATION' + context + blocks[op_start:end + 1]
    require(sha256(operation).hexdigest() == plan['operations'][0], 'Different Mint operation')
    mint = b'\x8c\x68RLD-MINT' + context + blocks[start:before_sig] + blocks[after_sig:end]
    try:
        MLDSA65PublicKey.from_public_bytes(public).verify(signature, mint, CONTEXT)
    except InvalidSignature as exc:
        raise Failure('Invalid ML-DSA-65 work signature') from exc
    result = work_digest(currency, mint)
    require(result[:2] == bytes(2), 'Initial Mint misses the Argon2id target')
    return dict(slot=slot, nonce=nonce.hex(), mint_time=mint_time, digest=result.hex(),
                mint_sha256=sha256(mint).hexdigest(), signature='ML-DSA-65',
                algorithm='Argon2id', memory_kib=65536, iterations=3, lanes=1, weight=1)
