"""Guard the core protocol sources independently of local storage and service code.

The consensus baseline is e78f2b08. The chain.rs pin also covers storage
declarations, updated after removing the journal reader and migration counters.
Review any drift explicitly before updating a pin.
Do not execute a client, contact a network, or select a launch date.
"""
from hashlib import sha256
from pathlib import Path

from verify_release import CANDIDATE, MAINNET, profile

SOURCES = {
    "lib.rs": "5607cda59d7d21e9ef99b8c3162e145e36712edcf94a114ff373f6f34cd3b098",
    "pow.rs": "11bc053de0bfdfae4bd95f997ff9511c02e58a0005871dcacd61bb41c47036cf",
    "mint.rs": "7b037aeabd589e96ffa4df36fd976fc404165472288a97c9a49012f83bc70b59",
    "payment.rs": "e5732cbb773c9680b8f716e894b0a7c053130f6e1ea2c04525291ea0c71a7243",
    "payment/accounts.rs": "cd5a6a1710fae5594eeda8731b7f4196c25d00e37e27b3dd323beb7364a13e04",
    "payment/accounts/merkle.rs": "d364c51d7267af51824699708f7314de63465b0d94d95c803b7557126f3666bb",
    "signature.rs": "2b62a7bc3258594284b1b0f93f86d9882e9c06eefee4f290b061f1d162253303",
    "chain.rs": "777d8b8a7637aa676163d31968a9a9f6386d7f586e89a14ec9c55fe854ea8087",
    "chain/compact.rs": "d0ef71d1e91654b009e127dd121905ad7ff4d44301100583d127039ef40e857d",
    "branch.rs": "70a42b28dfb69164f7942046d21850434a92576f2f2b2d0211515361315a9cef",
}
# Separate, fixed test vectors. No monetary activation flags or live dates.
VECTORS = {
    CANDIDATE: ("8984d105d7a6bed58a6f9b3afb406865d0c430b2450369bdb36600bf40a554e6",
                "82d261028fcf73e4a77e1505546dab07b44fdb7402142e39af59f50a050ba673"),
    MAINNET: ("2bb76cab663856989ac67c11004e2c2445b997bcfa26d09eb0aa73377fdf48cd",
              "a8a55df1f3e0971dd76702a8d8702d3495e0943cb917cf1fb688b8679e367d5b"),
}


def verify(source=Path(__file__).resolve().parents[1] / "src"):
    changed = [name for name, expected in SOURCES.items()
               if sha256((source / name).read_bytes()).hexdigest() != expected]
    if changed:
        raise ValueError(f"frozen protocol sources changed: {', '.join(changed)}")
    for domain, vector in VECTORS.items():
        row = profile(domain, 1_900_000_000, 64, plan=domain == MAINNET)
        if row["monetary"] or (row["network"], row["genesis_state"]) != vector:
            raise ValueError(f"unexpected genesis or launch mode for {domain}")


def main():
    verify()
    print(f"Protocol freeze verified: {len(SOURCES)} sources, {len(VECTORS)} genesis vectors")


if __name__ == "__main__":
    main()
