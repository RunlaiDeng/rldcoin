"""Build the isolated host with a single TLS 1.3 hybrid key exchange.

The current service already verifies the certificate chain, hostname and DER
pin. Keep these checks in peer_client for the CLI and all Rust peers. Hybrid
key agreement does not change the classical certificate signature scheme.
"""
from pathlib import Path


_PROVIDER = """fn hybrid_provider() -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs;
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    provider
}

"""


def _once(text, anchor, replacement):
    if text.count(anchor) != 1:
        raise ValueError(f"unexpected TLS source at {anchor[:60]!r}")
    return text.replace(anchor, replacement)


def _between(text, start, after, replacement):
    if text.count(start) != 1 or text.count(after) != 1:
        raise ValueError("unexpected TLS boundary")
    lo = text.index(start)
    hi = text.index(after, lo)
    return text[:lo] + replacement + text[hi:]


def apply(root: Path):
    """Transform only a fresh V5 working copy. No negotiable fallback."""
    if root.resolve() == Path(__file__).resolve().parents[3]:
        raise ValueError("refusing to modify the source checkout")
    manifest = root / "crates/node/Cargo.toml"
    node = root / "crates/node/src/service.rs"
    cli = root / "crates/cli/src/main.rs"
    features = _once(manifest.read_text(), 'features = ["ring", "std"]',
                     'features = ["ring", "aws_lc_rs", "std"]')
    service = node.read_text()
    if service.count("rustls::crypto::ring::default_provider()") != 2:
        raise ValueError("expected a single TLS client and server")
    service = service.replace("rustls::crypto::ring::default_provider()", "hybrid_provider()")
    service = _once(service, "pub fn peer_client(", _PROVIDER + "pub fn peer_client(")
    service = _once(service, ".use_preconfigured_tls(tls)", ".use_preconfigured_tls(tls)\n        .no_proxy()")
    service = _between(service, "        ensure!(\n            config.listen.ip().is_loopback()",
                       "    }\n}\n\n#[cfg(test)]\nmod startup_tests",
                       '        anyhow::bail!("V5 listeners require TLS 1.3 certificate and key")\n')
    main = _between(cli.read_text(), "    ensure!(\n        api.tls_certificate.is_none()",
                    "}\nasync fn response(mut response:",
                    '    anyhow::bail!("V5 requires pinned HTTPS with --tls-certificate and --tls-pin")\n')
    main = _once(main, "Explicit node URL (unencrypted HTTP only on a literal loopback address)",
                 "Pinned HTTPS node URL (TLS 1.3, X25519MLKEM768)")
    main = _once(main, "optional TLS certificate", "required TLS certificate")
    manifest.write_text(features)
    node.write_text(service)
    cli.write_text(main)
