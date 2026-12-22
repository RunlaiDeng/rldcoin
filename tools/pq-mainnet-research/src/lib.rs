//! Only public NIST sample verification. No RLD wallet, signing, or nodes.
#[cfg(test)]
mod tests {
    use libcrux_ml_dsa::ml_dsa_65::{portable, MLDSA65Signature, MLDSA65VerificationKey};
    use std::{fs::File, hint::black_box, io::Read, time::Instant};

    const PK: usize = 1952;
    const SIG: usize = 3309;
    const MAX_MSG: usize = 8192;
    const MAX_CONTEXT: usize = 255;
    const MAX_FIXTURE: u64 = 512 * 1024;

    fn verify(pk: &[u8], sig: &[u8], msg: &[u8], ctx: &[u8]) -> bool {
        // These are probe limits, not production consensus parameters.
        if msg.len() > MAX_MSG || ctx.len() > MAX_CONTEXT {
            return false;
        }
        let Ok(p) = <[u8; PK]>::try_from(pk) else { return false };
        let Ok(s) = <[u8; SIG]>::try_from(sig) else { return false };
        portable::verify(&MLDSA65VerificationKey::new(p), msg, ctx, &MLDSA65Signature::new(s))
            .is_ok()
    }

    #[derive(Debug)]
    struct Case {
        id: u32,
        accepted: bool,
        pk: Vec<u8>,
        sig: Vec<u8>,
        msg: Vec<u8>,
        ctx: Vec<u8>,
    }

    fn hex(s: &str) -> Vec<u8> {
        assert!(s.is_ascii() && s.len().is_multiple_of(2));
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("fixture hex"))
            .collect()
    }

    fn cases() -> Vec<Case> {
        let f = File::open("acvp-ml-dsa65-pure.tsv").expect("generate fixture with extract_vectors.py");
        let mut tsv = String::new();
        f.take(MAX_FIXTURE + 1).read_to_string(&mut tsv).expect("fixture UTF-8");
        assert!(tsv.len() as u64 <= MAX_FIXTURE);
        let rv: Vec<_> = tsv.lines().map(|line| {
            let fields: Vec<_> = line.split('\t').collect();
            let [id, expected, pk, sig, msg, ctx] = fields.as_slice() else {
                panic!("fixture columns");
            };
            assert!(matches!(*expected, "1" | "0"));
            Case { id: id.parse().expect("case ID"), accepted: *expected == "1",
                pk: hex(pk), sig: hex(sig), msg: hex(msg), ctx: hex(ctx) }
        }).collect();
        assert_eq!(rv.iter().map(|c| c.id).collect::<Vec<_>>(), (31..=45).collect::<Vec<_>>());
        assert_eq!(rv.iter().filter(|c| c.accepted).count(), 3);
        rv
    }

    #[test]
    fn nist_acvp_pure_external_samples() {
        for case in cases() {
            assert_eq!(verify(&case.pk, &case.sig, &case.msg, &case.ctx), case.accepted,
                "ACVP tcId {}", case.id);
        }
    }

    #[test]
    fn rejects_wrong_message_context_and_public_key() {
        let all = cases();
        let c = &all[1]; // Public valid ACVP tcId 32.
        let mut msg = c.msg.clone();
        let mut ctx = c.ctx.clone();
        msg[0] ^= 1;
        ctx[0] ^= 1;
        assert!(!verify(&c.pk, &c.sig, &msg, &c.ctx));
        assert!(!verify(&c.pk, &c.sig, &c.msg, &ctx));
        assert!(!verify(&all[12].pk, &c.sig, &c.msg, &c.ctx)); // Different public key.
    }

    #[test]
    fn rejects_lengths_before_provider() {
        let all = cases();
        let c = &all[1];
        let mut long_sig = c.sig.clone();
        long_sig.push(0);
        let mut long_pk = c.pk.clone();
        long_pk.push(0);
        for (key, sign) in [
            (&c.pk[..PK - 1], c.sig.as_slice()),
            (long_pk.as_slice(), c.sig.as_slice()),
            (c.pk.as_slice(), &c.sig[..SIG - 1]),
            (c.pk.as_slice(), long_sig.as_slice()),
            (&[0; 32][..], &[0; 64][..]), // length-only classic-format fixture
        ] {
            assert!(!verify(key, sign, &c.msg, &c.ctx));
        }
        assert!(!verify(&c.pk, &c.sig, &[0; MAX_MSG + 1], &c.ctx));
        assert!(!verify(&c.pk, &c.sig, &c.msg, &[0; MAX_CONTEXT + 1]));
    }

    #[test]
    fn raw_resource_budget_arithmetic() {
        assert_eq!(64 * 16 * SIG, 3_388_416);
        assert_eq!(85 * (PK + SIG), 447_185);
        assert_eq!(127 * (PK + SIG), 668_147);
        assert_eq!(65_536 * PK, 127_926_272);
    }

    #[test]
    fn host_probe_85_repetitions_not_a_quorum() {
        let all = cases();
        let c = &all[12]; // Public valid tcId 43, 2196-byte message.
        let started = Instant::now();
        for _ in 0..85 {
            assert!(verify(black_box(&c.pk), black_box(&c.sig), black_box(&c.msg), black_box(&c.ctx)));
        }
        eprintln!("85 sequential verifies of one public signature: {:?}; not a QC or guest measurement",
            started.elapsed());
    }
}

#[cfg(test)]
mod strict_auth;
