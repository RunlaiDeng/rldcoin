// The S5 operation already carries every field of this issued controller
// witness. Encode it once, bind the canonical duplicate, and require the
// verifier to reconstruct and execute the original controller in full.
pub fn witness_reference(w: &proof::ControllerWitness, limit: usize) -> Result<Blob> {
    ensure!(w.cancellation_authorization.is_none() && w.terminal.decision == 1,
            "only releases have a witness reference");
    let raw = encode_bounded(w, limit)?;
    Ok(Blob(encode(&("RLD-CONTROLLER-COPY-1", BACKEND, w.currency.id(), Id::digest(&raw)))))
}

fn rehydrate(c: &Currency, r: &Release, limit: usize) -> Result<proof::ControllerWitness> {
    let w = proof::ControllerWitness {
        currency: c.clone(), creation: r.creation.clone(), terminal: r.terminal.clone(),
        material: r.material.clone(), covers: r.covers.clone(), cancellation_authorization: None,
    };
    ensure!(r.receipt == witness_reference(&w, limit)?, "different controller witness");
    // Retain the reference decoder, exact canonicality and resource limits.
    decode(&encode_bounded(&w, limit)?, limit)
}
