// Export account state only after the full certificate, work and history checks.
fn accounts(state:&State) -> Result<serde_json::Value> {
    use rld_protocol::codec::tagged;
    let c = state.currency;
    let mut sets = vec![];
    for name in ["outputs", "services", "counters"] {
        let entries = state.collection(name)?;
        let mut records = vec![];
        for entry in &entries {
            let bytes = match name {
                "outputs" => tagged("RLD-OUTPUT", c, &state.outputs.get(entry.key)?.context("missing output")?),
                "services" => tagged("RLD-SERVICE", c, &state.services.get(entry.key)?.context("missing service")?),
                "counters" => tagged("RLD-COUNTERS", c, &(state.sequence, state.pool_next, state.minted,
                                                state.retired, &state.pace, state.configuration.id())),
                _ => unreachable!(),
            };
            ensure!(Id::digest(&bytes)==entry.value, "wrong state value");
            records.push(serde_json::json!({
                "raw":bytes, "proof": state.witness(name,entry.key)?,
            }));
        }
        let mut group = serde_json::json!({"name":name, "records":records});
        if entries.is_empty() {
            let top = state.top()?;
            let key = hash("RLD-COLLECTION", c, &(state.domain, name));
            let index = top.binary_search_by_key(&key, |v| v.key)
                .map_err(|_| anyhow::anyhow!("collection key missing"))?;
            let path = rld_protocol::merkle::prove(c, &format!("{}/state", state.domain), &top, index)?;
            group["empty_top"] = serde_json::to_value(path)?;
        }
        sets.push(group);
    }
    Ok(serde_json::json!({"currency":c, "domain":state.domain, "sequence":state.sequence,
                         "root":state.root()?, "configuration":state.configuration.id(), "sets":sets}))
}
