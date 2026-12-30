//! Local JSON views. A report is a convenience for clients and is never a
//! trusted input to block validation or branch selection.
use crate::{
    chain::Chain,
    payment::Accounts,
    pow::{Network, Tip},
    valid_id,
};
use anyhow::{Result, ensure};
use serde_json::{Value, json};

/// The same fields describe a verified branch and a node's current selection.
pub fn ledger(
    net: &Network,
    tip: &Tip,
    accounts: &Accounts,
    address: Option<&str>,
) -> Result<Value> {
    let mut value = json!({
        "network":net.id(), "height":tip.height, "tip":tip.id, "state_root":tip.state_root,
        "issued":tip.issued.to_string(), "total_work":tip.total_work.to_string(),
        "next_difficulty":tip.next_difficulty, "accounts":accounts.len()
    });
    if let Some(address) = address {
        ensure!(valid_id(address), "invalid account");
        let account = accounts.get(address).copied().unwrap_or_default();
        value["address"] = json!(address);
        value["balance"] = json!(account.balance.to_string());
        value["nonce"] = json!(account.nonce);
    }
    Ok(value)
}

pub fn node(chain: &Chain, address: Option<&str>) -> Result<Value> {
    let mut value = ledger(chain.net(), chain.tip(), chain.accounts(), address)?;
    value["storage_bytes"] = json!(chain.storage_bytes());
    value["pruned_through"] = json!(chain.pruned_through());
    value["pending"] = json!(chain.pending_count());
    Ok(value)
}
