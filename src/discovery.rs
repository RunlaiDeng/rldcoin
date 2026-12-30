//! Operator-chosen bootstrap sources. A contact list contains no keys,
//! balances, difficulty, checkpoints, protocol overrides or upgrade commands.
use anyhow::{Context, Result, ensure};
use rld::peer;
use serde::Deserialize;
use std::{
    fs::File,
    io::Read,
    net::{SocketAddr, ToSocketAddrs},
    path::{Path, PathBuf},
};

const LIMIT: usize = 32;
const BYTES: u64 = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedFile {
    network: String,
    seeds: Vec<String>,
}

pub struct Sources {
    pub network: String,
    pub listen: SocketAddr,
    pub manual: Vec<String>,
    pub files: Vec<PathBuf>,
}

fn read_file(path: &Path, network: &str) -> Result<Vec<String>> {
    let file = File::open(path).with_context(|| format!("read {}", path.display()))?;
    ensure!(
        file.metadata()?.is_file(),
        "seed list must be a regular file"
    );
    let mut bytes = Vec::new();
    file.take(BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= BYTES as usize, "seed list too large");
    let file: SeedFile = serde_json::from_slice(&bytes)?;
    ensure!(
        file.network == network,
        "seed list belongs to another network"
    );
    ensure!(file.seeds.len() <= LIMIT, "too many bootstrap names");
    Ok(file.seeds)
}

impl Sources {
    pub fn configured(&self) -> bool {
        !self.manual.is_empty() || !self.files.is_empty()
    }

    pub fn resolve(&self) -> Result<Vec<SocketAddr>> {
        ensure!(
            self.files.len() <= 8 && self.manual.len() <= LIMIT,
            "too many bootstrap sources"
        );
        let mut names = self.manual.clone();
        for path in &self.files {
            names.extend(read_file(path, &self.network)?);
            ensure!(names.len() <= LIMIT, "at most 32 bootstrap names");
        }
        let mut groups = Vec::new();
        for (i, name) in names.iter().enumerate() {
            ensure!(
                !name.is_empty() && name.len() <= 260,
                "invalid bootstrap name"
            );
            let (host, port) = name.rsplit_once(':').context("expected host:port")?;
            ensure!(
                port.parse::<u16>()? > 0 && !host.is_empty(),
                "invalid bootstrap endpoint"
            );
            match name.to_socket_addrs() {
                Ok(addresses) => {
                    // Only explicit --seed may opt into private contacts. All
                    // file hints (including resolved DNS records) use the peer
                    // scope appropriate to the listener.
                    let addresses: Vec<_> = addresses.take(LIMIT).collect();
                    let candidates = if i < self.manual.len() {
                        addresses
                    } else {
                        peer::cached_seeds(self.listen, addresses)
                    };
                    groups.push(candidates.into_iter());
                }
                Err(e) => eprintln!("Skipping unavailable peer {name}: {e}"),
            }
        }
        // One DNS name with many answers cannot crowd out the other names.
        let mut result = Vec::new();
        for _ in 0..LIMIT {
            for addr in groups.iter_mut().filter_map(Iterator::next) {
                if addr != self.listen && !result.contains(&addr) {
                    result.push(addr);
                    if result.len() == LIMIT {
                        return Ok(result);
                    }
                }
            }
        }
        Ok(result)
    }
}

pub fn add_cache(path: &Path, listen: SocketAddr, seeds: &mut Vec<SocketAddr>) {
    if let Ok(file) = File::open(path)
        && let Ok(hints) = serde_json::from_reader(file.take(4096))
    {
        for hint in peer::cached_seeds(listen, hints) {
            if seeds.len() < LIMIT && !seeds.contains(&hint) {
                seeds.push(hint);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rld::pow::Network;
    use std::fs;

    #[test]
    fn lists_are_domain_bound_and_private_hints_require_explicit_opt_in() -> Result<()> {
        let path =
            std::env::temp_dir().join(format!("rld-seeds-{:032x}.json", rand::random::<u128>()));
        let public = "0.0.0.0:9736".parse()?;
        let mut inputs = Sources {
            listen: public,
            network: Network::testnet().id(),
            manual: vec!["127.0.0.1:9711".into()],
            files: vec![path.clone()],
        };
        let file = serde_json::json!({
            "network": inputs.network,
            "seeds":["127.0.0.1:9712","127.0.0.1:9711","127.0.0.1:9712"]
        });
        fs::write(&path, file.to_string())?;
        let a: SocketAddr = "127.0.0.1:9711".parse()?;
        assert_eq!(inputs.resolve()?, vec![a]);
        inputs.listen = "127.0.0.1:9736".parse()?;
        assert_eq!(inputs.resolve()?, vec![a, "127.0.0.1:9712".parse()?]);
        inputs.network = Network::default().id();
        assert!(inputs.resolve().is_err());
        fs::write(&path, " ".repeat(BYTES as usize + 1))?;
        assert!(inputs.resolve().is_err());
        fs::remove_file(path)?;
        Ok(())
    }
}
