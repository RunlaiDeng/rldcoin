"""Build a second implementation of one-shot paired replay as separate Cargo examples.

No writes to the reviewed protocol, profile or dependency graph. The reference
client and unmodified verifier are compiled from the same workspace for comparison.
"""
from hashlib import sha256
from pathlib import Path
import argparse
import json
import shutil
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import stage
from runtime.stage import replace, section


def install(root, mode):
    crate = root / "crates/protocol"
    demo = crate / "examples"
    generator = mode == "settlement_trial"
    dst = demo / ("session_" + mode)
    shutil.copytree(crate / "src", dst, ignore=shutil.ignore_patterns("lib.rs"))
    main = dst / "main.rs"
    app = dst / "app.rs"
    main.write_text('#![forbid(unsafe_code)]\n' + (crate / "src/lib.rs").read_text() +
                    '\nmod session;\nmod app;\nfn main() -> anyhow::Result<()> { app::main() }\n')
    shutil.copyfile(HERE / "session.rs", dst / "session.rs")
    app.write_text((demo / (mode + ".rs")).read_text().replace("rld_protocol::", "crate::"))
    replace(app, 'fn main() -> Result<()> {', 'pub(super) fn main() -> Result<()> {')
    if generator:
        (dst / "joint").mkdir()
        for name in ("domains.rs", "trial.rs"):
            src = (demo / "joint" / name).read_text().replace("rld_protocol::", "crate::")
            (dst / "joint" / name).write_text(src.replace('../../../../spec/', '../../../../../spec/'))
        run = dst / "joint/trial.rs"
        replace(run, 'return sample();', 'bail!("use the reference tool for sample generation");')
        replace(run, '    let op = mint(&c, &src, nonce)?;',
                '    crate::session::begin()?;\n    let op = mint(&c, &src, nonce)?;')
        replace(run, '    let mut s = History::new(&c, &src)?;',
                '    crate::session::begin()?;\n    let mut s = History::new(&c, &src)?;')
        replace(run, '    ensure!(bytes.len() <= limit, "oversized leg");',
                '''    crate::session::finish_count(match mode.as_str() {
        "s3" => 3, "d1" => 4, "s5" => 6, "d2" => 7, _ => bail!("unknown leg"),
    })?;
    ensure!(bytes.len() <= limit, "oversized leg");''')
        replace(run, '    fs::create_dir(dir)?;', '    crate::session::finish()?;\n    fs::create_dir(dir)?;')
    else:
        replace(app, '    println!("{}", check(&p, &c, &source, &destination)?);', '''    crate::session::begin()?;
    let result = check(&p, &c, &source, &destination)?;
    crate::session::finish()?;
    println!("{}", result);
''')
        # No copied tests in the executable. The unmodified reference owns them.
        app.write_text(app.read_text().split("#[cfg(test)]")[0])

    replay, state = dst / "replay.rs", dst / "state.rs"
    for file in (replay, state):
        file.write_text(file.read_text().replace('../../../spec/', '../../../../spec/'))
    replace(replay, "io::Read, sync::Mutex", "io::Read")
    admit = "pub fn admit(bytes: &[u8]) -> Result<(Currency, Configuration, Blob)> {"
    replace(replay, admit, admit + """
    crate::session::admission(bytes, || admit_once(bytes))
}

fn admit_once(bytes: &[u8]) -> Result<(Currency, Configuration, Blob)> {""")
    section(replay, '    let path = std::env::var_os(name).context("public inventory required")?;',
            '    let digest = Id::digest(&bytes);', '    let bytes = crate::session::inventory(name)?;\n')
    # Drop the reference's process-global last-digest cache. The session uses
    # exact byte equality on the two immutable inventories instead.
    section(replay, "    // Only cache the last successful full check.",
            '    Ok(())\n}\n\n// Read-only, fixed-shape controller experiment.', '''    let (currency, config, expected) = admit(&bytes)?;
    ensure!(currency == *c && config == *cfg && expected == *link, "wrong inventory context");
''')
    genesis = '    pub fn genesis(currency: &Currency, g: &DomainGenesis) -> Result<Self> {'
    replace(state, genesis, genesis + '''
        crate::session::origin(currency, g, || Self::genesis_once(currency, g))
    }
    fn genesis_once(currency: &Currency, g: &DomainGenesis) -> Result<Self> {''')
    signature = '''    pub fn execute_batch(
        &self,
        currency: &Currency,
        predecessor: Id,
        batch: &Batch,
    ) -> Result<(Self, Checkpoint)> {'''
    replace(state, signature, signature + '''
        crate::session::transition(self, currency, predecessor, batch,
            || self.execute_once(currency, predecessor, batch))
    }
''' + signature.replace('pub fn execute_batch', 'fn execute_once'))
    h = sha256()
    for f in sorted(dst.rglob("*.rs")):
        for part in (f.relative_to(dst).as_posix().encode(), f.read_bytes()):
            h.update(len(part).to_bytes(8, 'big'))
            h.update(part)
    return h.hexdigest()


def assemble(root):
    stage.stage(root)
    variants = {mode: install(root, mode) for mode in ("settlement_trial", "verify_pair")}
    return {"reference": stage.check(root, "import")["source_digest"],
            "separate_example_sources": variants}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    print(json.dumps(assemble(parser.parse_args().root.resolve()), indent=2))
