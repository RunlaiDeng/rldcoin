// Hash canonical economic entries, counted prefix trees and state paths.
// The layout is compiled with the verification key, never read from a proof.
use plonky2::{
    iop::witness::{PartialWitness, WitnessWrite},
    plonk::proof::ProofWithPublicInputsTarget,
    util::serialization::DefaultGateSerializer,
};
pub const TAG:&[u8]=b"RLD-V5-ECONOMIC-ROOTS-1";
const PRIOR:usize=1391;
const ROW:usize=105; // length selector, six blocks, and the 8 digest words
const LEVELS:usize=6;
pub const LEN:usize=4*(PRIOR+63*ROW);

fn circuit(stage:usize)->Builder {
    let mut b=Builder::new(CircuitConfig::standard_recursion_config());
    let mut tag=TAG.iter().map(|&x|fe(x as usize)).collect::<Vec<_>>();
    tag.push(fe(stage));
    b.set_domain_separator(tag);
    b
}

fn header()->(Data,Vec<Target>) {
    let mut b=circuit(0);
    let row=b.add_virtual_targets(ROW);
    let selector=b.split_le(row[0],2);
    let mut bytes=Vec::<Byte>::new();
    for &word in &row[1..97] {
        let bits=b.split_le(word,32);
        for base in [24,16,8,0] { bytes.push(std::array::from_fn(|j|bits[base+j].target)); }
    }
    let mut state=IV.map(|x|constant(&mut b,x));
    let mut outputs=vec![];
    for (i,block) in bytes.chunks_exact(64).enumerate() {
        state=compress(&mut b,state,block);
        if i>=2 { outputs.push(state.map(|x|num(&mut b,x))); }
    }
    for j in 0..8 {
        let a=b.select(selector[0],outputs[1][j],outputs[0][j]);
        let c=b.select(selector[0],outputs[3][j],outputs[2][j]);
        let x=b.select(selector[1],c,a);
        b.connect(row[97+j],x);
    }
    b.register_public_inputs(&row);
    (b.build::<C>(),row)
}

fn constrain(b:&mut Builder, all:&[Target]) {
    assert_eq!(4*all.len(),LEN);
    let mut raw=Vec::<Byte>::new();
    for &word in all {
        let bits=b.split_le(word,32);
        for base in [24,16,8,0] { raw.push(std::array::from_fn(|j|bits[base+j].target)); }
    }
    let literals:Vec<Byte>=(0..256u32).map(|v|constant(b,v)).collect();
    // 0..255: literal. 256..26715: byte in one of the 63 SHA rows.
    // 30000..35563: byte in the recursively authenticated ledger statement.
    let get=|index:usize| match index {
        0..=255 => literals[index],
        256..=26715 => raw[4*PRIOR+index-256],
        30000..=35563 => raw[index-30000],
        _ => panic!("invalid static relation index"),
    };
    let eq=|b:&mut Builder,x:usize,y:usize,width:usize| {
        let (a,c)=(get(x),get(y));
        for i in 8-width..8 { if a[i]!=c[i] { b.connect(a[i],c[i]); } }
    };
    let code=include_bytes!("layout.bin");
    assert_eq!(code.len()%2,0);
    let mut words=code.chunks_exact(2).map(|w|u16::from_be_bytes([w[0],w[1]]) as usize);
    let mut next=||words.next().expect("incomplete static relation");
    // Bind every byte including the selector, canonical tagged encoding,
    // big-endian SHA padding, sibling digests, prior references and zero fill.
    for i in 0..63 {
        for j in 0..388 { eq(b,256+420*i+j,next(),8); }
    }
    for _ in 0..next() { eq(b,next(),next(),8); }
    for _ in 0..next() {
        let (x,width,value)=(next(),next(),next());
        assert!((1..=8).contains(&width));
        eq(b,x,value,width);
    }
    assert!(words.next().is_none());
}

struct Join {
    data: Data,
    pair: [ProofWithPublicInputsTarget<2>;2],
}
impl Join {
    fn build(a:&Key, c:&Key, level:usize) -> Self {
        let mut b = circuit(level);
        let pair = [a,c].map(|k| {
            let v = b.constant_verifier_data::<C>(&k.verifier_only);
            let p = b.add_virtual_proof_with_pis(&k.common);
            b.verify_proof::<C>(&p,&v,&k.common);
            p
        });
        let mut x = pair[0].public_inputs.clone();
        x.extend_from_slice(&pair[1].public_inputs);
        if level == LEVELS { constrain(&mut b, &x); x.truncate(PRIOR); }
        b.register_public_inputs(&x);
        Self { data:b.build::<C>(),pair }
    }
    fn combine(&self,left:&Proof,right:&Proof) -> Result<Proof> {
        let mut pw=PartialWitness::new();
        pw.set_proof_with_pis_target(&self.pair[0],left)?;
        pw.set_proof_with_pis_target(&self.pair[1],right)?;
        let p=self.data.prove(pw)?;
        self.data.verify(p.clone())?;
        Ok(p)
    }
}

fn prior_key() -> Result<Key> {
    // Derived in the locked ledger workspace. stage.py checks the exact bytes
    // against the independently compiled and published LEDGER-TRACE-1 key.
    let k=Key::from_bytes(include_bytes!("ledger.vk").to_vec(), &DefaultGateSerializer)
        .map_err(|_| anyhow::anyhow!("prior key"))?;
    ensure!(k.common.num_public_inputs==PRIOR,"wrong ledger profile");
    Ok(k)
}

fn encoding(k:&Key)->Result<Vec<u8>> {
    k.to_bytes(&DefaultGateSerializer).map_err(|_|anyhow::anyhow!("key encoding"))
}

pub fn root_key()->Result<Vec<u8>> {
    let mut first=prior_key()?;
    let mut remaining=header().0.verifier_data();
    for level in 1..=LEVELS {
        first=Join::build(&first,&remaining,level).data.verifier_data();
        if level<LEVELS {
            remaining=Join::build(&remaining,&remaining,level).data.verifier_data();
        }
    }
    encoding(&first)
}

pub fn assemble(claim:&[u8],previous:&[u8])->Result<Vec<u8>> {
    let body=claim.strip_prefix(TAG).ok_or_else(||anyhow::anyhow!("trace type"))?;
    ensure!(body.len()==LEN,"trace length");
    let words:Vec<_>=body.chunks_exact(4).map(|w|
        F::from_canonical_u32(u32::from_be_bytes(w.try_into().unwrap()))).collect();
    let mut first=prior_key()?;
    let prefix=Proof::from_bytes(previous.to_vec(),&first.common)?;
    ensure!(prefix.to_bytes()==previous && prefix.public_inputs==words[..PRIOR],"previous statement");
    first.verify(prefix.clone())?;
    let (data,targets)=header();
    let mut batch=vec![prefix];
    for row in words[PRIOR..].chunks_exact(ROW) {
        if batch.len()>1 && row==&words[PRIOR..PRIOR+ROW] {
            batch.push(batch[1].clone());
            continue;
        }
        let mut pw=PartialWitness::new();
        for (&t,&x) in targets.iter().zip(row) { pw.set_target(t,x)?; }
        let proof=data.prove(pw)?;
        data.verify(proof.clone())?;
        batch.push(proof);
    }
    let mut remaining=data.verifier_data();
    drop(data);
    for level in 1..=LEVELS {
        let left=Join::build(&first,&remaining,level);
        let mut output=vec![left.combine(&batch[0],&batch[1])?];
        first=left.data.verifier_data();
        drop(left);
        if level<LEVELS {
            let right=Join::build(&remaining,&remaining,level);
            for pair in batch[2..].chunks_exact(2) {
                output.push(right.combine(&pair[0],&pair[1])?);
            }
            remaining=right.data.verifier_data();
        }
        batch=output;
    }
    ensure!(batch.len()==1 && batch[0].public_inputs==words[..PRIOR],"wrong ledger statement");
    Ok(batch[0].to_bytes())
}
