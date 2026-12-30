// SHA-256 over canonical tagged Checkpoints. The host additionally replays
// all operations, signatures and work before deriving the public statement.
use plonky2::{
    iop::witness::{PartialWitness,WitnessWrite},
    plonk::proof::ProofWithPublicInputsTarget,
    util::serialization::DefaultGateSerializer,
};

pub const TAG: &[u8] = b"RLD-V5-LEDGER-TRACE-1";
const PRIOR: usize = 572;
const ROW: usize = 117;
const HEIGHT: usize = 72;
const MINT: usize = 73;
const AVAILABLE: usize = 77;
const RESERVED: usize = 81;
const HELD: usize = 85;
const RELEASED: usize = 89;
const CROSS: usize = 93;
const CONTROL: usize = 101;
const TICKET: usize = 109;
const REWARD: u128 = 1_000_000_000_000_000_000_000_000;
pub const LEN: usize = (PRIOR + ROW * 7) * 4;

fn circuit(kind: usize) -> Builder {
    let mut b = Builder::new(CircuitConfig::standard_recursion_config());
    let mut tag = TAG.iter().map(|&v|fe(v as usize)).collect::<Vec<_>>();
    tag.push(fe(kind));
    b.set_domain_separator(tag);
    b
}

fn same(b: &mut Builder, a: &[Target], c: &[Target]) {
    assert_eq!(a.len(),c.len());
    for (&x,&y) in a.iter().zip(c) { b.connect(x,y); }
}

fn nil(b: &mut Builder, a: &[Target]) {
    let zero = b.zero();
    for &x in a { b.connect(x,zero); }
}

fn push(b: &mut Builder, raw: &mut Vec<Byte>, data: &[u8]) {
    for &v in data { raw.push(constant(b,u32::from(v))); }
}

fn id(b: &mut Builder, raw: &mut Vec<Byte>, words: &[Target]) {
    assert_eq!(words.len(),8);
    push(b,raw,b"\x58\x20");
    for &word in words {
        let bits = b.split_le(word,32);
        for start in [24,16,8,0] {
            raw.push(std::array::from_fn(|j|bits[start+j].target));
        }
    }
}

fn header() -> (Data,Vec<Target>) {
    let mut b = circuit(0);
    let r = b.add_virtual_targets(ROW);
    let mut raw = Vec::new();
    push(&mut b,&mut raw,b"\x8d\x6eRLD-CHECKPOINT\x72RLD-PAYMENT-CTRL-5");
    id(&mut b,&mut raw,&r[..8]);
    push(&mut b,&mut raw,b"\x75RLD-NATIVE-RELATION-1");
    id(&mut b,&mut raw,&r[..8]);
    id(&mut b,&mut raw,&r[8..16]);
    // Root restricts to heights 1..5. Each takes one CBOR byte.
    let bits = b.split_le(r[HEIGHT],3);
    let zero = b.zero();
    raw.push(std::array::from_fn(|k| if k<3 {bits[k].target} else {zero}));
    for w in r[16..64].chunks_exact(8) { id(&mut b,&mut raw,w); }
    assert_eq!(raw.len(),364);
    push(&mut b,&mut raw,b"\x80");
    raw.resize(376,[zero;8]);
    push(&mut b,&mut raw,&(364u64*8).to_be_bytes());
    let mut state = IV.map(|x|constant(&mut b,x));
    for block in raw.chunks_exact(64) { state = compress(&mut b,state,block); }
    let output = state.map(|w|num(&mut b,w));
    same(&mut b,&r[64..72],&output);
    for &x in &r[MINT..] { b.range_check(x,32); }
    b.register_public_inputs(&r);
    (b.build::<C>(),r)
}

fn value(b: &mut Builder, limbs: &[Target], n: u128) {
    assert_eq!(limbs.len(),4);
    for (i,&limb) in limbs.iter().enumerate() {
        let expected = b.constant(F::from_canonical_u32((n >> (32*(3-i))) as u32));
        b.connect(limb,expected);
    }
}

fn amount(r:&[Target], i:usize) -> &[Target] { &r[i..i+4] }
fn field(r:&[Target], i:usize) -> &[Target] { &r[i..i+8] }

// Four checked u32 limbs plus carry fit 34 bits.
fn conservation(b: &mut Builder, row: &[Target]) {
    let mut carry = b.zero();
    for k in (0..4).rev() {
        let mut sum = carry;
        for column in [AVAILABLE,RESERVED,HELD,RELEASED] {
            sum = b.add(sum,row[column+k]);
        }
        let (word,hi) = b.split_low_high(sum,32,34);
        b.connect(word,row[MINT+k]);
        carry = hi;
    }
    let zero=b.zero();
    b.connect(carry,zero);
}

fn constrain(b:&mut Builder, all:&[Target]) {
    assert_eq!(all.len()*4,LEN);
    let p = &all[..PRIOR];
    let rows = all[PRIOR..].chunks_exact(ROW).collect::<Vec<_>>();
    // The prior proof has the controller path between S5 and D1.
    for (i,&r) in rows.iter().enumerate() {
        let dest = i >= 5;
        let native = if dest {i+1} else {i};
        let vote = &p[108+58*native..108+58*(native+1)];
        same(b,&r[..16],&vote[..16]);
        same(b,field(r,48),field(vote,16));
        let sequence = if dest { i-4 } else { i+1 };
        let h = b.constant(fe(sequence));
        b.connect(r[HEIGHT],h);
        if sequence > 1 {
            same(b,field(r,16),field(rows[i-1],64));
            same(b,field(r,24),field(rows[i-1],32));
        }
        if dest {
            nil(b,amount(r,MINT));
            nil(b,amount(r,RESERVED));
            nil(b,amount(r,HELD));
            same(b,amount(r,AVAILABLE),amount(r,RELEASED));
        } else {
            value(b,amount(r,MINT),REWARD);
            conservation(b,r);
            if i < 3 {
                nil(b,amount(r,HELD));
                value(b,amount(r,RESERVED),[0,5,10][i]);
            }
            if i < 4 { nil(b,amount(r,RELEASED)); }
        }
        if matches!(i,3|4|6) {
            same(b,field(r,CONTROL),field(p,16));
            same(b,field(r,TICKET),field(p,24));
        } else { nil(b,&r[CONTROL..]); }
        match i {
            0..=2 => nil(b,field(r,CROSS)),
            3 => same(b,field(r,CROSS),field(rows[5],64)), // S4 uses D1
            4|6 => same(b,field(r,CROSS),field(rows[3],64)), // terminal uses S4
            5 => same(b,field(r,CROSS),field(rows[2],64)), // D1 uses S3
            _ => unreachable!(),
        }
    }
    let s4 = rows[3];
    let s5 = rows[4];
    let d1 = rows[5];
    let d2 = rows[6];
    nil(b,amount(d1,AVAILABLE));
    nil(b,amount(s5,HELD));
    same(b,amount(s4,HELD),amount(s5,RELEASED));
    same(b,amount(s5,RELEASED),amount(d2,AVAILABLE));
    same(b,amount(d2,AVAILABLE),amount(p,32));
    same(b,&s4[AVAILABLE..HELD],&s5[AVAILABLE..HELD]);
    value(b,amount(s4,RESERVED),11);
    same(b,&s5[MINT..HELD],&p[52..64]);
    same(b,amount(d2,MINT),amount(p,96));
    for (r,k) in [(s5,36),(d2,64)] {
        same(b,field(r,64),field(p,k));
        same(b,field(r,32),field(p,k+8));
    }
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
        if level == 3 { constrain(&mut b, &x); }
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
    // Derived in the locked joint workspace. stage.py checks the exact bytes
    // against the independently compiled and published VOTES-BALANCE-1 key.
    let k=Key::from_bytes(include_bytes!("votes.vk").to_vec(), &DefaultGateSerializer)
        .map_err(|_| anyhow::anyhow!("prior key"))?;
    ensure!(k.common.num_public_inputs==PRIOR,"wrong joint profile");
    Ok(k)
}

fn encoding(k:&Key)->Result<Vec<u8>> {
    k.to_bytes(&DefaultGateSerializer).map_err(|_|anyhow::anyhow!("key encoding"))
}

pub fn root_key()->Result<Vec<u8>> {
    let mut first=prior_key()?;
    let mut remaining=header().0.verifier_data();
    for level in 1..=3 {
        first=Join::build(&first,&remaining,level).data.verifier_data();
        if level<3 {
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
        let mut pw=PartialWitness::new();
        for (&t,&x) in targets.iter().zip(row) { pw.set_target(t,x)?; }
        let proof=data.prove(pw)?;
        data.verify(proof.clone())?;
        batch.push(proof);
    }
    let mut remaining=data.verifier_data();
    drop(data);
    for level in 1..=3 {
        let left=Join::build(&first,&remaining,level);
        let mut output=vec![left.combine(&batch[0],&batch[1])?];
        first=left.data.verifier_data();
        drop(left);
        if level<3 {
            let right=Join::build(&remaining,&remaining,level);
            for pair in batch[2..].chunks_exact(2) {
                output.push(right.combine(&pair[0],&pair[1])?);
            }
            remaining=right.data.verifier_data();
        }
        batch=output;
    }
    ensure!(batch.len()==1 && batch[0].public_inputs==words,"wrong ledger statement");
    Ok(batch[0].to_bytes())
}
