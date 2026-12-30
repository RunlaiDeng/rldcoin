// Reuses the SHA-256 gates of the canonical admission journal.
use plonky2::{
    iop::witness::{PartialWitness, WitnessWrite},
    plonk::proof::ProofWithPublicInputsTarget,
    util::serialization::DefaultGateSerializer,
};
type P = ProofWithPublicInputsTarget<2>;

fn circuit(stage:usize) -> Builder {
    let mut b=Builder::new(CircuitConfig::standard_recursion_config());
    let mut ds:Vec<_>=b"RLD-V5-MERKLE-1".iter().map(|&c| fe(c as usize)).collect();
    ds.push(fe(stage));
    b.set_domain_separator(ds);
    b
}

fn literal(b:&mut Builder, input:&[u8]) -> Vec<Byte> {
    input.iter().map(|&x| constant(b,u32::from(x))).collect()
}

fn encoded(b:&mut Builder, words:&[Target]) -> Vec<Byte> {
    assert_eq!(words.len(),8);
    let mut bytes=literal(b,&[0x58,0x20]);
    for &x in words {
        let bits=b.split_le(x,32);
        for start in [24,16,8,0] {
            bytes.push(std::array::from_fn(|i|bits[start+i].target));
        }
    }
    bytes
}

fn padded(b:&mut Builder,mut msg:Vec<Byte>)->Vec<Byte>{
    let n=msg.len();
    assert!((120..184).contains(&n));
    msg.push(constant(b,128));
    msg.resize(184,[b.zero();8]);
    msg.extend(literal(b,&(8*n as u64).to_be_bytes()));
    msg
}

fn select_bytes(b:&mut Builder,flag:Target,yes:&[Byte],no:&[Byte])->Vec<Byte>{
    // All flags are constrained outputs of bit decomposition.
    assert_eq!(yes.len(),no.len());
    yes.iter().zip(no).map(|(a,c)|std::array::from_fn(|i|{
        if a[i]==c[i] { return a[i]; }
        let diff=b.sub(a[i],c[i]);
        b.mul_add(flag,diff,c[i])
    })).collect()
}

fn hash_blocks(b:&mut Builder,data:&[Byte])->[Target;8]{
    assert_eq!(data.len(),192);
    let mut state=IV.map(|x|constant(b,x));
    for block in data.chunks_exact(64){state=compress(b,state,block);}
    state.map(|x|num(b,x))
}

// One fixed key handles both pools and every canonical CBOR slot width.
fn leaf_hash(b:&mut Builder,v:&[Target])->[Target;8]{
    let pool=b.split_le(v[32],1)[0].target;
    let slot=b.split_le(v[33],16);
    let lo:Byte=std::array::from_fn(|i|slot[i].target);
    let hi:Byte=std::array::from_fn(|i|slot[i+8].target);
    let mut ge=|k:usize|{
        let x=b.add_const(v[33],fe(65536-k));
        b.split_le(x,17)[16].target
    };
    let wide=ge(256);
    let extended=ge(24);
    let mut rest=literal(b,b"\x72RLD-PAYMENT-CTRL-5");
    for s in [0,8,24] {rest.extend(encoded(b,&v[s..s+8]));}
    rest.push(constant(b,0));
    let key=encoded(b,&v[34..42]);
    let mut cases=Vec::new();
    for label in [b"\x88\x6eRLD-NATIVE-KEY".as_slice(),b"\x88\x72RLD-CONTROLLER-KEY".as_slice()] {
        let mut header=literal(b,label);
        header.extend_from_slice(&rest);
        let mut forms=Vec::new();
        for index in [vec![lo],vec![constant(b,24),lo],vec![constant(b,25),hi,lo]] {
            let mut bytes=header.clone();
            bytes.extend(index);
            bytes.extend_from_slice(&key);
            forms.push(padded(b,bytes));
        }
        let short=select_bytes(b,extended,&forms[1],&forms[0]);
        cases.push(select_bytes(b,wide,&forms[2],&short));
    }
    let selected=select_bytes(b,pool,&cases[1],&cases[0]);
    hash_blocks(b,&selected)
}

fn leaf()->(Data,[Target;50]){
    let mut b=circuit(0);
    let raw:[Target;50]=std::array::from_fn(|_|b.add_virtual_target());
    let journal=digest(&mut b,&raw[..24]);
    let hash=leaf_hash(&mut b,&raw);
    for &x in &raw[42..] { b.range_check(x,32); }
    b.register_public_inputs(&raw);
    b.register_public_inputs(&journal);
    b.register_public_inputs(&hash);
    (b.build::<C>(),raw)
}

// Public inputs are currency[8], index, index>>1, child[8], parent[8].
// Siblings are private and direction comes exclusively from the index.
fn node()->(Data,[Target;25]){
    let mut b=circuit(1);
    let row:[Target;25]=std::array::from_fn(|_|b.add_virtual_target());
    let (side,next)=b.split_low_high(row[8],1,16);
    let mut bytes=literal(&mut b,b"\x85\x6cRLD-KEY-NODE\x72RLD-PAYMENT-CTRL-5");
    bytes.extend(encoded(&mut b,&row[..8]));
    let a=encoded(&mut b,&row[9..17]);
    let c=encoded(&mut b,&row[17..]);
    bytes.extend(select_bytes(&mut b,side,&c,&a));
    bytes.extend(select_bytes(&mut b,side,&a,&c));
    let msg=padded(&mut b,bytes);
    let hash=hash_blocks(&mut b,&msg);
    b.register_public_inputs(&row[..9]);
    b.register_public_inputs(&[next]);
    b.register_public_inputs(&row[9..17]);
    b.register_public_inputs(&hash);
    (b.build::<C>(),row)
}

fn child(b:&mut Builder,key:&Key)->P{
    let vk=b.constant_verifier_data::<C>(&key.verifier_only);
    let p=b.add_virtual_proof_with_pis(&key.common);
    b.verify_proof::<C>(&p,&vk,&key.common);
    p
}

fn equal(b:&mut Builder,a:&[Target],c:&[Target]){
    assert_eq!(a.len(),c.len());
    for (&u,&v) in a.iter().zip(c){b.connect(u,v);}
}

fn join(key:&Key,depth:usize)->(Data,[P;2]){
    let mut b=circuit(2+depth);
    let pair=[child(&mut b,key),child(&mut b,key)];
    let l=&pair[0].public_inputs;
    let r=&pair[1].public_inputs;
    equal(&mut b,&l[..8],&r[..8]);
    b.connect(l[9],r[8]);
    equal(&mut b,&l[18..26],&r[10..18]);
    b.register_public_inputs(&l[..9]);
    b.register_public_inputs(&[r[9]]);
    b.register_public_inputs(&l[10..18]);
    b.register_public_inputs(&r[18..26]);
    (b.build::<C>(),pair)
}

fn finish(leaf:&Key,chain:&Key)->(Data,[P;2]){
    let mut b=circuit(6);
    let pair=[child(&mut b,leaf),child(&mut b,chain)];
    let l=&pair[0].public_inputs;
    let r=&pair[1].public_inputs;
    equal(&mut b,&l[..8],&r[..8]);
    b.connect(l[33],r[8]);
    let zero=b.zero();
    b.connect(r[9],zero);
    equal(&mut b,&l[58..66],&r[10..18]);
    equal(&mut b,&l[42..50],&r[18..26]);
    b.register_public_inputs(&l[..58]);
    (b.build::<C>(),pair)
}

fn seal(data:&Data,pw:PartialWitness<F>)->Result<Proof>{
    let p=data.prove(pw)?;
    data.verify(p.clone())?;
    Ok(p)
}

fn merge(c:&(Data,[P;2]),a:&Proof,b:&Proof)->Result<Proof>{
    let mut pw=PartialWitness::new();
    pw.set_proof_with_pis_target(&c.1[0],a)?;
    pw.set_proof_with_pis_target(&c.1[1],b)?;
    seal(&c.0,pw)
}

pub fn key()->Result<Vec<u8>>{
    let a=leaf().0.verifier_data();
    let mut vk=node().0.verifier_data();
    for depth in 0..4 {vk=join(&vk,depth).0.verifier_data();}
    finish(&a,&vk).0.verifier_data().to_bytes(&DefaultGateSerializer)
        .map_err(|_|anyhow::anyhow!("key encoding"))
}

pub fn prove(bytes:&[u8])->Result<Vec<u8>>{
    ensure!(bytes.len()==712,"inventory path size");
    let values:Vec<_>=bytes.chunks_exact(4).map(|c|
        F::from_canonical_u32(u32::from_be_bytes(c.try_into().unwrap()))).collect();
    let slot=values[33].to_canonical_u64() as usize;
    ensure!(slot<65536 && values[32].to_canonical_u64()<=1,"pool or slot");
    for i in [0,8,16,24,34,42]{
        ensure!(values[i..i+8].iter().any(|&x|x!=F::ZERO),"empty ID");
    }
    let (a,raw)=leaf();
    let mut pw=PartialWitness::new();
    for (&t,&x) in raw.iter().zip(&values){pw.set_target(t,x)?;}
    let selected=seal(&a,pw)?;
    let leaf_key=a.verifier_data();
    drop(a);
    let (step,row)=node();
    let mut proofs=Vec::new();
    let mut h=selected.public_inputs[58..66].to_vec();
    for (i,sibling) in values[50..].chunks_exact(8).enumerate(){
        let mut input=values[..8].to_vec();
        input.push(fe(slot>>i));
        input.extend_from_slice(&h);
        input.extend_from_slice(sibling);
        let mut pw=PartialWitness::new();
        for (&t,&x) in row.iter().zip(&input){pw.set_target(t,x)?;}
        let proof=seal(&step,pw)?;
        h.copy_from_slice(&proof.public_inputs[18..26]);
        proofs.push(proof);
    }
    ensure!(proofs.len()==16 && h==values[42..50],"wrong inventory root");
    let mut vk=step.verifier_data();
    drop(step);
    for depth in 0..4 {
        let c=join(&vk,depth);
        proofs=proofs.chunks_exact(2).map(|p|merge(&c,&p[0],&p[1])).collect::<Result<Vec<_>>>()?;
        vk=c.0.verifier_data();
    }
    ensure!(proofs.len()==1,"incomplete path");
    let result=merge(&finish(&leaf_key,&vk),&selected,&proofs[0])?.to_bytes();
    ensure!(result.len()<=1<<20,"oversize");
    Ok(result)
}
