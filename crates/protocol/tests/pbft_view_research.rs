//! Offline research: native-position PBFT ordering, not node admission.
use ed25519_dalek::{Signer, SigningKey};
use rld_protocol::{
    codec::{Amount, Blob, Id, decode, encode},
    consensus::{Action, Engine, Message, NewView, Payload, Proposal, ViewChange},
    crypto::{key_leaf, key_node, vote_bytes},
    model::{
        Batch, Checkpoint, Configuration, FeePolicy, KeyLeaf, Limits, Owner, Signature, Validator,
        Vote,
    },
};

const SEQ: u64 = 1;

fn id(label: &str) -> Id {
    Id::digest(format!("offline PBFT research only: {label}").as_bytes())
}

struct Member {
    identity: Id,
    signer: SigningKey,
    path: Vec<Id>,
}

impl Member {
    fn slot_key(&self) -> Id {
        Id(self.signer.verifying_key().to_bytes())
    }

    fn vote(&self, e: &Engine, view: u64, phase: u8, statement: Id) -> Vote {
        let key = self.slot_key();
        let mut v = Vote {
            currency: e.configuration.currency,
            namespace: e.namespace,
            configuration: e.configuration.id(),
            sequence: e.sequence,
            view,
            phase,
            statement,
            validator: self.identity,
            key: KeyLeaf {
                validator: self.identity,
                key,
                path: self.path.clone(),
            },
            signature: Signature {
                key,
                bytes: Blob(vec![]),
            },
        };
        v.signature.bytes = Blob(self.signer.sign(&vote_bytes(&v)).to_bytes().to_vec());
        v
    }
}

fn committee() -> (Configuration, Vec<Member>) {
    // Deliberately public, deterministic inputs. These identities and slot keys
    // are made only in memory; never use them for admission or real validation.
    let mut members: Vec<Member> = (0..4)
        .map(|n| Member {
            identity: Id(SigningKey::from_bytes(&id(&format!("identity {n}")).0)
                .verifying_key()
                .to_bytes()),
            signer: SigningKey::from_bytes(&id(&format!("slot {n}")).0),
            path: (0..16)
                .map(|i| id(&format!("opaque sibling {n}/{i}")))
                .collect(),
        })
        .collect();
    members.sort_by_key(|m| m.identity);
    let owner = Owner {
        threshold: 1,
        keys: vec![members[0].identity],
    };
    let mut config = Configuration {
        currency: id("currency"),
        domain: id("domain"),
        epoch: 0,
        first_sequence: SEQ,
        pool_epoch: 0,
        validators: vec![],
        initial_anchor: id("anchor"),
        succession: Id::digest(b"RLD-HANDOFF-1"),
        signature_profile: Id::digest(b"RLD-ED25519-HEIGHT-POOL-PBFT-SUMMARY-2"),
        custody_profile: id("custody"),
        limits: Limits::default(),
        fee_policy: FeePolicy {
            service_owner: owner.clone(),
            archive_owner: owner.clone(),
            archive_custodians: owner,
            minimum_service: Amount(1),
            minimum_archive: Amount(1),
            minimum_work_author: Amount(1),
        },
    };
    config.validators = members
        .iter()
        .map(|m| Validator {
            identity: m.identity,
            // SEQ is the first key position, hence every companion is on the right.
            native_root: m.path.iter().fold(
                key_leaf(&config, m.identity, false, 0, m.slot_key()),
                |left, right| key_node(config.currency, left, *right),
            ),
            controller_root: id(&format!("unused controller {}", m.identity)),
        })
        .collect();
    assert_eq!(config.quorum().unwrap(), 3);
    (config, members)
}

fn apply(e: &mut Engine, m: Message) -> anyhow::Result<Vec<Action>> {
    // Exercise the production canonical Message decoder as well as Engine::handle.
    let wire = encode(&m);
    e.handle(&decode(&wire, rld_protocol::MAX_CAPSULE)?)
}

fn same_after_rejection(e: &mut Engine, m: Message, reason: &str) {
    let prior = encode(e);
    assert!(apply(e, m).unwrap_err().to_string().contains(reason));
    assert_eq!(encode(e), prior);
}

fn expect_sign(actions: &[Action], phase: u8, expected: Id) {
    assert!(
        matches!(actions, [Action::Sign { phase: actual, statement }] if *actual == phase && *statement == expected)
    );
}

#[test]
fn four_ordering_replicas_preserve_prepared_choice_and_distinct_quorum() {
    let (cfg, members) = committee();
    let mut replicas: Vec<Engine> = (0..4)
        .map(|_| Engine::new(cfg.clone(), cfg.domain, None, SEQ).unwrap())
        .collect();
    let batch = Batch { operations: vec![] };
    let header = Checkpoint {
        profile: "offline ordering fixture".into(),
        currency: cfg.currency,
        domain: cfg.domain,
        sequence: SEQ,
        predecessor: id("predecessor"),
        old_root: id("old root"),
        new_root: id("new root"),
        batch: id("fixture batch"),
        configuration: cfg.id(),
        material_root: id("material"),
    };
    let material = Payload::Native { batch, header };
    let statement = material.statement();
    let proposal0 = Proposal {
        preprepare: members[0].vote(&replicas[0], 0, 1, statement),
        body: Blob(encode(&material)),
    };
    let prepares0: Vec<Vote> = members[..3]
        .iter()
        .map(|m| m.vote(&replicas[0], 0, 2, statement))
        .collect();
    for peer in &mut replicas[..3] {
        expect_sign(
            &apply(peer, Message::Proposal(proposal0.clone())).unwrap(),
            2,
            statement,
        );
        for vote in [&prepares0[0], &prepares0[1], &prepares0[1]] {
            assert!(apply(peer, Message::Vote(vote.clone())).unwrap().is_empty());
        }
        assert_eq!(peer.prepares.len(), 2);
        assert!(peer.prepared.is_none());
        expect_sign(
            &apply(peer, Message::Vote(prepares0[2].clone())).unwrap(),
            3,
            statement,
        );
    }
    // No commit votes are delivered in view 0. Use real prepared evidence in the
    // summaries, but omit the material according to the deployed wire profile.
    let mut changes = vec![];
    for (peer, member) in replicas[..3].iter_mut().zip(&members) {
        let mut summary = peer.prepared.clone().unwrap();
        summary.proposal.body = Blob(vec![]);
        let mut change = ViewChange {
            namespace: cfg.domain,
            sequence: SEQ,
            next_view: 1,
            prepared: Some(summary),
            vote: member.vote(peer, 1, 4, Id::ZERO),
        };
        change.vote = member.vote(peer, 1, 4, peer.change_digest(&change));
        peer.begin_change(&change).unwrap();
        changes.push(change);
    }
    // Serialize/restore one ordering replica's complete state. This is a
    // codec round trip, not a claim about the node's separate event journal.
    replicas[0] = decode(&encode(&replicas[0]), rld_protocol::MAX_CAPSULE).unwrap();
    assert_eq!(replicas[0].changing_to, Some(1));
    assert!(!replicas[0].terminal());
    let newview = |e: &Engine, changes: Vec<ViewChange>| NewView {
        leader: members[1].vote(e, 1, 5, e.new_view_digest(&changes, 1)),
        changes,
    };
    let short = newview(&replicas[0], changes[..2].to_vec());
    let duplicate = newview(
        &replicas[0],
        vec![changes[0].clone(), changes[1].clone(), changes[1].clone()],
    );
    let good = newview(&replicas[0], changes);
    for peer in &mut replicas[..3] {
        same_after_rejection(
            peer,
            Message::NewView(short.clone()),
            "new-view binding/quorum",
        );
        same_after_rejection(
            peer,
            Message::NewView(duplicate.clone()),
            "new-view binding/quorum",
        );
        assert_eq!(
            peer.verify_new_view(&good)
                .unwrap()
                .unwrap()
                .preprepare
                .statement,
            statement
        );
        assert!(
            apply(peer, Message::NewView(good.clone()))
                .unwrap()
                .is_empty()
        );
        assert_eq!(peer.view, 1);
        assert!(!peer.terminal());
        assert!(peer.proposal.is_none());
        assert!(peer.prepares.is_empty() && peer.commits.is_empty());
        same_after_rejection(
            peer,
            Message::Vote(prepares0[0].clone()),
            "prepare/commit view",
        );
    }
    let Payload::Native { batch, mut header } = material else {
        unreachable!("native fixture");
    };
    header.new_root = id("alternate fixture root");
    let alternate = Payload::Native { batch, header };
    let alternate_proposal = Proposal {
        preprepare: members[1].vote(&replicas[0], 1, 1, alternate.statement()),
        body: Blob(encode(&alternate)),
    };
    for peer in &mut replicas[..3] {
        same_after_rejection(
            peer,
            Message::Proposal(alternate_proposal.clone()),
            "new-view chosen body",
        );
    }
    let proposal1 = Proposal {
        preprepare: members[1].vote(&replicas[0], 1, 1, statement),
        body: proposal0.body,
    };
    let prepares1: Vec<Vote> = members[..3]
        .iter()
        .map(|m| m.vote(&replicas[0], 1, 2, statement))
        .collect();
    let commits1: Vec<Vote> = members[..3]
        .iter()
        .map(|m| m.vote(&replicas[0], 1, 3, statement))
        .collect();
    for peer in &mut replicas[..3] {
        // Full material must be provided before voting, despite the summary.
        expect_sign(
            &apply(peer, Message::Proposal(proposal1.clone())).unwrap(),
            2,
            statement,
        );
        for p in &prepares1[..2] {
            assert!(apply(peer, Message::Vote(p.clone())).unwrap().is_empty());
        }
        expect_sign(
            &apply(peer, Message::Vote(prepares1[2].clone())).unwrap(),
            3,
            statement,
        );
        for c in [&commits1[0], &commits1[1], &commits1[1]] {
            assert!(apply(peer, Message::Vote(c.clone())).unwrap().is_empty());
        }
        assert!(!peer.terminal());
        let result = apply(peer, Message::Vote(commits1[2].clone())).unwrap();
        assert!(
            matches!(result.as_slice(), [Action::Commit { proposal, qc }] if *proposal == proposal1 && qc.votes == commits1)
        );
        assert!(
            apply(peer, Message::Vote(commits1[2].clone()))
                .unwrap()
                .is_empty()
        );
    }
    let catchup = Message::Finalized {
        proposal: proposal1,
        qc: replicas[0].finalized.clone().unwrap(),
    };
    assert_eq!(replicas[3].view, 0);
    assert!(matches!(
        apply(&mut replicas[3], catchup.clone()).unwrap().as_slice(),
        [Action::Commit { .. }]
    ));
    assert!(apply(&mut replicas[3], catchup).unwrap().is_empty());
    assert!(
        replicas
            .iter()
            .all(|peer| peer.finalized == replicas[0].finalized)
    );
}
