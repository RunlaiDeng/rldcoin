//! Relation tests only. The callback checks the complete sequence of expected
//! statements. Actual recursive receipt verification belongs to the zkVM run.
use super::*;

const IMAGE: Hash = [7; 32];
const OWNER: Hash = [9; 32];
const BODY: usize = 1 + HEADER;
const FAN: usize = BODY + SCOPE;

fn job(mode: u8) -> Vec<u8> {
    let mut bytes = vec![7; BODY];
    bytes[0] = mode;
    bytes[HEADER] = 8; // Distinct controller epoch.
    bytes
}

fn checked(input: &[u8], claims: &[Vec<u8>]) -> Result<Vec<u8>> {
    let mut expected = claims.iter();
    let result = run(input, |image, child| {
        ensure!(image == IMAGE, "incorrect child image");
        ensure!(expected.next().map(Vec::as_slice) == Some(child), "incorrect child statement");
        Ok(())
    })?;
    ensure!(expected.next().is_none(), "unused child");
    check_journal(&result, IMAGE)?;
    Ok(result)
}

fn shard(role: u8, start: usize, keys: &[u8]) -> Vec<u8> {
    let mut bytes = job(1);
    bytes.extend(scope(&OWNER, role, start, keys.len()));
    for &key in keys {
        bytes.extend_from_slice(&[key; PUB]);
    }
    bytes
}

fn pair(role: u8, keys: [u8; 2]) -> (Vec<u8>, Vec<Vec<u8>>) {
    let mut bytes = job(2);
    bytes.extend(scope(&OWNER, role, 0, 2));
    bytes.push(2);
    let mut claims = Vec::new();
    for (i, key) in keys.into_iter().enumerate() {
        let child = checked(&shard(role, i, &[key]), &[]).unwrap();
        bytes.extend_from_slice(&child[child.len() - 64..child.len() - 32]);
        bytes.extend(key_id(&[key; PUB]));
        claims.push(child);
    }
    (bytes, claims)
}

#[test]
fn direct_and_recursive_ranges_match_reference_journals() {
    // SHA-256 of the wire journals, computed independently with Python hashlib.
    for (role, reference) in [
        (0, "9b96288310be0de127a0e96aa39900bb8a434be39b6db1643387b33ff5370987"),
        (1, "d08e28d2d7d400ed549aca868099c486a1a540ab1f6d80a9ad5a629bbbe52f23"),
    ] {
        let direct = checked(&shard(role, 0, &[1, 2]), &[]).unwrap();
        let (input, claims) = pair(role, [1, 2]);
        assert_eq!(checked(&input, &claims).unwrap(), direct);
        assert_eq!(hex::encode(hash(&direct)), reference);
        assert!(check_journal(&direct, [8; 32]).is_err());
        assert!(check_journal(&direct[..direct.len() - 1], IMAGE).is_err());
    }
}

#[test]
fn rejects_duplicates_inside_and_across_shards_and_invalid_ranges() {
    assert!(checked(&shard(0, 0, &[1, 1]), &[]).is_err());
    let (input, claims) = pair(0, [1, 1]);
    assert!(checked(&input, &claims).unwrap_err().to_string().contains("shared"));
    for input in [
        shard(0, 0, &[]), shard(0, 1, &[1, 2]), shard(0, KEYS, &[1]),
        shard(0, 0, &[1, 2, 3]), shard(2, 0, &[1]), job(0),
    ] {
        assert!(checked(&input, &[]).is_err());
    }
    let mut input = shard(1, KEYS - 1, &[1]);
    assert!(checked(&input, &[]).is_ok());
    input.push(0);
    assert!(checked(&input, &[]).is_err());
    input.truncate(input.len() - 2);
    assert!(checked(&input, &[]).is_err());
}

#[test]
fn merge_requires_exact_order_context_roots_runs_and_both_checks() {
    let (input, mut claims) = pair(0, [1, 2]);
    assert!(checked(&input, &claims[..1]).is_err());
    claims.swap(0, 1);
    assert!(checked(&input, &claims).is_err());
    claims.swap(0, 1);
    for offset in [1, 33, 65, 97, 105, BODY, BODY + 32, FAN, FAN + 1, FAN + 33, FAN + 97] {
        let mut changed = input.clone();
        changed[offset] ^= 1;
        assert!(checked(&changed, &claims).is_err(), "offset {offset}");
    }
    let mut swapped = input.clone();
    swapped[FAN + 1..].rotate_left(64);
    assert!(checked(&swapped, &claims).is_err());
    assert!(checked(&input[..input.len() - 1], &claims).is_err());
}

// Complete, sorted synthetic ID runs without 524,288 public-key allocations.
fn roster() -> Vec<u8> {
    let mut bytes = job(3);
    bytes.push(4);
    let mut validators = [1u8, 2, 3, 4];
    validators.sort_by_key(|&v| key_id(&[v; PUB]));
    for (i, validator) in validators.into_iter().enumerate() {
        bytes.extend_from_slice(&[validator; PUB]);
        for role in 0..2 {
            let pool = 2 * i + role;
            bytes.extend_from_slice(&[pool as u8 + 1; 32]);
            for index in 0..KEYS {
                let mut id = [0; 32];
                id[28..].copy_from_slice(&((pool * KEYS + index + 1) as u32).to_be_bytes());
                bytes.extend(id);
            }
        }
    }
    bytes
}

fn pool_claims(input: &[u8]) -> Vec<Vec<u8>> {
    let mut claims = Vec::new();
    for row in input[BODY + 1..].chunks_exact(ROW) {
        let owner = key_id(&row[..PUB]);
        for (role, pool) in row[PUB..].chunks_exact(32 + KEYS * 32).enumerate() {
            let s = scope(&owner, role as u8, 0, KEYS);
            claims.push(journal(&input[1..BODY], &s, &pool[..32], &pool[32..]));
        }
    }
    claims
}

#[test]
fn roster_binds_all_eight_pool_claims_and_validator_order() {
    let mut input = roster();
    let mut claims = pool_claims(&input);
    let mut result = checked(&input, &claims).unwrap();
    assert_eq!(hex::encode(hash(&result)),
        "f030f385a149e60ca3d4633fe75a22104432e887e324ac7f8e730762ba0dddd4");
    result[ROSTER.len() + HEADER] = 2;
    assert!(check_journal(&result, IMAGE).is_err());
    assert!(checked(&input, &claims[..7]).is_err());
    claims.swap(0, 1);
    assert!(checked(&input, &claims).is_err());
    claims.swap(0, 1);
    input[BODY] = 2;
    assert!(checked(&input, &claims).is_err());
    input[BODY] = 4;
    assert!(checked(&input[..input.len() - 1], &claims).is_err());
    input[BODY + 1..].rotate_left(ROW);
    assert!(checked(&input, &pool_claims(&input)).unwrap_err().to_string().contains("identity order"));
}

#[test]
fn roster_rejects_duplicates_between_pools_validators_and_identities() {
    let mut input = roster();
    let owner = key_id(&input[BODY + 1..BODY + 1 + PUB]);
    let first = BODY + 1 + PUB + 32;
    let last = input.len() - 32;
    // Recompute the claims after each mutation to exercise the global merge
    // itself. Each individual pool still has strictly increasing IDs.
    for offset in [first + (KEYS + 1) * 32, first + ROW, last] {
        let original = input[offset..offset + 32].to_vec();
        if offset == last {
            input[last..].copy_from_slice(&owner);
        } else {
            input.copy_within(first..first + 32, offset);
        }
        let error = checked(&input, &pool_claims(&input)).unwrap_err();
        assert!(error.to_string().contains("shared"), "{error}");
        input[offset..offset + 32].copy_from_slice(&original);
    }
    input.copy_within(BODY + 1..BODY + 1 + PUB, BODY + 1 + ROW);
    assert!(checked(&input, &pool_claims(&input)).unwrap_err().to_string().contains("identity order"));
}

#[test]
fn ordering_hint_must_be_an_exact_permutation_with_strictly_increasing_ids() {
    let mut input = shard(0, 0, &[1, 2, 3, 4]);
    let direct = checked(&input, &[]).unwrap();
    input[0] = 4;
    assert!(checked(&input, &[]).is_err());
    let mut order = [0_u16, 1, 2, 3];
    order.sort_by_key(|&i| key_id(&[i as u8 + 1; PUB]));
    for i in order {
        input.extend_from_slice(&i.to_be_bytes());
    }
    assert_eq!(checked(&input, &[]).unwrap(), direct);
    let start = input.len() - 8;
    input[start..].rotate_left(2);
    assert!(checked(&input, &[]).is_err());
    input[start..].rotate_right(2);
    input.copy_within(start..start + 2, start + 2);
    assert!(checked(&input, &[]).is_err());
    input[start..start + 2].copy_from_slice(&4_u16.to_be_bytes());
    assert!(checked(&input, &[]).is_err());
    input.pop();
    assert!(checked(&input, &[]).is_err());
}
