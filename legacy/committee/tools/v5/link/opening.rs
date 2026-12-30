//! Open one absolute position of the public RLD-V5-ORDER-2 tree.
use crate::*;

/// The root commits to the last one or four entries directly. For a tail
/// position the circuit always receives the path of block zero.
pub(super) fn open(
    stream: &Stream,
    index: usize,
) -> Result<(Vec<Id<F>>, Vec<[F; 4]>, Vec<Id<F>>)> {
    let count = stream.ids.len();
    ensure!(matches!(count, 131073 | 524292), "expected a complete roster");
    ensure!(index < count, "position outside roster");
    ensure!(stream.context != [F::ZERO; 8], "empty inventory context");
    ensure!(BLOCK == 512, "unexpected order leaf width");
    let (n, _) = shape(count)?;
    let (ids, tail) = stream.ids.split_at(n);
    let block_index = if index < n { index / BLOCK } else { 0 };
    let start = block_index * BLOCK;
    let mut cursor = block_index;
    let mut siblings = Vec::with_capacity((n / BLOCK).ilog2() as usize);
    let mut roots = Vec::with_capacity(n / BLOCK);
    let mut previous = [0u64; 5];
    let mut input = Vec::with_capacity(11 + 5 * BLOCK);
    for (i, block) in ids.chunks_exact(BLOCK).enumerate() {
        for row in block {
            let current = row.map(|x| x.to_canonical_u64());
            ensure!(current > previous, "zero, duplicate or unordered ID");
            previous = current;
        }
        input.clear();
        input.push(F::from_canonical_u32(LEAF));
        input.extend(stream.context);
        input.extend([fe(i * BLOCK), fe(BLOCK)]);
        input.extend_from_slice(block.as_flattened());
        roots.push(H::hash_no_pad(&input).elements);
    }
    for row in tail {
        let current = row.map(|x| x.to_canonical_u64());
        ensure!(current > previous, "unordered tail");
        previous = current;
    }

    let mut span = BLOCK;
    while span < n {
        siblings.push(roots[cursor ^ 1]);
        cursor >>= 1;
        span *= 2;
        let extra = if span == n { tail } else { &[] };
        for k in 0..roots.len() / 2 {
            input.clear();
            input.push(F::from_canonical_u32(JOIN));
            input.extend(stream.context);
            input.extend([fe(k * span), fe(span + extra.len())]);
            input.extend(roots[2 * k]);
            input.extend(roots[2 * k + 1]);
            input.extend_from_slice(extra.as_flattened());
            roots[k] = H::hash_no_pad(&input).elements;
        }
        roots.truncate(roots.len() / 2);
    }
    ensure!(cursor == 0 && roots.len() == 1, "incomplete opening");
    Ok((ids[start..start + BLOCK].to_vec(), siblings, tail.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openings_match_order_statement() -> Result<()> {
        for count in [131073usize, 524292] {
            let stream = Stream {
                context: std::array::from_fn(|i| fe(count + i)),
                ids: (1..=count)
                    .map(|i| [F::ZERO, F::ZERO, F::ZERO, F::ZERO, fe(i)])
                    .collect(),
            };
            let statement = stream.statement();
            let n = 1usize << count.ilog2();
            for index in [0, n - 1, count - 1] {
                let (block, siblings, tail) = open(&stream, index)?;
                assert_eq!(tail, stream.ids[n..]);
                assert_eq!(siblings.len(), (n / BLOCK).ilog2() as usize);
                let pos = if index < n { index } else { 0 };
                let mut offset = pos / BLOCK * BLOCK;
                assert_eq!(block, stream.ids[offset..offset + BLOCK]);
                let mut input = vec![F::from_canonical_u32(LEAF)];
                input.extend(stream.context);
                input.extend([fe(offset), fe(BLOCK)]);
                input.extend_from_slice(block.as_flattened());
                let mut hash = H::hash_no_pad(&input).elements;
                for (level, sibling) in siblings.into_iter().enumerate() {
                    let width = BLOCK << level;
                    let left = offset & width == 0;
                    offset &= !width;
                    let final_pair = width * 2 == n;
                    let len = if final_pair { count } else { width * 2 };
                    let mut parent = vec![F::from_canonical_u32(JOIN)];
                    parent.extend(stream.context);
                    parent.extend([fe(offset), fe(len)]);
                    parent.extend(if left { hash } else { sibling });
                    parent.extend(if left { sibling } else { hash });
                    if final_pair {
                        parent.extend_from_slice(tail.as_flattened());
                    }
                    hash = H::hash_no_pad(&parent).elements;
                }
                let encoded = hash.map(|v| v.to_canonical_u64().to_be_bytes());
                assert_eq!(&statement[statement.len() - 32..], encoded.as_flattened());
            }
            assert!(open(&stream, count).is_err());
        }
        Ok(())
    }

    #[test]
    fn rejects_short_roster_and_nonincreasing_ids() {
        let mut stream = Stream {
            context: [F::ONE; 8],
            ids: vec![[F::ONE; 5]; 1025],
        };
        assert!(open(&stream, 0).is_err());
        stream.ids.resize(131073, [F::ONE; 5]);
        assert!(open(&stream, 0).is_err());
        stream.ids[0] = [F::ZERO; 5];
        assert!(open(&stream, 0).is_err());
    }
}
