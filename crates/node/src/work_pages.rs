//! Read-only navigation for freshly advertised work. Never certifies or spends a slot.
use anyhow::{Result, ensure};
use rld_protocol::{codec::Id, model::Segment, table::Table};
use std::fmt;

pub const PAGE_HEADER: &str = "rld-work-page";
pub const NEXT_HEADER: &str = "rld-work-next";
pub const MAX_PAGE: usize = 256;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct WorkCursor {
    grant: Id,
    end: u32,
}

impl WorkCursor {
    pub fn from_segment(segment: &Segment) -> Self {
        Self {
            grant: segment.grant,
            end: segment.hi,
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        ensure!((66..=72).contains(&value.len()), "work continuation length");
        let (grant, end) = value
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("work continuation format"))?;
        let cursor = Self {
            grant: Id::parse(grant)?,
            end: end.parse()?,
        };
        ensure!(
            (1..=rld_protocol::SLOTS).contains(&cursor.end),
            "work continuation range"
        );
        ensure!(
            cursor.to_string() == value,
            "noncanonical work continuation"
        );
        Ok(cursor)
    }
}

impl fmt::Display for WorkCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.grant, self.end)
    }
}

pub(crate) fn validate_limit(limit: Option<usize>) -> Result<usize> {
    let limit = limit.unwrap_or(MAX_PAGE);
    ensure!((1..=MAX_PAGE).contains(&limit), "work page limit");
    Ok(limit)
}

pub(crate) fn select(
    segments: &Table<Segment>,
    after: Option<WorkCursor>,
    limit: usize,
) -> (Vec<&Segment>, Option<WorkCursor>) {
    // The table is sorted by (grant, cursor); within a grant the verified
    // nonoverlapping live ranges [cursor, hi) make hi strictly increasing too.
    // A normal mint advances cursor, not hi. Do not take/copy the full table.
    let len = segments.len();
    let mut first = 0;
    if let Some(after) = after {
        let mut end = len;
        while first < end {
            let middle = first + (end - first) / 2;
            let segment = segments
                .at(middle)
                .expect("position within native table bounds");
            if WorkCursor::from_segment(segment) <= after {
                first = middle + 1;
            } else {
                end = middle;
            }
        }
    }
    let end = first.saturating_add(limit).min(len);
    let page: Vec<_> = (first..end)
        .map(|i| segments.at(i).expect("position within native table bounds"))
        .collect();
    let next = if end < len {
        page.last().map(|segment| WorkCursor::from_segment(segment))
    } else {
        None
    };
    (page, next)
}

// An unopened slot does not terminate a page. Scan immutable slices of at
// most MAX_PAGE and keep only the requested number of eligible references.
pub(crate) fn eligible(
    segments: &Table<Segment>,
    after: Option<WorkCursor>,
    limit: usize,
    mut is_open: impl FnMut(&Segment) -> Result<bool>,
) -> Result<(Vec<&Segment>, Option<WorkCursor>)> {
    let mut cursor = after;
    let mut selected = Vec::with_capacity(limit);
    loop {
        let (page, next) = select(segments, cursor, MAX_PAGE);
        for item in page {
            if is_open(item)? {
                if selected.len() == limit {
                    let more = selected.last().copied().map(WorkCursor::from_segment);
                    return Ok((selected, more));
                }
                selected.push(item);
            }
        }
        if next.is_none() {
            return Ok((selected, None));
        }
        cursor = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u32) -> Id {
        let mut bytes = [0; 32];
        bytes[28..].copy_from_slice(&n.to_be_bytes());
        Id(bytes)
    }

    fn segment(grant: u32, lo: u32, hi: u32, cursor: u32) -> Segment {
        Segment {
            grant: id(grant),
            lo,
            hi,
            cursor,
            mint_anchor: id(8000),
        }
    }

    fn table(values: Vec<Segment>) -> Table<Segment> {
        Table::from_sorted(id(8001), "synthetic/work-pages", values).unwrap()
    }

    #[test]
    fn eligible_pages_cross_unopened_ranges() {
        let live = table((1..=900).map(|n| segment(n, 0, 10, 0)).collect());
        let visible = |s: &Segment| Ok(s.grant == id(400) || s.grant == id(800));
        let (page, cursor) = eligible(&live, None, 1, visible).unwrap();
        assert_eq!(page[0].grant, id(400));
        assert!(cursor.is_some());
        let (page, cursor) = eligible(&live, cursor, 1, visible).unwrap();
        assert_eq!(page[0].grant, id(800));
        assert!(cursor.is_none());
        assert!(
            eligible(&live, None, 1, |_| Ok(false))
                .unwrap()
                .0
                .is_empty()
        );
    }

    #[test]
    fn bounded_pages_visit_all_4096_unchanged_frontiers_once() {
        let values: Vec<_> = (1..=rld_protocol::ROOTS)
            .map(|n| segment(n, 0, rld_protocol::SLOTS, 0))
            .collect();
        let live = table(values.clone());
        let mut visited = Vec::new();
        let mut after = None;
        loop {
            let (page, next) = select(&live, after, validate_limit(None).unwrap());
            assert_eq!(page.len(), 256);
            visited.extend(page.into_iter().cloned());
            if next.is_none() {
                break;
            }
            after = next;
        }
        assert_eq!(visited, values);
    }

    #[test]
    fn advancing_or_removing_previous_frontier_does_not_repeat_or_skip_its_successor() {
        let a = segment(1, 0, 10, 1);
        let b = segment(1, 10, 20, 10);
        let c = segment(2, 0, 10, 0);
        let initial = table(vec![a.clone(), b.clone(), c.clone()]);
        let (first, next) = select(&initial, None, 1);
        assert_eq!(first, [&a]);
        for updated in [
            vec![Segment { cursor: 3, ..a }, b.clone(), c.clone()],
            vec![b.clone(), c.clone()],
        ] {
            let live = table(updated);
            let (rest, tail) = select(&live, next, 2);
            assert_eq!(rest, [&b, &c]);
            assert!(tail.is_none());
        }
    }

    #[test]
    fn cursors_and_page_limits_are_bounded() {
        let cursor = WorkCursor::from_segment(&segment(1, 0, 10, 1));
        let wire = cursor.to_string();
        assert_eq!(WorkCursor::parse(&wire).unwrap(), cursor);
        for value in [
            "".into(),
            format!("{}:010", id(1)),
            format!("{}:0", id(1)),
            format!("{}:{}", id(1), rld_protocol::SLOTS + 1),
            format!("{}:10000000", id(1)),
        ] {
            assert!(WorkCursor::parse(&value).is_err());
        }
        assert_eq!(validate_limit(None).unwrap(), MAX_PAGE);
        assert!(validate_limit(Some(0)).is_err());
        assert!(validate_limit(Some(MAX_PAGE + 1)).is_err());
    }

    #[test]
    fn an_empty_or_old_tail_requires_a_new_first_page() {
        let a = segment(1, 0, 10, 0);
        let old = WorkCursor::from_segment(&segment(2, 0, 10, 0));
        let live = table(vec![a.clone()]);
        let (tail, next) = select(&live, Some(old), 1);
        assert!(tail.is_empty() && next.is_none());
        assert_eq!(select(&live, None, 1).0, [&a]);
    }
}
