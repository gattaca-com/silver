use raft::eraftpb::{Entry, SnapshotMetadata};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogError {
    IndexGap { expected: u64, actual: u64 },
    IndexOverflow,
    Term { index: u64, term: u64, floor: u64, ceiling: u64 },
    SnapshotMetadata { index: u64, term: u64, ceiling: u64 },
}

/// The rules raft-rs relies on but does not check for entries it persists.
/// `floor` is the term of the entry before them, and `ceiling` the term they
/// are persisted under. Returns the term of the last entry, or `floor`.
pub(super) fn check_entries(
    entries: &[Entry],
    first_index: u64,
    mut floor: u64,
    ceiling: u64,
) -> Result<u64, LogError> {
    for (offset, entry) in (0..).zip(entries) {
        // An earlier entry at `u64::MAX` is refused, so this cannot overflow.
        let expected = first_index + offset;
        if entry.index != expected {
            return Err(LogError::IndexGap { expected, actual: entry.index });
        }
        if entry.index == u64::MAX {
            return Err(LogError::IndexOverflow);
        }
        if entry.term == 0 || entry.term < floor || entry.term > ceiling {
            return Err(LogError::Term { index: entry.index, term: entry.term, floor, ceiling });
        }
        floor = entry.term;
    }
    Ok(floor)
}

pub(super) fn check_snapshot_metadata(
    metadata: &SnapshotMetadata,
    term_ceiling: u64,
) -> Result<(), LogError> {
    let (index, term) = (metadata.index, metadata.term);
    if index == 0 || index == u64::MAX || term == 0 || term > term_ceiling {
        return Err(LogError::SnapshotMetadata { index, term, ceiling: term_ceiling });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(index: u64, term: u64) -> Entry {
        Entry { index, term, ..Entry::default() }
    }

    #[test]
    fn a_run_is_contiguous_with_nondecreasing_terms_inside_its_bounds() {
        assert_eq!(check_entries(&[], 5, 3, 4), Ok(3));
        assert_eq!(check_entries(&[entry(5, 3), entry(6, 3), entry(7, 4)], 5, 3, 4), Ok(4));

        assert!(matches!(check_entries(&[entry(6, 3)], 5, 3, 4), Err(LogError::IndexGap { .. })));
        assert!(matches!(
            check_entries(&[entry(5, 3), entry(7, 3)], 5, 3, 4),
            Err(LogError::IndexGap { .. })
        ));
        assert!(matches!(check_entries(&[entry(5, 2)], 5, 3, 4), Err(LogError::Term { .. })));
        assert!(matches!(check_entries(&[entry(5, 5)], 5, 3, 4), Err(LogError::Term { .. })));
        assert!(matches!(check_entries(&[entry(5, 0)], 5, 0, 4), Err(LogError::Term { .. })));
        assert!(matches!(
            check_entries(&[entry(5, 4), entry(6, 3)], 5, 3, 4),
            Err(LogError::Term { .. })
        ));
        assert_eq!(
            check_entries(&[entry(u64::MAX, 1)], u64::MAX, 1, 1),
            Err(LogError::IndexOverflow)
        );
    }

    #[test]
    fn snapshot_metadata_needs_an_index_and_a_term_within_the_ceiling() {
        let metadata =
            |index, term| SnapshotMetadata { index, term, ..SnapshotMetadata::default() };
        assert!(check_snapshot_metadata(&metadata(9, 4), 4).is_ok());
        assert!(check_snapshot_metadata(&metadata(9, 5), 4).is_err());
        assert!(check_snapshot_metadata(&metadata(9, 0), 4).is_err());
        assert!(check_snapshot_metadata(&metadata(0, 1), 4).is_err());
        assert!(check_snapshot_metadata(&metadata(u64::MAX, 1), 4).is_err());
    }
}
