use std::io;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RuntimeMapUpdateDiffReport {
    pub entries_inserted: usize,
    pub entries_updated: usize,
    pub entries_deleted: usize,
    pub entries_unchanged: usize,
}

impl RuntimeMapUpdateDiffReport {
    pub const fn entries_changed(self) -> usize {
        self.entries_inserted + self.entries_updated + self.entries_deleted
    }
}

pub fn apply_runtime_map_update_diff<K, V, Current, Desired, Update, Delete>(
    current: Current,
    desired: Desired,
    mut update: Update,
    mut delete: Delete,
) -> io::Result<RuntimeMapUpdateDiffReport>
where
    K: Ord,
    V: Eq,
    Current: IntoIterator<Item = (K, V)>,
    Desired: IntoIterator<Item = (K, V)>,
    Update: FnMut(&K, &V) -> io::Result<()>,
    Delete: FnMut(&K) -> io::Result<()>,
{
    // Stable sorting preserves the last value of duplicate keys. Most
    // snapshots already arrive in order and need no sorting scratch space.
    fn ordered<K: Ord, V>(input: impl IntoIterator<Item = (K, V)>) -> Vec<(K, V)> {
        let mut entries: Vec<_> = input.into_iter().collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        entries.dedup_by(|next, previous| {
            if next.0 != previous.0 {
                return false;
            }
            std::mem::swap(&mut next.1, &mut previous.1);
            true
        });
        entries
    }
    let current = ordered(current);
    let desired = ordered(desired);
    let mut report = RuntimeMapUpdateDiffReport::default();
    let mut old = current.iter().peekable();
    for (key, value) in &desired {
        while old.peek().is_some_and(|(k, _)| k < key) {
            old.next();
        }
        if let Some((_, existing)) = old.next_if(|(k, _)| k == key) {
            if existing == value {
                report.entries_unchanged += 1;
            } else {
                update(key, value)?;
                report.entries_updated += 1;
            }
        } else {
            update(key, value)?;
            report.entries_inserted += 1;
        }
    }
    // Complete all writes before deleting anything, including on failure.
    let mut new = desired.iter().peekable();
    for (key, _) in &current {
        while new.peek().is_some_and(|(k, _)| k < key) {
            new.next();
        }
        if new.next_if(|(k, _)| k == key).is_none() {
            delete(key)?;
            report.entries_deleted += 1;
        }
    }
    Ok(report)
}

#[test]
fn unordered_duplicates_use_last_value_and_never_delete_before_update() {
    let calls = std::cell::RefCell::new(Vec::new());
    let report = apply_runtime_map_update_diff(
        [(3, 9), (1, 4), (2, 1), (2, 2), (5, 3)],
        [(4, 6), (2, 2), (3, 7), (4, 8)],
        |&k, &v| {
            calls.borrow_mut().push((k, Some(v)));
            Ok(())
        },
        |&k| {
            calls.borrow_mut().push((k, None));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(report.entries_unchanged, 1);
    assert_eq!(
        calls.into_inner(),
        [(3, Some(7)), (4, Some(8)), (1, None), (5, None)]
    );
}
