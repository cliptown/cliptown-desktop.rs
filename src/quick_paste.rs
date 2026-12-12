//! Transport-independent picker policy; no OS clipboard interception here.

#[derive(Debug, Default)]
pub struct QuickPastePolicy {
    pending: Option<String>,
}

#[derive(Debug)]
pub struct Snapshot {
    items: Vec<String>,
    surprise_version: Option<String>,
}

impl Snapshot {
    pub fn items(&self) -> &[String] {
        &self.items
    }

    pub fn at_number(&self, number: usize) -> Option<&str> {
        self.items.get(number.checked_sub(1)?).map(String::as_str)
    }

    pub fn move_selection(&self, index: usize, forward: bool) -> Option<usize> {
        let n = self.items.len();
        if n == 0 {
            return None;
        }
        if index >= n {
            return Some(0);
        }
        Some(if forward {
            (index + 1) % n
        } else {
            (index + n - 1) % n
        })
    }
}

impl QuickPastePolicy {
    /// The reconciliation layer must reject replayed revisions before admission.
    pub fn admitted_remote_candidate(&mut self, version: String) {
        self.pending = Some(version);
    }

    pub fn local_copy(&mut self) {
        self.pending = None;
    }

    pub fn intercept_ordinary_paste(&self) -> bool {
        self.pending.is_some()
    }

    pub fn open(&self, recent: impl IntoIterator<Item = String>) -> Snapshot {
        let mut items = Vec::with_capacity(5);
        for id in recent {
            if !items.contains(&id) {
                items.push(id);
                if items.len() == 5 {
                    break;
                }
            }
        }
        Snapshot {
            items,
            surprise_version: self.pending.clone(),
        }
    }

    /// Call only after a valid selection has actually been committed to paste.
    pub fn commit_selection(&mut self, snapshot: &Snapshot, number: usize) -> bool {
        if snapshot.at_number(number).is_none() {
            return false;
        }
        if self.pending == snapshot.surprise_version {
            self.pending = None;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_unique_picker_and_wrapping() {
        let policy = QuickPastePolicy::default();
        let empty = policy.open([]);
        assert_eq!(empty.move_selection(0, true), None);
        let snapshot = policy.open(["a", "a", "b", "c", "d", "e", "f"].map(String::from));
        assert_eq!(snapshot.items().len(), 5);
        assert_eq!(snapshot.at_number(2), Some("b"));
        assert_eq!(snapshot.at_number(0), None);
        assert_eq!(snapshot.at_number(6), None);
        assert_eq!(snapshot.move_selection(0, false), Some(4));
        assert_eq!(snapshot.move_selection(4, true), Some(0));
    }

    #[test]
    fn remote_confirmation_is_version_bound() {
        let mut policy = QuickPastePolicy::default();
        policy.admitted_remote_candidate("r1".into());
        let snapshot = policy.open(["r1".into()]);
        assert!(!policy.commit_selection(&snapshot, 5));
        assert!(policy.intercept_ordinary_paste());
        policy.admitted_remote_candidate("r2".into());
        assert!(policy.commit_selection(&snapshot, 1));
        assert!(policy.intercept_ordinary_paste());
        let newer = policy.open(["r2".into()]);
        assert!(policy.commit_selection(&newer, 1));
        assert!(!policy.intercept_ordinary_paste());
    }
}
