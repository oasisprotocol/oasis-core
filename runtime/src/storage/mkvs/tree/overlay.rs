use std::{
    collections::{btree_map, BTreeMap, HashSet},
    iter::Peekable,
};

use anyhow::{Error, Result};

use crate::{
    common::{crypto::hash::Hash, namespace::Namespace},
    storage::mkvs::{self, tree::Key, Proof},
};

/// A key-value tree overlay that holds all updates in memory and only commits them if requested.
/// This can be used to create snapshots that can be discarded.
///
/// While updates (inserts, removes) are stored in the overlay, reads are not cached in the overlay
/// as the inner tree has its own cache and double caching makes less sense.
pub struct OverlayTree<T: mkvs::FallibleMKVS> {
    inner: T,
    overlay: BTreeMap<Vec<u8>, Vec<u8>>,
    dirty: HashSet<Vec<u8>>,
}

impl<T: mkvs::FallibleMKVS> OverlayTree<T> {
    /// Create a new overlay tree.
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            overlay: BTreeMap::new(),
            dirty: HashSet::new(),
        }
    }

    /// Get an existing key.
    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        // For dirty values, check the overlay.
        if self.dirty.contains(key) {
            return Ok(self.overlay.get(key).cloned());
        }

        // Otherwise fetch from inner tree.
        self.inner.get(key)
    }

    pub fn get_proof(&self, key: &[u8]) -> Result<Option<Proof>> {
        if !self.dirty.is_empty() {
            Err(Error::msg(
                "overlay tree proofs are not supported when there are dirty values",
            ))?;
        }

        self.inner.get_proof(key)
    }

    /// Insert a key/value pair into the tree.
    pub fn insert(&mut self, key: &[u8], value: &[u8]) -> Result<Option<Vec<u8>>> {
        let previous = self.get(key)?;

        self.overlay.insert(key.to_owned(), value.to_owned());
        self.dirty.insert(key.to_owned());

        Ok(previous)
    }

    /// Remove entry with given key, returning the value at the key if the key was previously
    /// in the database.
    pub fn remove(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        // For dirty values, remove from the overlay.
        if self.dirty.contains(key) {
            return Ok(self.overlay.remove(key));
        }

        let value = self.inner.get(key)?;

        // Do not treat a value as dirty if it was not dirty before and did not exist in the inner tree.
        if value.is_some() {
            self.dirty.insert(key.to_owned());
        }
        Ok(value)
    }

    /// Return an iterator over the tree.
    pub fn iter(&self) -> OverlayTreeIterator<'_, T> {
        OverlayTreeIterator::new(self)
    }

    /// Commit any modifications to the underlying tree.
    pub fn commit(&mut self) -> Result<mkvs::WriteLog> {
        let mut log: mkvs::WriteLog = Vec::new();

        // Insert all items present in the overlay.
        for (key, value) in &self.overlay {
            self.inner.insert(key, value)?;
            self.dirty.remove(key);

            log.push(mkvs::LogEntry {
                key: key.clone(),
                value: Some(value.clone()),
            });
        }
        self.overlay.clear();

        // Any remaining dirty items must have been removed.
        for key in &self.dirty {
            self.inner.remove(key)?;

            log.push(mkvs::LogEntry {
                key: key.clone(),
                value: None,
            });
        }
        self.dirty.clear();

        Ok(log)
    }

    /// Commit any modifications to the underlying tree and then immediately commit the underlying
    /// tree, returning the new root hash.
    pub fn commit_both(
        &mut self,
        namespace: Namespace,
        version: u64,
    ) -> Result<(mkvs::WriteLog, Hash)> {
        // First commit modifications to the underlying tree.
        let write_log = self.commit()?;
        // Then commit the underlying tree.
        let root_hash = self.inner.commit(namespace, version)?;

        Ok((write_log, root_hash))
    }
}

/// Returns true iff `next` is `key` followed by zero bytes, and all keys between them that are at
/// least `min_len` bytes long are dirty.
///
/// Keys that are `key` followed by fewer zero bytes are the only ones that can sort between `key`
/// and `next`.
fn only_dirty_between(dirty: &HashSet<Vec<u8>>, key: &[u8], next: &[u8], min_len: usize) -> bool {
    next.len() >= min_len
        && next.starts_with(key)
        && next[key.len()..].iter().all(|&b| b == 0)
        && (min_len..next.len()).all(|len| dirty.contains(&next[..len]))
}

/// An operation on the inner iterator of an overlay tree iterator.
enum InnerOp<'tree> {
    /// Seek the inner iterator to the given key.
    Seek(&'tree [u8]),
    /// Advance the inner iterator past its current entry.
    Next,
}

/// An iterator over the `OverlayTree`.
pub struct OverlayTreeIterator<'tree, T: mkvs::FallibleMKVS> {
    tree: &'tree OverlayTree<T>,

    inner: Box<dyn mkvs::Iterator + 'tree>,
    /// Operation that moves the inner iterator past the current item, if it has been deferred.
    ///
    /// The inner iterator must not be used until the operation is performed.
    inner_pending: Option<InnerOp<'tree>>,
    overlay: Peekable<btree_map::Range<'tree, Vec<u8>, Vec<u8>>>,

    key: Option<Vec<u8>>,
    value: Option<Vec<u8>>,
}

impl<'tree, T: mkvs::FallibleMKVS> OverlayTreeIterator<'tree, T> {
    fn new(tree: &'tree OverlayTree<T>) -> Self {
        Self {
            tree,
            inner: tree.inner.iter(),
            inner_pending: None,
            overlay: tree.overlay.range(vec![]..).peekable(),
            key: None,
            value: None,
        }
    }

    /// Returns true iff the current item is taken from the inner iterator.
    fn inner_is_current(&mut self) -> bool {
        if self.inner_pending.is_some() || !self.inner.is_valid() {
            return false;
        }
        let i_key = self.inner.get_key().as_ref().expect("inner.is_valid");
        if self.tree.dirty.contains(i_key) {
            // The overlay has the current state of the entry, and its next item comes first (see
            // update_iterator_position).
            return false;
        }
        // Overlay keys are always dirty, so they cannot be equal to the key.
        match self.overlay.peek() {
            Some((o_key, _)) => i_key < *o_key,
            None => true,
        }
    }

    /// Returns true iff the next overlay item is the first item at or after (if `inclusive`) or
    /// after `key`, regardless of the entries of the inner iterator.
    ///
    /// This is the case if its key is `key` followed by zero bytes, and the keys between them have
    /// been removed in the overlay. As the overlay does not contain any keys between them, they have
    /// been removed if they are dirty.
    fn overlay_known(&mut self, key: &[u8], inclusive: bool) -> bool {
        let tree = self.tree;
        let min_len = if inclusive { key.len() } else { key.len() + 1 };
        matches!(
            self.overlay.peek(),
            Some((o_key, _)) if only_dirty_between(&tree.dirty, key, o_key, min_len)
        )
    }

    /// Update the current item.
    ///
    /// If `overlay_known` is true, the next overlay item is the next item regardless of the entries
    /// of the inner iterator that follow the previous item.
    fn update_iterator_position(&mut self, overlay_known: bool) {
        // Only move the inner iterator past the previous item when the entries that follow it are
        // needed, as fetching them could fail.
        if !overlay_known {
            match self.inner_pending.take() {
                Some(InnerOp::Seek(key)) => self.inner.seek(key),
                Some(InnerOp::Next) => {
                    self.inner.next();
                }
                None => {}
            }
        }

        // Skip over any dirty entries from the inner iterator, as the overlay has their current state.
        // Stop at an entry if the next overlay item does not sort after it or is the next item after
        // it (see overlay_known), as that item is the next one regardless of the entries that follow
        // in the inner iterator, and fetching them could fail. The entry is skipped once the entries
        // after it are needed.
        let tree = self.tree;
        loop {
            if self.inner_pending.is_some() || !self.inner.is_valid() {
                break;
            }
            let i_key = self.inner.get_key().as_ref().expect("inner.is_valid");
            if !tree.dirty.contains(i_key) {
                break;
            }
            if matches!(
                self.overlay.peek(),
                Some((o_key, _)) if *o_key <= i_key
                    || only_dirty_between(&tree.dirty, i_key, o_key, i_key.len() + 1)
            ) {
                break;
            }
            self.inner.next();
        }

        if self.inner.error().is_some() {
            // The inner iterator failed, so it is not known which items it would have returned.
            // Stop instead of only returning items from the overlay.
            self.key = None;
            self.value = None;
            return;
        }

        if self.inner_is_current() {
            // Key of inner iterator is smaller than the key of the overlay iterator.
            self.key = self.inner.get_key().clone();
            self.value = self.inner.get_value().clone();
        } else if let Some((o_key, o_value)) = self.overlay.peek() {
            // Key of overlay iterator is smaller than or equal to the key of the inner iterator.
            self.key = Some(o_key.to_vec());
            self.value = Some(o_value.to_vec());
        } else {
            // Both iterators are invalid.
            self.key = None;
            self.value = None;
        }
    }

    fn next(&mut self) {
        let Some(key) = self.key.take() else {
            // There is no current item to move past.
            return;
        };

        if self.inner_is_current() {
            // Defer advancing the inner iterator, as the next item may be known without it.
            self.inner_pending = Some(InnerOp::Next);
        } else {
            self.overlay.next();
            // The inner iterator may be positioned at a dirty entry that does not sort after the
            // current item, which it then needs to be advanced past.
            if self.inner_pending.is_none()
                && self.inner.is_valid()
                && self.inner.get_key().as_ref().expect("inner.is_valid") <= &key
            {
                self.inner_pending = Some(InnerOp::Next);
            }
        }

        let overlay_known = self.overlay_known(&key, false);
        self.update_iterator_position(overlay_known);
    }
}

impl<T: mkvs::FallibleMKVS> Iterator for OverlayTreeIterator<'_, T> {
    type Item = (Vec<u8>, Vec<u8>);

    fn next(&mut self) -> Option<Self::Item> {
        use mkvs::Iterator;

        if !self.is_valid() {
            return None;
        }

        let key = self.key.as_ref().expect("iterator is valid").clone();
        let value = self.value.as_ref().expect("iterator is valid").clone();
        OverlayTreeIterator::next(self);

        Some((key, value))
    }
}

impl<T: mkvs::FallibleMKVS> mkvs::Iterator for OverlayTreeIterator<'_, T> {
    fn set_prefetch(&mut self, prefetch: usize) {
        self.inner.set_prefetch(prefetch)
    }

    fn is_valid(&self) -> bool {
        self.key.is_some()
    }

    fn error(&self) -> &Option<Error> {
        self.inner.error()
    }

    fn rewind(&mut self) {
        self.seek(&[]);
    }

    fn seek(&mut self, key: &[u8]) {
        self.overlay = self.tree.overlay.range(key.to_vec()..).peekable();
        // If the first overlay item is known to be the first item regardless of the entries of the
        // inner iterator, defer seeking it until they are needed. It can then be sought to the
        // overlay item, as entries at the removed keys before the item are skipped anyway.
        let overlay_known = self.overlay_known(key, true);
        if overlay_known {
            let &(o_key, _) = self.overlay.peek().expect("overlay item is known");
            self.inner_pending = Some(InnerOp::Seek(o_key.as_slice()));
        } else {
            self.inner_pending = None;
            self.inner.seek(key);
        }

        self.update_iterator_position(overlay_known);
    }

    fn get_key(&self) -> &Option<Key> {
        &self.key
    }

    fn get_value(&self) -> &Option<Vec<u8>> {
        &self.value
    }

    fn next(&mut self) {
        OverlayTreeIterator::next(self)
    }
}

impl<T: mkvs::FallibleMKVS> mkvs::MKVS for OverlayTree<T> {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.get(key).unwrap()
    }

    fn get_proof(&self, key: &[u8]) -> Option<Proof> {
        self.get_proof(key).unwrap()
    }

    fn cache_contains_key(&self, key: &[u8]) -> bool {
        // For dirty values, check the overlay.
        if self.dirty.contains(key) {
            return self.overlay.contains_key(key);
        }
        self.inner.cache_contains_key(key)
    }

    fn insert(&mut self, key: &[u8], value: &[u8]) -> Option<Vec<u8>> {
        self.insert(key, value).unwrap()
    }

    fn remove(&mut self, key: &[u8]) -> Option<Vec<u8>> {
        self.remove(key).unwrap()
    }

    fn prefetch_prefixes(&self, prefixes: &[mkvs::Prefix], limit: u16) {
        self.inner.prefetch_prefixes(prefixes, limit).unwrap()
    }

    fn iter(&self) -> Box<dyn mkvs::Iterator + '_> {
        // As with the other infallible methods, panic on errors as callers can otherwise not
        // distinguish a failed iteration from one that returned fewer items.
        Box::new(PanickingIterator(self.iter()))
    }

    fn commit(&mut self, namespace: Namespace, version: u64) -> Result<(mkvs::WriteLog, Hash)> {
        self.commit_both(namespace, version)
    }
}

/// An iterator wrapper that panics when the inner iterator fails.
///
/// The panic happens when the caller inspects the position that could not be reached, not when
/// moving there, as standard iteration advances past the returned item before it is needed.
struct PanickingIterator<I: mkvs::Iterator>(I);

impl<I: mkvs::Iterator> PanickingIterator<I> {
    fn check(&self) {
        if let Some(err) = self.0.error() {
            panic!("mkvs: iteration failed: {}", err);
        }
    }
}

impl<I: mkvs::Iterator> Iterator for PanickingIterator<I> {
    type Item = (Vec<u8>, Vec<u8>);

    fn next(&mut self) -> Option<Self::Item> {
        self.check();
        Iterator::next(&mut self.0)
    }
}

impl<I: mkvs::Iterator> mkvs::Iterator for PanickingIterator<I> {
    fn set_prefetch(&mut self, prefetch: usize) {
        self.0.set_prefetch(prefetch)
    }

    fn is_valid(&self) -> bool {
        self.check();
        self.0.is_valid()
    }

    fn error(&self) -> &Option<Error> {
        self.0.error()
    }

    fn rewind(&mut self) {
        self.0.rewind();
    }

    fn seek(&mut self, key: &[u8]) {
        self.0.seek(key);
    }

    fn get_key(&self) -> &Option<Key> {
        self.check();
        self.0.get_key()
    }

    fn get_value(&self) -> &Option<Vec<u8>> {
        self.check();
        self.0.get_value()
    }

    fn next(&mut self) {
        mkvs::Iterator::next(&mut self.0);
    }
}

#[cfg(test)]
mod test {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::storage::mkvs::{
        sync::NoopReadSyncer,
        tests::{tree_with_unavailable_right_subtree, unavailable_tree},
        tree::iterator::test::test_iterator_with,
        RootType, Tree, MKVS,
    };

    #[test]
    fn test_overlay_iterator_inner_error() {
        // Directly add an item to the overlay as inserting would fail on the unavailable tree.
        let mut overlay = OverlayTree::new(unavailable_tree());
        overlay.overlay.insert(b"key".to_vec(), b"value".to_vec());
        overlay.dirty.insert(b"key".to_vec());

        // The iterator must not only return items from the overlay when the inner iterator fails.
        let mut it = overlay.iter();
        mkvs::Iterator::rewind(&mut it);
        assert!(mkvs::Iterator::error(&it).is_some(), "iterator should fail");
        assert!(!mkvs::Iterator::is_valid(&it), "iterator should be invalid");
        assert_eq!(None, Iterator::next(&mut it));
    }

    #[test]
    #[should_panic(expected = "mkvs: iteration failed")]
    fn test_overlay_mkvs_iterator_panics_on_error() {
        let overlay = OverlayTree::new(unavailable_tree());
        let mut it = MKVS::iter(&overlay);
        it.rewind();
        it.is_valid();
    }

    #[test]
    fn test_overlay_mkvs_iterator_successor_error() {
        // The key [0x52] cannot be fetched.
        let tree = tree_with_unavailable_right_subtree(&[&[0x51], &[0x52]]);
        let overlay = OverlayTree::new(tree);
        let mut it = MKVS::iter(&overlay);
        it.rewind();

        // The first item must be returned even though the item after it cannot be fetched.
        assert_eq!(
            Some((vec![0x51], b"value".to_vec())),
            Iterator::next(&mut it)
        );

        // Requesting the next item must fail.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            Iterator::next(&mut it);
        }));
        assert!(result.is_err(), "requesting the next item should panic");
    }

    #[test]
    fn test_overlay_mkvs_iterator_shadowed_successor_error() {
        // The key [0x52] cannot be fetched.
        let tree = tree_with_unavailable_right_subtree(&[&[0x51], &[0x52]]);
        let mut overlay = OverlayTree::new(tree);
        overlay.insert(&[0x51], b"updated").unwrap();
        let mut it = MKVS::iter(&overlay);
        it.rewind();

        // The updated first item must be returned even though the item after the one it shadows
        // cannot be fetched.
        assert_eq!(
            Some((vec![0x51], b"updated".to_vec())),
            Iterator::next(&mut it)
        );

        // Requesting the next item must fail.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            Iterator::next(&mut it);
        }));
        assert!(result.is_err(), "requesting the next item should panic");
    }

    #[test]
    fn test_overlay_mkvs_iterator_known_items_before_error() {
        // Items are known without the inner tree when they are at the seek key or immediately follow
        // the previous item, i.e., are the previous key followed by a single zero byte, as no key can
        // sort between them.
        type Op<'a> = (&'a [u8], Option<&'a [u8]>);
        type Item<'a> = (&'a [u8], &'a [u8]);
        // Name, operations on the overlay, seek key and expected items.
        type Case<'a> = (&'a str, &'a [Op<'a>], &'a [u8], &'a [Item<'a>]);
        let cases: &[Case] = &[
            (
                "exact seek",
                &[(&[0x51, 0x80], Some(b"a"))],
                &[0x51, 0x80],
                &[(&[0x51, 0x80], b"a")],
            ),
            (
                "exact seek followed by successors",
                &[
                    (&[0x51, 0x80], Some(b"a")),
                    (&[0x51, 0x80, 0x00], Some(b"b")),
                    (&[0x51, 0x80, 0x00, 0x00], Some(b"c")),
                    (&[0x51, 0x80, 0x00, 0x01], Some(b"d")),
                ],
                &[0x51, 0x80],
                &[
                    (&[0x51, 0x80], b"a"),
                    (&[0x51, 0x80, 0x00], b"b"),
                    (&[0x51, 0x80, 0x00, 0x00], b"c"),
                ],
            ),
            (
                "inner item followed by successor",
                &[(&[0x51, 0x00], Some(b"a"))],
                &[],
                &[(&[0x51], b"value"), (&[0x51, 0x00], b"a")],
            ),
            (
                "updated item followed by successor",
                &[(&[0x51], Some(b"a")), (&[0x51, 0x00], Some(b"b"))],
                &[],
                &[(&[0x51], b"a"), (&[0x51, 0x00], b"b")],
            ),
            (
                "removed item followed by successor",
                &[(&[0x51], None), (&[0x51, 0x00], Some(b"a"))],
                &[],
                &[(&[0x51, 0x00], b"a")],
            ),
            (
                "removed seek key followed by successor",
                &[
                    (&[0x51, 0x80], Some(b"a")),
                    (&[0x51, 0x80], None),
                    (&[0x51, 0x80, 0x00], Some(b"b")),
                ],
                &[0x51, 0x80],
                &[(&[0x51, 0x80, 0x00], b"b")],
            ),
            (
                "exact seek followed by removed successor",
                &[
                    (&[0x51, 0x80], Some(b"a")),
                    (&[0x51, 0x80, 0x00], Some(b"b")),
                    (&[0x51, 0x80, 0x00], None),
                    (&[0x51, 0x80, 0x00, 0x00], Some(b"c")),
                ],
                &[0x51, 0x80],
                &[(&[0x51, 0x80], b"a"), (&[0x51, 0x80, 0x00, 0x00], b"c")],
            ),
            (
                "inner item followed by removed successor",
                &[
                    (&[0x51, 0x00], Some(b"a")),
                    (&[0x51, 0x00], None),
                    (&[0x51, 0x00, 0x00], Some(b"b")),
                ],
                &[],
                &[(&[0x51], b"value"), (&[0x51, 0x00, 0x00], b"b")],
            ),
            (
                "removed item followed by removed successor",
                &[
                    (&[0x51], None),
                    (&[0x51, 0x00], Some(b"a")),
                    (&[0x51, 0x00], None),
                    (&[0x51, 0x00, 0x00], Some(b"b")),
                ],
                &[],
                &[(&[0x51, 0x00, 0x00], b"b")],
            ),
        ];

        for (name, ops, seek, expected) in cases {
            // The key [0x52] cannot be fetched.
            let tree = tree_with_unavailable_right_subtree(&[&[0x51], &[0x52]]);
            let mut overlay = OverlayTree::new(tree);
            for (key, value) in *ops {
                match value {
                    Some(value) => overlay.insert(key, value).unwrap(),
                    None => overlay.remove(key).unwrap(),
                };
            }

            // The known items must be returned, and requesting the item after them must fail.
            let mut it = MKVS::iter(&overlay);
            it.seek(seek);
            let mut actual = Vec::new();
            loop {
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    Iterator::next(&mut it)
                })) {
                    Ok(Some(item)) => actual.push(item),
                    Ok(None) => panic!("iteration should fail ({})", name),
                    Err(_) => break,
                }
            }
            let expected: Vec<_> = expected
                .iter()
                .map(|(k, v)| (k.to_vec(), v.to_vec()))
                .collect();
            assert_eq!(expected, actual, "items ({})", name);
        }
    }

    #[test]
    fn test_overlay_iterator_unpositioned() {
        let mut overlay = OverlayTree::new(
            Tree::builder()
                .with_root_type(RootType::State)
                .build(Box::new(NoopReadSyncer)),
        );
        overlay.insert(b"key", b"value").unwrap();

        // An iterator that has not been positioned is not valid, also after advancing it.
        let mut it = overlay.iter();
        assert!(!mkvs::Iterator::is_valid(&it), "iterator should be invalid");
        mkvs::Iterator::next(&mut it);
        assert!(!mkvs::Iterator::is_valid(&it), "iterator should be invalid");
        assert_eq!(None, Iterator::next(&mut it));

        // Once positioned, it returns the items.
        mkvs::Iterator::rewind(&mut it);
        assert_eq!(
            Some((b"key".to_vec(), b"value".to_vec())),
            Iterator::next(&mut it)
        );
        assert!(!mkvs::Iterator::is_valid(&it), "iterator should be invalid");
    }

    /// Simple deterministic xorshift PRNG.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }

        /// Generate a short key over a small alphabet, so that many keys share prefixes or are
        /// prefixes of other keys.
        fn key(&mut self) -> Vec<u8> {
            (0..self.next(4))
                .map(|_| [0x00, 0x0f, 0x80, 0xf0, 0xff][self.next(5)])
                .collect()
        }

        /// Apply random insertions and removals of new and existing keys to the overlay and the
        /// expected entries. Operations that fail must not modify the overlay.
        fn modify<T: mkvs::FallibleMKVS>(
            &mut self,
            overlay: &mut OverlayTree<T>,
            expected: &mut BTreeMap<Vec<u8>, Vec<u8>>,
        ) {
            for i in 0..self.next(30) {
                let mut key = self.key();
                if !expected.is_empty() && self.next(2) == 0 {
                    key = expected
                        .keys()
                        .nth(self.next(expected.len()))
                        .unwrap()
                        .clone();
                    // Also use keys that immediately follow existing keys, so that no key can sort
                    // between them.
                    if self.next(2) == 0 {
                        key.push(0);
                    }
                }
                if self.next(2) == 0 {
                    let value = format!("updated {}", i).into_bytes();
                    if overlay.insert(&key, &value).is_ok() {
                        expected.insert(key, value);
                    }
                } else if overlay.remove(&key).is_ok() {
                    expected.remove(&key);
                }
            }
        }
    }

    #[test]
    fn test_overlay_iterator_random() {
        let mut rng = Rng(0x9e3779b97f4a7c15);
        for round in 0..200 {
            let mut tree = Tree::builder()
                .with_capacity(0, 0)
                .with_root_type(RootType::State)
                .build(Box::new(NoopReadSyncer));
            let mut expected = BTreeMap::new();
            for _ in 0..rng.next(40) {
                let key = rng.key();
                tree.insert(&key, b"value").unwrap();
                expected.insert(key, b"value".to_vec());
            }
            Tree::commit(&mut tree, Default::default(), 0).unwrap();

            let mut overlay = OverlayTree::new(&mut tree);
            rng.modify(&mut overlay, &mut expected);

            for _ in 0..20 {
                let seek = rng.key();
                let mut it = overlay.iter();
                mkvs::Iterator::seek(&mut it, &seek);
                let actual: Vec<_> = it.by_ref().collect();
                assert!(
                    mkvs::Iterator::error(&it).is_none(),
                    "iterator should not fail"
                );
                let expected: Vec<_> = expected
                    .range(seek.clone()..)
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                assert_eq!(
                    expected, actual,
                    "items after seek {:?} in round {}",
                    seek, round
                );
            }
        }
    }

    #[test]
    fn test_overlay_iterator_random_unavailable() {
        let mut rng = Rng(0x2545f4914f6cdd1d);
        for round in 0..300 {
            // Include keys on both sides of the first bit, so that the root branches there and keys
            // with the first bit set are in the right subtree, which cannot be fetched.
            let mut keys = vec![vec![0x00], vec![0xff]];
            keys.extend((0..rng.next(40)).map(|_| rng.key()));
            let available: BTreeSet<Vec<u8>> = keys
                .iter()
                .filter(|key| key.first().is_none_or(|b| *b < 0x80))
                .cloned()
                .collect();
            let tree = tree_with_unavailable_right_subtree(
                &keys.iter().map(Vec::as_slice).collect::<Vec<_>>(),
            );
            let mut expected: BTreeMap<Vec<u8>, Vec<u8>> = keys
                .into_iter()
                .map(|key| (key, b"value".to_vec()))
                .collect();

            let mut overlay = OverlayTree::new(tree);
            rng.modify(&mut overlay, &mut expected);

            for _ in 0..20 {
                let seek = rng.key();
                let mut it = overlay.iter();
                mkvs::Iterator::seek(&mut it, &seek);
                let actual: Vec<_> = it.by_ref().collect();
                assert!(mkvs::Iterator::error(&it).is_some(), "iterator should fail");

                // Items up to the last key that the inner tree can provide are known, as all keys
                // that cannot be fetched sort after it. So are items in the overlay at keys that
                // follow the seek key or a known key with zero bytes, if the keys before them
                // have been removed in the overlay, as no other item can sort between them. The
                // iterator must return them, but nothing after them, as it is not known which keys
                // follow.
                let known_from = |mut key: Vec<u8>, mut last_known: Option<Vec<u8>>| {
                    while overlay.dirty.contains(&key) {
                        if overlay.overlay.contains_key(&key) {
                            last_known = Some(key.clone());
                        }
                        key.push(0);
                    }
                    last_known
                };
                let last_known = available
                    .range(seek.clone()..)
                    .next_back()
                    .and_then(|key| {
                        let mut next = key.clone();
                        next.push(0);
                        known_from(next, Some(key.clone()))
                    })
                    .max(known_from(seek.clone(), None));
                let expected: Vec<_> = expected
                    .range(seek.clone()..)
                    .take_while(|(k, _)| last_known.as_ref().is_some_and(|last| *k <= last))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                assert_eq!(
                    expected, actual,
                    "items after seek {:?} in round {}",
                    seek, round
                );
            }
        }
    }

    #[test]
    fn test_overlay() {
        let mut tree = Tree::builder()
            .with_root_type(RootType::State)
            .build(Box::new(NoopReadSyncer));

        // Generate some items.
        let items = vec![
            (b"key".to_vec(), b"first".to_vec()),
            (b"key 1".to_vec(), b"one".to_vec()),
            (b"key 2".to_vec(), b"two".to_vec()),
            (b"key 5".to_vec(), b"five".to_vec()),
            (b"key 8".to_vec(), b"eight".to_vec()),
            (b"key 9".to_vec(), b"nine".to_vec()),
        ];

        let tests = vec![
            (b"k".to_vec(), 0),
            (b"key 1".to_vec(), 1),
            (b"key 3".to_vec(), 3),
            (b"key 4".to_vec(), 3),
            (b"key 5".to_vec(), 3),
            (b"key 6".to_vec(), 4),
            (b"key 7".to_vec(), 4),
            (b"key 8".to_vec(), 4),
            (b"key 9".to_vec(), 5),
            (b"key A".to_vec(), -1),
        ];

        // Create an overlay over an empty tree and insert some items into the overlay.
        let mut overlay = OverlayTree::new(&mut tree);
        for (key, value) in items.iter() {
            overlay.insert(key, value).unwrap();
        }

        // Test that an overlay-only iterator works correctly.
        let it = overlay.iter();
        test_iterator_with(&items, it, &tests);

        // Insert some items into the underlying tree.
        for (key, value) in items.iter() {
            tree.insert(key, value).unwrap();
        }

        // Create a tree pointer so we can unsafely peek into the tree later.
        let tree_ref = &tree as *const Tree;

        // Create an overlay.
        let mut overlay = OverlayTree::new(&mut tree);

        // Test that all keys can be fetched from an empty overlay.
        for (k, expected_v) in &items {
            let v = overlay.get(k).unwrap();
            assert_eq!(v.as_ref(), Some(expected_v));
        }

        // Test that merged iterator works correctly on an empty overlay (it should behave exactly
        // the same as for the inner tree).
        let it = overlay.iter();
        test_iterator_with(&items, it, &tests);

        // Add some updates to the overlay.
        overlay.remove(b"key 2").unwrap();
        overlay.insert(b"key 7", b"seven").unwrap();
        overlay.remove(b"key 5").unwrap();
        overlay.insert(b"key 5", b"fivey").unwrap();

        // Make sure updates did not propagate to the inner tree.
        // NOTE: This is unsafe as we are otherwise not allowed to reference the inner tree.
        unsafe {
            let tree_ref = &*tree_ref;

            let value = tree_ref.get(b"key 2").unwrap();
            assert_eq!(
                value,
                Some(b"two".to_vec()),
                "value in inner tree should be unchanged"
            );
            let value = tree_ref.get(b"key 7").unwrap();
            assert_eq!(value, None, "value should not exist in inner tree");
        }

        // State of overlay after updates.
        let items = vec![
            (b"key".to_vec(), b"first".to_vec()),
            (b"key 1".to_vec(), b"one".to_vec()),
            (b"key 5".to_vec(), b"fivey".to_vec()),
            (b"key 7".to_vec(), b"seven".to_vec()),
            (b"key 8".to_vec(), b"eight".to_vec()),
            (b"key 9".to_vec(), b"nine".to_vec()),
        ];

        let tests = vec![
            (b"k".to_vec(), 0),
            (b"key 1".to_vec(), 1),
            (b"key 3".to_vec(), 2),
            (b"key 4".to_vec(), 2),
            (b"key 5".to_vec(), 2),
            (b"key 6".to_vec(), 3),
            (b"key 7".to_vec(), 3),
            (b"key 8".to_vec(), 4),
            (b"key 9".to_vec(), 5),
            (b"key A".to_vec(), -1),
        ];

        // Test that all keys can be fetched from an updated overlay.
        for (k, expected_v) in &items {
            let v = overlay.get(k).unwrap();
            assert_eq!(v.as_ref(), Some(expected_v));
        }

        // Make sure that merged overlay iterator works.
        let it = overlay.iter();
        test_iterator_with(&items, it, &tests);

        // Commit the overlay.
        overlay.commit().unwrap();

        // Test that all keys can be fetched from an updated tree.
        for (k, expected_v) in &items {
            let v = tree.get(k).unwrap();
            assert_eq!(v.as_ref(), Some(expected_v));
        }

        // Make sure that the updated tree is correct.
        let it = tree.iter();
        test_iterator_with(&items, it, &tests);
    }
}
