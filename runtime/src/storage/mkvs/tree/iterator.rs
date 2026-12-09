//! Tree iterator.
use std::{collections::VecDeque, fmt};

use anyhow::{Error, Result};

use crate::storage::mkvs::{
    self,
    cache::{Cache, ReadSyncFetcher},
    sync::{IterateRequest, Proof, ReadSync, TreeID},
    tree::{Depth, Key, KeyTrait, NodeBox, NodeKind, NodePtrRef, Root, Tree},
};

pub(super) struct FetcherSyncIterate<'a> {
    key: &'a Key,
    prefetch: usize,
}

impl<'a> FetcherSyncIterate<'a> {
    pub(super) fn new(key: &'a Key, prefetch: usize) -> Self {
        Self { key, prefetch }
    }
}

impl ReadSyncFetcher for FetcherSyncIterate<'_> {
    fn fetch(&self, root: Root, ptr: NodePtrRef, rs: &mut Box<dyn ReadSync>) -> Result<Proof> {
        let rsp = rs.sync_iterate(IterateRequest {
            tree: TreeID {
                root,
                position: ptr.borrow().hash,
            },
            key: self.key.clone(),
            prefetch: self.prefetch as u16,
        })?;
        Ok(rsp.proof)
    }
}

/// Visit state of a node.
#[derive(Debug, PartialEq)]
enum VisitState {
    Before,
    At,
    AtLeft,
    After,
}

/// Atom in the current iterator path. Can be used to resume iteration
/// from a given position.
struct PathAtom {
    ptr: NodePtrRef,
    bit_depth: Depth,
    path: Key,
    state: VisitState,
}

impl fmt::Debug for PathAtom {
    fn fmt(&self, f: &mut fmt::Formatter) -> std::result::Result<(), fmt::Error> {
        f.debug_struct("PathAtom")
            .field("bit_depth", &self.bit_depth)
            .field("path", &self.path)
            .field("state", &self.state)
            .finish()
    }
}

/// Tree iterator.
pub struct TreeIterator<'tree> {
    tree: &'tree Tree,
    prefetch: usize,
    pos: VecDeque<PathAtom>,
    key: Option<Key>,
    value: Option<Vec<u8>>,
    error: Option<Error>,
}

impl<'tree> TreeIterator<'tree> {
    /// Create a new tree iterator.
    fn new(tree: &'tree Tree) -> Self {
        Self {
            tree,
            prefetch: 0,
            pos: VecDeque::new(),
            key: None,
            value: None,
            error: None,
        }
    }

    fn reset(&mut self) {
        self.pos.clear();
        self.key = None;
        self.value = None;
    }

    fn next(&mut self) {
        if self.error.is_some() {
            return;
        }
        if let Err(error) = self.tree.check_usable() {
            self.error = Some(error);
            self.reset();
            return;
        }

        while !self.pos.is_empty() {
            // Start where we left off.
            let atom = self.pos.pop_front().expect("not empty");
            let mut remainder = std::mem::take(&mut self.pos);

            // Remember where the path from root to target node ends (will end).
            let mut cache = self.tree.cache.borrow_mut();
            cache.mark_position();
            for atom in &remainder {
                cache.use_node(atom.ptr.clone());
            }
            drop(cache);

            // Try to proceed with the current node. If we don't succeed, proceed to the
            // next node.
            let key = self.key.take().expect("iterator is valid");
            self.reset();
            if let Err(error) =
                self._next(atom.ptr, atom.bit_depth, atom.path, key.clone(), atom.state)
            {
                self.error = Some(error);
                self.reset();
                return;
            }
            if self.key.is_some() {
                // Key has been found.
                self.pos.append(&mut remainder);
                return;
            }

            self.key = Some(key);
            self.pos = remainder;
        }

        // We have reached the end of the tree, make sure everything is reset.
        self.key = None;
        self.value = None;
    }

    fn _next(
        &mut self,
        ptr: NodePtrRef,
        bit_depth: Depth,
        path: Key,
        mut key: Key,
        mut state: VisitState,
    ) -> Result<()> {
        let node_ref = self.tree.cache.borrow_mut().deref_node_ptr(
            ptr.clone(),
            Some(FetcherSyncIterate::new(&key, self.prefetch)),
        )?;

        match classify_noderef!(?node_ref) {
            NodeKind::None => {
                // Reached a nil node, there is nothing here.
                Ok(())
            }
            NodeKind::Internal => {
                let node_ref = node_ref.unwrap();
                if let NodeBox::Internal(ref n) = *node_ref.borrow() {
                    // Internal node.
                    let bit_length = bit_depth + n.label_bit_length;
                    let new_path = path.merge(bit_depth, &n.label, n.label_bit_length);

                    // Check if the key diverges from the current path. In this case all keys in this
                    // subtree are smaller than the key, so the subtree can be skipped.
                    let cp_len = key.common_prefix_len(key.bit_length(), &new_path, bit_length);
                    if cp_len < key.bit_length().min(bit_length) && key.get_bit(cp_len) {
                        return Ok(());
                    }
                    if cp_len < bit_length {
                        // Otherwise, if the key does not follow the whole path, all keys in this
                        // subtree are larger than the key, so we need to take the first value.
                        // Continue with the path as the key, which all keys in this subtree are at
                        // least as large as. This makes the key select the path to any node that
                        // needs to be fetched, so that the remote syncer includes the node even
                        // when the tree above it has local modifications.
                        key = new_path.split(bit_length, bit_length).0;
                    }

                    // Does lookup key end here? Look into LeafNode.
                    if (state == VisitState::Before && key.bit_length() <= bit_length)
                        || state == VisitState::At
                    {
                        if state == VisitState::Before {
                            self._next(
                                n.leaf_node.clone(),
                                bit_length,
                                path.clone(),
                                key.clone(),
                                VisitState::Before,
                            )?;
                            if self.key.is_some() {
                                // Key has been found.
                                self.pos.push_back(PathAtom {
                                    ptr,
                                    bit_depth,
                                    path,
                                    state: VisitState::At,
                                });
                                return Ok(());
                            }
                        }
                        // Key has not been found, continue with search for next key.
                        if key.bit_length() <= bit_length {
                            key = key.append_bit(bit_length, false);
                        }
                    }

                    if state == VisitState::Before {
                        state = VisitState::At;
                    }

                    // Continue recursively based on a bit value.
                    if (state == VisitState::At && !key.get_bit(bit_length))
                        || state == VisitState::AtLeft
                    {
                        if state == VisitState::At {
                            self._next(
                                n.left.clone(),
                                bit_length,
                                new_path.append_bit(bit_length, false),
                                key.clone(),
                                VisitState::Before,
                            )?;
                            if self.key.is_some() {
                                // Key has been found.
                                self.pos.push_back(PathAtom {
                                    ptr,
                                    bit_depth,
                                    path,
                                    state: VisitState::AtLeft,
                                });
                                return Ok(());
                            }
                        }
                        // Key has not been found, continue with search for next key.
                        key = key.split(bit_length, key.bit_length()).0;
                        key = key.append_bit(bit_length, true);
                    }

                    if state == VisitState::At || state == VisitState::AtLeft {
                        self._next(
                            n.right.clone(),
                            bit_length,
                            new_path.append_bit(bit_length, true),
                            key,
                            VisitState::Before,
                        )?;
                        if self.key.is_some() {
                            // Key has been found.
                            self.pos.push_back(PathAtom {
                                ptr,
                                bit_depth,
                                path,
                                state: VisitState::After,
                            });
                            return Ok(());
                        }
                    }

                    return Ok(());
                }

                unreachable!("node kind is internal node");
            }
            NodeKind::Leaf => {
                // Reached a leaf node.
                let node_ref = node_ref.unwrap();
                if let NodeBox::Leaf(ref n) = *node_ref.borrow() {
                    if n.key >= key {
                        self.key = Some(n.key.clone());
                        self.value = Some(n.value.clone());
                    }
                } else {
                    unreachable!("node kind is leaf node");
                }

                Ok(())
            }
        }
    }
}

impl Iterator for TreeIterator<'_> {
    type Item = (Vec<u8>, Vec<u8>);

    fn next(&mut self) -> Option<Self::Item> {
        use mkvs::Iterator;

        if !self.is_valid() {
            return None;
        }

        let key = self.key.as_ref().expect("iterator is valid").clone();
        let value = self.value.as_ref().expect("iterator is valid").clone();
        TreeIterator::next(self);

        Some((key, value))
    }
}

impl mkvs::Iterator for TreeIterator<'_> {
    fn set_prefetch(&mut self, prefetch: usize) {
        self.prefetch = prefetch;
    }

    fn is_valid(&self) -> bool {
        self.key.is_some()
    }

    fn error(&self) -> &Option<Error> {
        &self.error
    }

    fn rewind(&mut self) {
        self.seek(&[])
    }

    fn seek(&mut self, key: &[u8]) {
        if self.error.is_some() {
            return;
        }
        if let Err(error) = self.tree.check_usable() {
            self.error = Some(error);
            self.reset();
            return;
        }

        self.reset();
        let pending_root = self.tree.cache.borrow().get_pending_root();
        if let Err(error) = self._next(
            pending_root,
            0,
            Key::new(),
            key.to_vec(),
            VisitState::Before,
        ) {
            self.error = Some(error);
            self.reset();
        }
    }

    fn get_key(&self) -> &Option<Key> {
        &self.key
    }

    fn get_value(&self) -> &Option<Vec<u8>> {
        &self.value
    }

    fn next(&mut self) {
        TreeIterator::next(self)
    }
}

impl Tree {
    /// Return an iterator over the tree.
    pub fn iter(&self) -> TreeIterator<'_> {
        TreeIterator::new(self)
    }
}

#[cfg(test)]
pub(super) mod test {
    use std::iter;

    use rustc_hex::FromHex;

    use super::{super::tree_test::generate_key_value_pairs_ex, *};
    use crate::{
        common::crypto::hash::Hash,
        storage::mkvs::{
            interop::{Driver, ProtocolServer},
            sync::{NoopReadSyncer, StatsCollector},
            Iterator, OverlayTree, RootType,
        },
    };

    #[test]
    fn test_iterator() {
        let server = ProtocolServer::new(None);

        let mut tree = Tree::builder()
            .with_root_type(RootType::State)
            .build(Box::new(NoopReadSyncer));

        // Test with an empty tree.
        let mut it = tree.iter();
        it.rewind();
        assert!(
            !it.is_valid(),
            "iterator should be invalid on an empty tree"
        );

        // Test with one item.
        tree.insert(b"key", b"first").unwrap();
        let mut it = tree.iter();
        it.rewind();
        assert!(
            it.is_valid(),
            "iterator should be valid on a non-empty tree"
        );

        // Insert some items.
        let items = vec![
            (b"key".to_vec(), b"first".to_vec()),
            (b"key 1".to_vec(), b"one".to_vec()),
            (b"key 2".to_vec(), b"two".to_vec()),
            (b"key 5".to_vec(), b"five".to_vec()),
            (b"key 8".to_vec(), b"eight".to_vec()),
            (b"key 9".to_vec(), b"nine".to_vec()),
        ];
        for (key, value) in items.iter() {
            tree.insert(key, value).unwrap();
        }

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

        // Direct.
        let it = tree.iter();
        test_iterator_with(&items, it, &tests);

        // Remote.
        let hash = tree.commit(Default::default(), 0).expect("commit");
        let write_log = items
            .iter()
            .cloned()
            .map(|(key, value)| mkvs::LogEntry {
                key,
                value: Some(value),
            })
            .collect();
        server.apply(&write_log, hash, Default::default(), 0);

        let remote_tree = Tree::builder()
            .with_capacity(0, 0)
            .with_root(Root {
                root_type: RootType::State,
                hash,
                ..Default::default()
            })
            .build(server.read_sync());

        let it = remote_tree.iter();
        test_iterator_with(&items, it, &tests);

        // Remote with prefetch (10).
        let stats = StatsCollector::new(server.read_sync());
        let remote_tree = Tree::builder()
            .with_capacity(0, 0)
            .with_root(Root {
                root_type: RootType::State,
                hash,
                ..Default::default()
            })
            .build(Box::new(stats));

        let mut it = remote_tree.iter();
        it.set_prefetch(10);
        test_iterator_with(&items, it, &tests);

        let cache = remote_tree.cache.borrow();
        let stats = cache
            .get_read_syncer()
            .as_any()
            .downcast_ref::<StatsCollector>()
            .expect("stats");
        assert_eq!(0, stats.sync_get_count, "sync_get_count");
        assert_eq!(0, stats.sync_get_prefixes_count, "sync_get_prefixes_count");
        assert_eq!(1, stats.sync_iterate_count, "sync_iterate_count");

        // Remote with prefetch (3).
        let stats = StatsCollector::new(server.read_sync());
        let remote_tree = Tree::builder()
            .with_capacity(0, 0)
            .with_root(Root {
                root_type: RootType::State,
                hash,
                ..Default::default()
            })
            .build(Box::new(stats));

        let mut it = remote_tree.iter();
        it.set_prefetch(3);
        test_iterator_with(&items, it, &tests);

        let cache = remote_tree.cache.borrow();
        let stats = cache
            .get_read_syncer()
            .as_any()
            .downcast_ref::<StatsCollector>()
            .expect("stats");
        assert_eq!(0, stats.sync_get_count, "sync_get_count");
        assert_eq!(0, stats.sync_get_prefixes_count, "sync_get_prefixes_count");
        assert_eq!(2, stats.sync_iterate_count, "sync_iterate_count");
    }

    #[test]
    fn test_iterator_case1() {
        let mut tree = Tree::builder()
            .with_root_type(RootType::State)
            .build(Box::new(NoopReadSyncer));

        let items = vec![
            (b"key 5".to_vec(), b"fivey".to_vec()),
            (b"key 7".to_vec(), b"seven".to_vec()),
        ];
        for (key, value) in items.iter() {
            tree.insert(key, value).unwrap();
        }

        let tests = vec![(b"key 3".to_vec(), 0)];

        let it = tree.iter();
        test_iterator_with(&items, it, &tests);
    }

    #[test]
    fn test_iterator_case2() {
        let mut tree = Tree::builder()
            .with_root_type(RootType::State)
            .build(Box::new(NoopReadSyncer));

        let items: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (
                "54dcb497eb46bc7cb1a1a29d143d5d41f1a684c97e12f2ae536eceb828c15fc34c02"
                    .from_hex()
                    .unwrap(),
                b"value".to_vec(),
            ),
            (
                "54dcb497eb46bc7cb1a1a29d143d5d41f1a684c97e12f2ae536eceb828c15fc34c02"
                    .from_hex()
                    .unwrap(),
                b"value".to_vec(),
            ),
        ];
        for (key, value) in items.iter() {
            tree.insert(key, value).unwrap();
        }

        let mut it = tree.iter();
        let missing_key: Vec<u8> =
            "54da85be3251772db943cba67341d402117c87ada2a9e8aad7171d40b6b4dc9fbc"
                .from_hex()
                .unwrap();
        it.seek(&missing_key);
        assert!(it.is_valid(), "iterator should be valid");
        let item = iter::Iterator::next(&mut it);
        assert_eq!(
            Some((items[0].0.clone(), b"value".to_vec())),
            item,
            "value should be correct"
        );
    }

    #[test]
    fn test_iterator_eviction() {
        let server = ProtocolServer::new(None);

        let mut tree = OverlayTree::new(
            Tree::builder()
                .with_capacity(0, 0)
                .with_root_type(RootType::State)
                .build(Box::new(NoopReadSyncer)),
        );

        let (keys, values) = generate_key_value_pairs_ex("T".to_owned(), 100);
        let items: Vec<(Vec<u8>, Vec<u8>)> = keys.into_iter().zip(values).collect();
        for (key, value) in &items {
            tree.insert(key, value).unwrap();
        }

        let (write_log, hash) = tree.commit_both(Default::default(), 0).expect("commit");
        server.apply(&write_log, hash, Default::default(), 0);

        // Create a remote tree with limited cache capacity so that nodes will
        // be evicted while iterating.
        let stats = StatsCollector::new(server.read_sync());
        let remote_tree = Tree::builder()
            .with_capacity(50, 16 * 1024 * 1024)
            .with_root(Root {
                root_type: RootType::State,
                hash,
                ..Default::default()
            })
            .build(Box::new(stats));

        let mut it = remote_tree.iter();
        it.set_prefetch(1000);
        test_iterator_with(&items, it, &[]);

        let cache = remote_tree.cache.borrow();
        let stats = cache
            .get_read_syncer()
            .as_any()
            .downcast_ref::<StatsCollector>()
            .expect("stats");
        assert_eq!(0, stats.sync_get_count, "sync_get_count");
        assert_eq!(0, stats.sync_get_prefixes_count, "sync_get_prefixes_count");
        // We require multiple fetches as we can only store a limited amount of
        // results per fetch due to the cache being too small.
        assert_eq!(2, stats.sync_iterate_count, "sync_iterate_count");
    }

    #[test]
    fn test_iterator_seek_skips_subtrees() {
        let server = ProtocolServer::new(None);

        let mut tree = OverlayTree::new(
            Tree::builder()
                .with_capacity(0, 0)
                .with_root_type(RootType::State)
                .build(Box::new(NoopReadSyncer)),
        );

        // Many keys under prefix 0x40 and a few keys under prefix 0x60.
        for i in 0u64..1000 {
            let mut key = vec![0x40];
            key.extend_from_slice(Hash::digest_bytes(&i.to_be_bytes()).as_ref());
            tree.insert(&key, b"value").unwrap();
        }
        tree.insert(&[0x60, 0x01], b"value").unwrap();
        tree.insert(&[0x60, 0x02], b"value").unwrap();

        let (write_log, hash) = tree.commit_both(Default::default(), 0).expect("commit");
        server.apply(&write_log, hash, Default::default(), 0);

        // Seeking to keys that sort after all keys under prefix 0x40 must not visit that subtree.
        let mut long_seek = vec![0x40];
        long_seek.extend_from_slice(&[0xff; 33]);
        for seek in [vec![0x41], vec![0x5f], long_seek] {
            let stats = StatsCollector::new(server.read_sync());
            let remote_tree = Tree::builder()
                .with_capacity(0, 0)
                .with_root(Root {
                    root_type: RootType::State,
                    hash,
                    ..Default::default()
                })
                .build(Box::new(stats));

            let mut it = remote_tree.iter();
            it.seek(&seek);
            assert!(it.error().is_none(), "seek should not error");
            assert_eq!(
                Some(vec![0x60, 0x01]),
                it.get_key().clone(),
                "iterator should be at the next key"
            );
            drop(it);

            // Only the nodes along the path should have been fetched.
            let cache = remote_tree.cache.borrow();
            assert!(
                cache.stats().internal_node_count < 50,
                "seek should not fetch the skipped subtree ({} internal nodes)",
                cache.stats().internal_node_count
            );
            let stats = cache
                .get_read_syncer()
                .as_any()
                .downcast_ref::<StatsCollector>()
                .expect("stats");
            assert_eq!(1, stats.sync_iterate_count, "sync_iterate_count");
        }
    }

    #[test]
    fn test_iterator_seek_random() {
        // Simple deterministic xorshift PRNG.
        let mut state: u64 = 0x9e3779b97f4a7c15;
        let mut next_rand = |n: usize| -> usize {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % n as u64) as usize
        };
        // Use short keys over a small alphabet so that many keys share prefixes or are prefixes of
        // other keys.
        let mut random_key = || -> Vec<u8> {
            (0..next_rand(4))
                .map(|_| [0x00, 0x0f, 0x80, 0xf0, 0xff][next_rand(5)])
                .collect()
        };

        let mut tree = Tree::builder()
            .with_capacity(0, 0)
            .with_root_type(RootType::State)
            .build(Box::new(NoopReadSyncer));
        let mut keys = std::collections::BTreeSet::new();
        for _ in 0..300 {
            let key = random_key();
            tree.insert(&key, b"value").unwrap();
            keys.insert(key);
        }

        for _ in 0..500 {
            let seek = random_key();
            let expected: Vec<Vec<u8>> = keys.range(seek.clone()..).cloned().collect();

            let mut it = tree.iter();
            it.seek(&seek);
            let actual: Vec<Vec<u8>> = it.by_ref().map(|(key, _)| key).collect();
            assert!(it.error().is_none(), "iterator should not error");
            assert_eq!(expected, actual, "keys after seek {:?}", seek);
        }
    }

    /// Commit a tree with the given keys and make its root available to the protocol server.
    fn apply_remote_tree<'a>(
        server: &ProtocolServer,
        keys: impl IntoIterator<Item = &'a Vec<u8>>,
    ) -> Hash {
        let mut tree = OverlayTree::new(
            Tree::builder()
                .with_capacity(0, 0)
                .with_root_type(RootType::State)
                .build(Box::new(NoopReadSyncer)),
        );
        for key in keys {
            tree.insert(key, b"value").unwrap();
        }
        let (write_log, hash) = tree.commit_both(Default::default(), 0).expect("commit");
        server.apply(&write_log, hash, Default::default(), 0);
        hash
    }

    #[test]
    fn test_iterator_remote_modified() {
        let server = ProtocolServer::new(None);

        for (keys, cached, removed, seek, expected) in [
            // Removing the key of the root's leaf keeps the root, but both of its children remain
            // unresolved while the root is dirty.
            (
                &[&b"a"[..], b"a\x00", b"a\x80"][..],
                &b"a"[..],
                &b"a"[..],
                &b"a\x00"[..],
                &[&b"a\x00"[..], b"a\x80"][..],
            ),
            // The seek key diverges from the path of a dirty internal node towards smaller keys.
            (
                &[&b"ab"[..], b"ab\x00", b"ab\x80", b"z"][..],
                &b"ab"[..],
                &b"ab"[..],
                &b"a\x00\x80"[..],
                &[&b"ab\x00"[..], b"ab\x80", b"z"][..],
            ),
        ] {
            let keys: Vec<Vec<u8>> = keys.iter().map(|key| key.to_vec()).collect();
            let hash = apply_remote_tree(&server, &keys);

            let mut remote_tree = Tree::builder()
                .with_root(Root {
                    root_type: RootType::State,
                    hash,
                    ..Default::default()
                })
                .build(server.read_sync());
            remote_tree.get(cached).expect("get");
            remote_tree.remove(removed).expect("remove");

            // Iterating before committing needs to fetch the clean subtrees of the dirty root.
            let mut it = remote_tree.iter();
            it.seek(seek);
            let actual: Vec<Vec<u8>> = it.by_ref().map(|(key, _)| key).collect();
            assert!(
                it.error().is_none(),
                "iterator should not error: {:?}",
                it.error()
            );
            let expected: Vec<Vec<u8>> = expected.iter().map(|key| key.to_vec()).collect();
            assert_eq!(expected, actual, "keys after seek {:?}", seek);
        }
    }

    #[test]
    fn test_iterator_remote_modified_random() {
        // Simple deterministic xorshift PRNG.
        struct Rng(u64);
        impl Rng {
            fn next(&mut self, n: usize) -> usize {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                (self.0 % n as u64) as usize
            }

            fn key(&mut self, max_len: usize, alphabet: &[u8]) -> Vec<u8> {
                (0..self.next(max_len + 1))
                    .map(|_| alphabet[self.next(alphabet.len())])
                    .collect()
            }
        }
        let mut rng = Rng(0x9e3779b97f4a7c15);

        // Use short keys over a small alphabet so that many keys share prefixes or are prefixes of
        // other keys, and seek keys over a larger alphabet so that they often diverge from the
        // path within the label of an internal node.
        let key_alphabet = [0x00, 0x0f, 0x80, 0xf0, 0xff];
        let seek_alphabet = [0x00, 0x01, 0x0f, 0x10, 0x7f, 0x80, 0x81, 0xf0, 0xf1, 0xff];

        let server = ProtocolServer::new(None);
        let host_keys: std::collections::BTreeSet<Vec<u8>> =
            (0..200).map(|_| rng.key(4, &key_alphabet)).collect();
        let hash = apply_remote_tree(&server, &host_keys);

        for round in 0..100 {
            // Modify a remote tree without committing, using a small leaf cache so that leaves
            // that are not part of the modified paths get evicted.
            let mut remote_tree = Tree::builder()
                .with_capacity(0, 64)
                .with_root(Root {
                    root_type: RootType::State,
                    hash,
                    ..Default::default()
                })
                .build(server.read_sync());
            let mut keys = host_keys.clone();
            for _ in 0..=rng.next(40) {
                let mut key = rng.key(4, &key_alphabet);
                if !keys.is_empty() && rng.next(2) == 0 {
                    // Use an existing key.
                    key = keys.iter().nth(rng.next(keys.len())).unwrap().clone();
                }
                let exists = keys.contains(&key);

                match rng.next(3) {
                    0 => {
                        let value = remote_tree.get(&key).expect("get");
                        assert_eq!(exists, value.is_some(), "get {:?} in round {}", key, round);
                    }
                    1 => {
                        remote_tree.remove(&key).expect("remove");
                        keys.remove(&key);
                    }
                    _ => {
                        remote_tree.insert(&key, b"value").expect("insert");
                        keys.insert(key);
                    }
                }
            }

            for _ in 0..20 {
                let seek = rng.key(5, &seek_alphabet);
                let expected: Vec<Vec<u8>> = keys.range(seek.clone()..).cloned().collect();

                let mut it = remote_tree.iter();
                it.set_prefetch([0, 3][rng.next(2)]);
                it.seek(&seek);
                let actual: Vec<Vec<u8>> = it.by_ref().map(|(key, _)| key).collect();
                assert!(
                    it.error().is_none(),
                    "iterator should not error after seek {:?} in round {}: {:?}",
                    seek,
                    round,
                    it.error()
                );
                assert_eq!(
                    expected, actual,
                    "keys after seek {:?} in round {}",
                    seek, round
                );
            }
        }
    }

    pub(in super::super) fn test_iterator_with<I: mkvs::Iterator>(
        items: &[(Vec<u8>, Vec<u8>)],
        mut it: I,
        tests: &[(Vec<u8>, isize)],
    ) {
        // Iterate through the whole tree.
        let mut iterations = 0;
        it.rewind();
        for (idx, (key, value)) in it.by_ref().enumerate() {
            if !tests.is_empty() {
                assert_eq!(items[idx].0, key, "iterator should have the correct key");
                assert_eq!(
                    items[idx].1, value,
                    "iterator should have the correct value"
                );
            }
            iterations += 1;
        }
        assert!(it.error().is_none(), "iterator should not error");
        assert_eq!(iterations, items.len(), "iterator should go over all items");

        for (seek, pos) in tests {
            it.seek(seek);
            if *pos == -1 {
                assert!(!it.is_valid(), "iterator should not be valid after seek");
                continue;
            }

            for expected in &items[*pos as usize..] {
                let item = iter::Iterator::next(&mut it);
                assert_eq!(
                    Some(expected.clone()),
                    item,
                    "iterator should have the correct item"
                );
            }
        }
    }
}
