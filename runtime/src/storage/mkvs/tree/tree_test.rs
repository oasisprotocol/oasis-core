use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashSet},
    fs::File,
    io::BufReader,
    iter,
    iter::FromIterator,
    path::Path,
    rc::Rc,
};

use crate::storage::mkvs::{
    interop::{Driver, ProtocolServer},
    tests,
    tree::*,
    Iterator, LogEntry, LogEntryKind, WriteLog, MKVS,
};

const INSERT_ITEMS: usize = 1000;
const ALL_ITEMS_ROOT: &str = "2187c55627819b60069888ba86f83dc2a9f50c827624b0e31e31261806300ede";

const LONG_KEY: &str = "Unlock the potential of your data without compromising security or privacy";
const LONG_VALUE: &str = "The platform that puts data privacy first. From sharing medical records, to analyzing personal financial information, to training machine learning models, the Oasis platform supports applications that use even the most sensitive data without compromising privacy or performance.";
const ALL_LONG_ITEMS_ROOT: &str =
    "d829bb244a709bacf33bc2d8b4a016592e5310a10910aa980ef91cb3b4347dcb";

pub fn generate_key_value_pairs_ex(prefix: String, count: usize) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut keys: Vec<Vec<u8>> = Vec::with_capacity(count);
    let mut values: Vec<Vec<u8>> = Vec::with_capacity(count);

    for i in 0..count {
        keys.push(format!("{}key {}", prefix, i).into_bytes());
        values.push(format!("{}value {}", prefix, i).into_bytes());
    }

    (keys, values)
}
fn generate_key_value_pairs() -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    generate_key_value_pairs_ex("".to_string(), INSERT_ITEMS)
}

fn generate_long_key_value_pairs() -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut keys: Vec<Vec<u8>> = Vec::with_capacity(LONG_KEY.len());
    let mut values: Vec<Vec<u8>> = Vec::with_capacity(LONG_KEY.len());

    for i in 0..LONG_KEY.len() {
        keys.push(LONG_KEY[0..i + 1].to_string().into_bytes());
        values.push(LONG_VALUE.to_string().into_bytes());
    }

    (keys, values)
}

#[test]
fn test_basic() {
    let mut tree = OverlayTree::new(
        Tree::builder()
            .with_root_type(RootType::State)
            .build(Box::new(NoopReadSyncer)),
    );

    let key_zero = b"foo";
    let value_zero = b"bar";
    let value_zero_alt = b"baz";
    let key_one = b"moo";
    let value_one = b"foo";
    let value_one_alt = b"boo";

    // Insert two keys and check committed tree.
    assert_eq!(tree.insert(key_zero, value_zero).expect("insert"), None);
    assert!(tree.cache_contains_key(key_zero));
    assert!(!tree.cache_contains_key(key_one));
    let value = tree.get(key_zero).expect("get").expect("get_some");
    assert_eq!(value.as_slice(), value_zero);

    assert_eq!(
        tree.insert(key_zero, value_zero)
            .expect("insert")
            .expect("insert_some")
            .as_slice(),
        value_zero
    );
    assert!(tree.cache_contains_key(key_zero));
    assert!(!tree.cache_contains_key(key_one));
    let value = tree.get(key_zero).expect("get").expect("get_some");
    assert_eq!(value.as_slice(), value_zero);

    let (log, hash) = tree.commit_both(Default::default(), 0).expect("commit");
    assert_eq!(
        format!("{:?}", hash),
        "db67c0572006673b488342a45e6590a75e8919265e6da706c80c6b2776017aa7"
    );
    assert_eq!(
        log,
        [LogEntry {
            key: key_zero.to_vec(),
            value: Some(value_zero.to_vec()),
        }]
        .to_vec()
    );
    assert_eq!(log[0].kind(), LogEntryKind::Insert);

    // Check overwriting modifications.
    assert_eq!(tree.insert(key_one, value_one).expect("insert"), None);
    assert!(tree.cache_contains_key(key_zero));
    assert!(tree.cache_contains_key(key_one));
    let value = tree.get(key_one).expect("get").expect("get_some");
    assert_eq!(value.as_slice(), value_one);

    assert_eq!(
        tree.insert(key_zero, value_zero_alt)
            .expect("insert")
            .expect("insert_some")
            .as_slice(),
        value_zero
    );
    assert!(tree.cache_contains_key(key_zero));
    assert!(tree.cache_contains_key(key_one));
    let value = tree.get(key_zero).expect("get").expect("get_some");
    assert_eq!(value.as_slice(), value_zero_alt);
    let value = tree.get(key_one).expect("get").expect("get_some");
    assert_eq!(value.as_slice(), value_one);

    assert_eq!(
        tree.remove(key_one)
            .expect("remove")
            .expect("remove_some")
            .as_slice(),
        value_one
    );
    assert_eq!(tree.remove(key_one).expect("remove"), None);
    assert!(tree.cache_contains_key(key_zero));
    assert!(!tree.cache_contains_key(key_one));
    assert_eq!(None, tree.get(key_one).expect("get"));
    let value = tree.get(key_zero).expect("get").expect("get_some");
    assert_eq!(value.as_slice(), value_zero_alt);

    assert_eq!(tree.insert(key_one, value_one_alt).expect("insert"), None);
    assert!(tree.cache_contains_key(key_zero));
    assert!(tree.cache_contains_key(key_one));
    let value = tree.get(key_zero).expect("get").expect("get_some");
    assert_eq!(value.as_slice(), value_zero_alt);
    let value = tree.get(key_one).expect("get").expect("get_some");
    assert_eq!(value.as_slice(), value_one_alt);

    assert_eq!(
        tree.insert(key_zero, value_zero)
            .expect("insert")
            .expect("insert_some")
            .as_slice(),
        value_zero_alt
    );
    assert_eq!(
        tree.insert(key_one, value_one)
            .expect("insert")
            .expect("insert_some")
            .as_slice(),
        value_one_alt
    );

    // Tree now has key_zero and key_one and should hash as if the mangling didn't happen.
    let (log, hash) = tree.commit_both(Default::default(), 0).expect("commit");
    assert_eq!(
        format!("{:?}", hash),
        "e627581db43e18410a52793e662e4f21ae6a4fca14e16915a85ec4c3e3e41a13"
    );
    // Order of transactions in writelog is arbitrary.
    assert_eq!(
        HashSet::<LogEntry>::from_iter(log.clone().into_iter()),
        HashSet::<LogEntry>::from_iter(
            [
                LogEntry {
                    key: key_one.to_vec(),
                    value: Some(value_one.to_vec()),
                },
                LogEntry {
                    key: key_zero.to_vec(),
                    value: Some(value_zero.to_vec()),
                }
            ]
            .to_vec()
            .into_iter()
        )
    );
    assert_eq!(log[0].kind(), LogEntryKind::Insert);
    assert_eq!(log[1].kind(), LogEntryKind::Insert);

    tree.remove(key_one).expect("remove");
    assert!(tree.get(key_one).expect("get").is_none());

    let (log, hash) = tree.commit_both(Default::default(), 0).expect("commit");
    assert_eq!(
        format!("{:?}", hash),
        "db67c0572006673b488342a45e6590a75e8919265e6da706c80c6b2776017aa7"
    );
    assert_eq!(
        log,
        [LogEntry {
            key: key_one.to_vec(),
            value: None,
        }]
        .to_vec()
    );
    assert_eq!(log[0].kind(), LogEntryKind::Delete);
    tree.remove(key_zero).expect("remove");
    assert!(!tree.cache_contains_key(key_zero));
    assert!(!tree.cache_contains_key(key_one));
}

#[test]
fn test_long_keys() {
    let mut tree = Tree::builder()
        .with_root_type(RootType::State)
        .build(Box::new(NoopReadSyncer));

    // First insert keys 0..n and remove them in order n..0.
    let mut roots: Vec<Hash> = Vec::new();
    let (keys, values) = generate_long_key_value_pairs();
    for i in 0..keys.len() {
        tree.insert(keys[i].as_slice(), values[i].as_slice())
            .expect("insert");

        let hash = Tree::commit(&mut tree, Default::default(), 0).expect("commit");
        roots.push(hash);
    }

    for i in 0..keys.len() {
        assert!(tree.cache_contains_key(keys[i].as_slice()));
        let value = tree
            .get(keys[i].as_slice())
            .expect("get")
            .expect("get_some");
        assert_eq!(values[i], value.as_slice());
    }

    assert_eq!(format!("{:?}", roots[roots.len() - 1]), ALL_LONG_ITEMS_ROOT);

    for i in (1..keys.len()).rev() {
        tree.remove(keys[i].as_slice()).expect("remove");

        assert!(!tree.cache_contains_key(keys[i].as_slice()));
        assert_eq!(None, tree.get(keys[i].as_slice()).expect("get"));

        let hash = Tree::commit(&mut tree, Default::default(), 0).expect("commit");
        assert_eq!(hash, roots[i - 1]);
    }

    tree.remove(keys[0].as_slice()).expect("remove");

    let hash = Tree::commit(&mut tree, Default::default(), 0).expect("commit");
    assert_eq!(hash, Hash::empty_hash());
}

#[test]
fn test_empty_keys() {
    let mut tree = Tree::builder()
        .with_root_type(RootType::State)
        .build(Box::new(NoopReadSyncer));

    fn test_empty_key(tree: &mut Tree) {
        let empty_key = b"";
        let empty_value = b"empty value";

        assert!(!tree.cache_contains_key(empty_key));
        tree.insert(empty_key, empty_value).expect("insert");

        assert!(tree.cache_contains_key(empty_key));
        let value = tree.get(empty_key).expect("get").expect("get_some");
        assert_eq!(empty_value, value.as_slice());

        tree.remove(empty_key).expect("remove");

        assert!(!tree.cache_contains_key(empty_key));
        assert_eq!(None, tree.get(empty_key).expect("get"));
    }

    fn test_zeroth_discriminator_bit(tree: &mut Tree) {
        let key1 = &[0x7f_u8, 0xab];
        let key2 = &[0xff_u8, 0xab];
        let value1 = b"value 1";
        let value2 = b"value 2";

        tree.insert(key1, value1).expect("insert");
        tree.insert(key2, value2).expect("insert");

        let value = tree.get(key1).expect("get").expect("get_some");
        assert_eq!(value1, value.as_slice());
        let value = tree.get(key2).expect("get").expect("get_some");
        assert_eq!(value2, value.as_slice());

        tree.remove(key1).expect("remove");
        assert_eq!(None, tree.get(key1).expect("get"));

        tree.remove(key2).expect("remove");
        assert_eq!(None, tree.get(key2).expect("get"));
    }

    test_empty_key(&mut tree);
    test_zeroth_discriminator_bit(&mut tree);

    // First insert keys 0..n and remove them in order n..0.
    let mut roots: Vec<Hash> = Vec::new();
    let (keys, values) = generate_long_key_value_pairs();
    for i in 0..keys.len() {
        tree.insert(keys[i].as_slice(), values[i].as_slice())
            .expect("insert");

        test_empty_key(&mut tree);
        test_zeroth_discriminator_bit(&mut tree);

        let hash = Tree::commit(&mut tree, Default::default(), 0).expect("commit");
        roots.push(hash);
    }

    for i in 0..keys.len() {
        let value = tree
            .get(keys[i].as_slice())
            .expect("get")
            .expect("get_some");
        assert_eq!(values[i], value.as_slice());
    }

    for i in (1..keys.len()).rev() {
        tree.remove(keys[i].as_slice()).expect("remove");

        assert_eq!(None, tree.get(keys[i].as_slice()).expect("get"));

        test_empty_key(&mut tree);
        test_zeroth_discriminator_bit(&mut tree);

        let hash = Tree::commit(&mut tree, Default::default(), 0).expect("commit");
        assert_eq!(hash, roots[i - 1]);
    }

    tree.remove(keys[0].as_slice()).expect("remove");

    test_empty_key(&mut tree);
    test_zeroth_discriminator_bit(&mut tree);

    let hash = Tree::commit(&mut tree, Default::default(), 0).expect("commit");
    assert_eq!(hash, Hash::empty_hash());
}

#[test]
fn test_insert_commit_batch() {
    let mut tree = Tree::builder()
        .with_root_type(RootType::State)
        .build(Box::new(NoopReadSyncer));

    let (keys, values) = generate_key_value_pairs();
    for i in 0..keys.len() {
        tree.insert(keys[i].as_slice(), values[i].as_slice())
            .expect("insert");

        let value = tree
            .get(keys[i].as_slice())
            .expect("get")
            .expect("get_some");
        assert_eq!(values[i], value.as_slice());
    }

    let hash = Tree::commit(&mut tree, Default::default(), 0).expect("commit");
    assert_eq!(format!("{:?}", hash), ALL_ITEMS_ROOT);
}

#[test]
fn test_insert_commit_each() {
    let mut tree = Tree::builder()
        .with_capacity(0, 0)
        .with_root_type(RootType::State)
        .build(Box::new(NoopReadSyncer));

    let (keys, values) = generate_key_value_pairs();
    for i in 0..keys.len() {
        tree.insert(keys[i].as_slice(), values[i].as_slice())
            .expect("insert");

        let value = tree
            .get(keys[i].as_slice())
            .expect("get")
            .expect("get_some");
        assert_eq!(values[i], value.as_slice());

        Tree::commit(&mut tree, Default::default(), 0).expect("commit");
    }

    let hash = Tree::commit(&mut tree, Default::default(), 0).expect("commit");
    assert_eq!(format!("{:?}", hash), ALL_ITEMS_ROOT);
}

#[test]
fn test_remove() {
    let mut tree = Tree::builder()
        .with_capacity(0, 0)
        .with_root_type(RootType::State)
        .build(Box::new(NoopReadSyncer));

    // First insert keys 0..n and remove them in order n..0.
    let mut roots: Vec<Hash> = Vec::new();
    let (keys, values) = generate_key_value_pairs();
    for i in 0..keys.len() {
        assert!(!tree.cache_contains_key(keys[i].as_slice()));
        tree.insert(keys[i].as_slice(), values[i].as_slice())
            .expect("insert");

        assert!(tree.cache_contains_key(keys[i].as_slice()));
        let value = tree
            .get(keys[i].as_slice())
            .expect("get")
            .expect("get_some");
        assert_eq!(values[i], value.as_slice());

        let hash = Tree::commit(&mut tree, Default::default(), 0).expect("commit");
        roots.push(hash);
    }

    assert_eq!(format!("{:?}", roots[roots.len() - 1]), ALL_ITEMS_ROOT);

    for i in (1..keys.len()).rev() {
        assert!(tree.cache_contains_key(keys[i].as_slice()));
        tree.remove(keys[i].as_slice()).expect("remove");

        assert!(!tree.cache_contains_key(keys[i].as_slice()));
        assert_eq!(None, tree.get(keys[i].as_slice()).expect("get"));

        let hash = Tree::commit(&mut tree, Default::default(), 0).expect("commit");
        assert_eq!(hash, roots[i - 1]);
    }

    tree.remove(keys[0].as_slice()).expect("remove");
    let hash = Tree::commit(&mut tree, Default::default(), 0).expect("commit");
    assert_eq!(hash, Hash::empty_hash());

    // Now re-insert keys n..0, remove them in order 0..n.
    for i in (0..keys.len()).rev() {
        assert!(!tree.cache_contains_key(keys[i].as_slice()));
        tree.insert(keys[i].as_slice(), values[i].as_slice())
            .expect("insert");

        assert!(tree.cache_contains_key(keys[i].as_slice()));
        let value = tree
            .get(keys[i].as_slice())
            .expect("get")
            .expect("get_some");
        assert_eq!(values[i], value.as_slice());

        let _ = Tree::commit(&mut tree, Default::default(), 0).expect("commit");
    }

    for key in keys {
        assert!(tree.cache_contains_key(key.as_slice()));
        tree.remove(key.as_slice()).expect("remove");

        assert!(!tree.cache_contains_key(key.as_slice()));
        assert_eq!(None, tree.get(key.as_slice()).expect("get"));

        let _ = Tree::commit(&mut tree, Default::default(), 0).expect("commit");
    }

    let hash = Tree::commit(&mut tree, Default::default(), 0).expect("commit");
    assert_eq!(hash, Hash::empty_hash());
}

#[test]
fn test_syncer_basic() {
    let server = ProtocolServer::new(None);

    let mut tree = OverlayTree::new(
        Tree::builder()
            .with_capacity(0, 0)
            .with_root_type(RootType::State)
            .build(Box::new(NoopReadSyncer)),
    );

    let (keys, values) = generate_key_value_pairs();
    for i in 0..keys.len() {
        tree.insert(keys[i].as_slice(), values[i].as_slice())
            .expect("insert");
    }

    let (write_log, hash) = tree.commit_both(Default::default(), 0).expect("commit");
    assert_eq!(format!("{:?}", hash), ALL_ITEMS_ROOT);

    server.apply(&write_log, hash, Default::default(), 0);

    // Create a "remote" tree that talks to the original tree via the
    // syncer interface.

    let stats = StatsCollector::new(server.read_sync());
    let remote_tree = Tree::builder()
        .with_capacity(0, 0)
        .with_root(Root {
            root_type: RootType::State,
            hash,
            ..Default::default()
        })
        .build(Box::new(stats));

    for i in 0..keys.len() {
        let value = remote_tree
            .get(keys[i].as_slice())
            .expect("get")
            .expect("get_some");
        assert_eq!(values[i], value.as_slice());
    }

    let cache = remote_tree.cache.borrow();
    let stats = cache
        .get_read_syncer()
        .as_any()
        .downcast_ref::<StatsCollector>()
        .expect("stats");
    assert_eq!(keys.len(), stats.sync_get_count, "sync_get count");
    assert_eq!(0, stats.sync_get_prefixes_count, "sync_get_prefixes count");
    assert_eq!(0, stats.sync_iterate_count, "sync_iterate count");
}

#[test]
fn test_syncer_remove() {
    let server = ProtocolServer::new(None);

    let mut tree = OverlayTree::new(
        Tree::builder()
            .with_capacity(0, 0)
            .with_root_type(RootType::State)
            .build(Box::new(NoopReadSyncer)),
    );
    let mut roots: Vec<Hash> = Vec::new();

    let mut write_log = WriteLog::new();
    let (keys, values) = generate_key_value_pairs();
    for i in 0..keys.len() {
        tree.insert(keys[i].as_slice(), values[i].as_slice())
            .expect("insert");

        let (mut wl, hash) = tree.commit_both(Default::default(), 0).expect("commit");
        roots.push(hash);
        write_log.append(&mut wl);
    }

    assert_eq!(format!("{:?}", roots[roots.len() - 1]), ALL_ITEMS_ROOT);
    server.apply(&write_log, roots[roots.len() - 1], Default::default(), 0);

    let stats = StatsCollector::new(server.read_sync());
    let mut remote_tree = Tree::builder()
        .with_capacity(0, 0)
        .with_root(Root {
            root_type: RootType::State,
            hash: roots[roots.len() - 1],
            ..Default::default()
        })
        .build(Box::new(stats));

    for i in (0..keys.len()).rev() {
        remote_tree.remove(keys[i].as_slice()).expect("remove");
    }

    let hash = Tree::commit(&mut remote_tree, Default::default(), 0).expect("commit");
    assert_eq!(hash, Hash::empty_hash());

    let cache = remote_tree.cache.borrow();
    let stats = cache
        .get_read_syncer()
        .as_any()
        .downcast_ref::<StatsCollector>()
        .expect("stats");
    assert_eq!(811, stats.sync_get_count, "sync_get count");
    assert_eq!(0, stats.sync_get_prefixes_count, "sync_get_prefixes count");
    assert_eq!(0, stats.sync_iterate_count, "sync_iterate count");
}

#[test]
fn test_syncer_remove_sparse() {
    let server = ProtocolServer::new(None);

    let mut tree = OverlayTree::new(
        Tree::builder()
            .with_capacity(0, 0)
            .with_root_type(RootType::State)
            .build(Box::new(NoopReadSyncer)),
    );
    let (keys, values) = generate_key_value_pairs();
    for i in 0..keys.len() {
        tree.insert(keys[i].as_slice(), values[i].as_slice())
            .expect("insert");
    }
    let (write_log, hash) = tree.commit_both(Default::default(), 0).expect("commit");
    server.apply(&write_log, hash, Default::default(), 0);

    // Remove every 20th key from a remote tree, comparing against a local reference tree.
    let stats = StatsCollector::new(server.read_sync());
    let mut remote_tree = Tree::builder()
        .with_capacity(0, 0)
        .with_root(Root {
            root_type: RootType::State,
            hash,
            ..Default::default()
        })
        .build(Box::new(stats));
    let mut reference = Tree::builder()
        .with_capacity(0, 0)
        .with_root_type(RootType::State)
        .build(Box::new(NoopReadSyncer));

    let mut removed = 0;
    for i in 0..keys.len() {
        if i % 20 == 0 {
            remote_tree.remove(keys[i].as_slice()).expect("remove");
            removed += 1;
        } else {
            reference
                .insert(keys[i].as_slice(), values[i].as_slice())
                .expect("insert");
        }
    }

    // Removals should only fetch the path to the removed key, not the siblings along the path.
    {
        let cache = remote_tree.cache.borrow();
        let stats = cache
            .get_read_syncer()
            .as_any()
            .downcast_ref::<StatsCollector>()
            .expect("stats");
        assert_eq!(removed, stats.sync_get_count, "sync_get count");
    }

    let root = Tree::commit(&mut remote_tree, Default::default(), 0).expect("commit");
    let expected_root = Tree::commit(&mut reference, Default::default(), 0).expect("commit");
    assert_eq!(expected_root, root, "root hash");
}

#[test]
fn test_syncer_missing_key_merged_label() {
    let server = ProtocolServer::new(None);

    let mut tree = OverlayTree::new(
        Tree::builder()
            .with_capacity(0, 0)
            .with_root_type(RootType::State)
            .build(Box::new(NoopReadSyncer)),
    );
    for key in [&b"a"[..], b"b1", b"b2"] {
        tree.insert(key, b"value").expect("insert");
    }
    let (write_log, hash) = tree.commit_both(Default::default(), 0).expect("commit");
    server.apply(&write_log, hash, Default::default(), 0);

    let mut reference = Tree::builder()
        .with_capacity(0, 0)
        .with_root_type(RootType::State)
        .build(Box::new(NoopReadSyncer));
    for key in [&b"b1"[..], b"b2"] {
        reference.insert(key, b"value").expect("insert");
    }
    let expected_root = Tree::commit(&mut reference, Default::default(), 0).expect("commit");

    for remove in [false, true] {
        let stats = StatsCollector::new(server.read_sync());
        let mut remote_tree = Tree::builder()
            .with_capacity(0, 0)
            .with_root(Root {
                root_type: RootType::State,
                hash,
                ..Default::default()
            })
            .build(Box::new(stats));
        let sync_get_count = |tree: &Tree| {
            let cache = tree.cache.borrow();
            let stats = cache
                .get_read_syncer()
                .as_any()
                .downcast_ref::<StatsCollector>()
                .expect("stats");
            stats.sync_get_count
        };

        // Removing "a" collapses the root into the internal node above "b1" and "b2", which merges
        // their labels.
        remote_tree.remove(b"a").expect("remove");
        let count = sync_get_count(&remote_tree);

        // The missing key diverges from the merged label, but its bits select "b1" below it.
        // Following the key from the root of the synced tree leads to "a" instead, so the remote
        // syncer cannot provide "b1".
        let value = if remove {
            remote_tree.remove(b"a1").expect("remove")
        } else {
            remote_tree.get(b"a1").expect("get")
        };
        assert_eq!(None, value, "value (remove: {})", remove);
        assert_eq!(
            count,
            sync_get_count(&remote_tree),
            "sync_get count (remove: {})",
            remove
        );

        let root = Tree::commit(&mut remote_tree, Default::default(), 0).expect("commit");
        assert_eq!(expected_root, root, "root hash (remove: {})", remove);
    }
}

#[test]
fn test_syncer_insert() {
    let server = ProtocolServer::new(None);

    let mut tree = OverlayTree::new(
        Tree::builder()
            .with_capacity(0, 0)
            .with_root_type(RootType::State)
            .build(Box::new(NoopReadSyncer)),
    );

    let (keys, values) = generate_key_value_pairs();
    for i in 0..keys.len() {
        tree.insert(keys[i].as_slice(), values[i].as_slice())
            .expect("insert");
    }

    let (write_log, hash) = tree.commit_both(Default::default(), 0).expect("commit");
    server.apply(&write_log, hash, Default::default(), 0);

    let stats = StatsCollector::new(server.read_sync());
    let mut remote_tree = Tree::builder()
        .with_capacity(0, 0)
        .with_root(Root {
            root_type: RootType::State,
            hash,
            ..Default::default()
        })
        .build(Box::new(stats));

    for i in 0..keys.len() {
        remote_tree
            .insert(keys[i].as_slice(), values[i].as_slice())
            .expect("insert");
    }

    let cache = remote_tree.cache.borrow();
    let stats = cache
        .get_read_syncer()
        .as_any()
        .downcast_ref::<StatsCollector>()
        .expect("stats");
    assert_eq!(1000, stats.sync_get_count, "sync_get count");
    assert_eq!(0, stats.sync_get_prefixes_count, "sync_get_prefixes count");
    assert_eq!(0, stats.sync_iterate_count, "sync_iterate count");
}

#[test]
fn test_syncer_writelog_remove() {
    let server = ProtocolServer::new(None);

    let mut tree = OverlayTree::new(
        Tree::builder()
            .with_capacity(0, 0)
            .with_root_type(RootType::State)
            .build(Box::new(NoopReadSyncer)),
    );

    let (keys, values) = generate_key_value_pairs();
    for i in 0..keys.len() {
        tree.insert(keys[i].as_slice(), values[i].as_slice())
            .expect("insert");
    }

    let (write_log, hash) = tree.commit_both(Default::default(), 0).expect("commit");
    server.apply(&write_log, hash, Default::default(), 0);

    tree.remove(keys[0].as_slice()).expect("remove");

    let previous_hash = hash;
    let (write_log, hash) = tree.commit_both(Default::default(), 0).expect("commit");
    // Submit the write log to the protocol server. This will fail in case the server interprets the
    // write log differently.
    server.apply_existing(&write_log, previous_hash, hash, Default::default(), 0);
}

#[test]
fn test_syncer_prefetch_prefixes() {
    let server = ProtocolServer::new(None);

    let mut tree = OverlayTree::new(
        Tree::builder()
            .with_capacity(0, 0)
            .with_root_type(RootType::State)
            .build(Box::new(NoopReadSyncer)),
    );

    let (keys, values) = generate_key_value_pairs();
    for i in 0..keys.len() {
        tree.insert(keys[i].as_slice(), values[i].as_slice())
            .expect("insert");
    }

    let (write_log, hash) = tree.commit_both(Default::default(), 0).expect("commit");
    server.apply(&write_log, hash, Default::default(), 0);

    let stats = StatsCollector::new(server.read_sync());
    let remote_tree = Tree::builder()
        .with_capacity(0, 0)
        .with_root(Root {
            root_type: RootType::State,
            hash,
            ..Default::default()
        })
        .build(Box::new(stats));

    // Prefetch keys starting with prefix "key".
    remote_tree
        .prefetch_prefixes(&[b"key".to_vec().into()], 1000)
        .expect("prefetch_prefixes");

    for i in 0..keys.len() {
        let value = remote_tree
            .get(keys[i].as_slice())
            .expect("get")
            .expect("get_some");
        assert_eq!(values[i], value.as_slice());
    }

    let cache = remote_tree.cache.borrow();
    let stats = cache
        .get_read_syncer()
        .as_any()
        .downcast_ref::<StatsCollector>()
        .expect("stats");
    assert_eq!(0, stats.sync_get_count, "sync_get count");
    assert_eq!(1, stats.sync_get_prefixes_count, "sync_get_prefixes count");
    assert_eq!(0, stats.sync_iterate_count, "sync_iterate count");
}

#[test]
fn test_value_eviction() {
    let mut tree = Tree::builder()
        .with_capacity(0, 512)
        .with_root_type(RootType::State)
        .build(Box::new(NoopReadSyncer));

    let (keys, values) = generate_key_value_pairs();
    for i in 0..keys.len() {
        tree.insert(keys[i].as_slice(), values[i].as_slice())
            .expect("insert");
    }
    Tree::commit(&mut tree, Default::default(), 0).expect("commit");

    assert_eq!(
        999,
        tree.cache.borrow().stats().internal_node_count,
        "cache.internal_node_count"
    );
    // Only a subset of the leaf values should remain in cache.
    assert_eq!(
        512,
        tree.cache.borrow().stats().leaf_value_size,
        "cache.leaf_value_size"
    );
}

#[test]
fn test_node_eviction() {
    let mut tree = Tree::builder()
        .with_capacity(128, 0)
        .with_root_type(RootType::State)
        .build(Box::new(NoopReadSyncer));

    let (keys, values) = generate_key_value_pairs_ex("foo".to_string(), 150);
    for i in 0..keys.len() {
        tree.insert(keys[i].as_slice(), values[i].as_slice())
            .expect("insert");
    }
    Tree::commit(&mut tree, Default::default(), 0).expect("commit");

    let (keys, values) = generate_key_value_pairs_ex("foo key 1".to_string(), 150);
    for i in 0..keys.len() {
        tree.insert(keys[i].as_slice(), values[i].as_slice())
            .expect("insert");
    }
    Tree::commit(&mut tree, Default::default(), 0).expect("commit");

    // Only a subset of nodes should remain in cache. Leaves of internal nodes are cached together
    // with their internal node and are not accounted for in the leaf value size.
    assert_eq!(
        128,
        tree.cache.borrow().stats().internal_node_count,
        "cache.internal_node_count"
    );
    assert_eq!(
        112,
        tree.cache.borrow().stats().leaf_value_size,
        "cache.leaf_value_size"
    );
}

const PREFIX_LEAF_TEST_VALUE: &[u8] = b"0123456789";

/// Root hash of a tree containing the given keys with the prefix leaf test value.
fn prefix_leaf_test_root<'a>(keys: impl IntoIterator<Item = &'a str>) -> Hash {
    let mut tree = Tree::builder()
        .with_capacity(0, 0)
        .with_root_type(RootType::State)
        .build(Box::new(NoopReadSyncer));
    for key in keys {
        tree.insert(key.as_bytes(), PREFIX_LEAF_TEST_VALUE)
            .expect("insert");
    }
    Tree::commit(&mut tree, Default::default(), 0).expect("commit")
}

/// A tree without a read syncer and with unlimited cache capacity containing the given keys.
fn prefix_leaf_test_local_tree(keys: &[&str]) -> Tree {
    let mut tree = Tree::builder()
        .with_capacity(0, 0)
        .with_root_type(RootType::State)
        .build(Box::new(NoopReadSyncer));
    for key in keys {
        tree.insert(key.as_bytes(), PREFIX_LEAF_TEST_VALUE)
            .expect("insert");
    }
    Tree::commit(&mut tree, Default::default(), 0).expect("commit");
    tree
}

fn is_tree_error(err: &anyhow::Error, expected: TreeError) -> bool {
    err.downcast_ref::<TreeError>()
        .is_some_and(|err| std::mem::discriminant(err) == std::mem::discriminant(&expected))
}

/// A tree that is used across commits, backed by a protocol server that receives all of its
/// committed roots so that evicted nodes can be fetched again.
struct PrefixLeafTestTree<'a> {
    server: &'a ProtocolServer,
    tree: Tree,
    root: Hash,
    write_log: WriteLog,
    keys: BTreeSet<String>,
}

impl<'a> PrefixLeafTestTree<'a> {
    fn new(server: &'a ProtocolServer, leaf_capacity: usize) -> Self {
        Self {
            server,
            tree: Tree::builder()
                .with_capacity(0, leaf_capacity)
                .with_root_type(RootType::State)
                .build(server.read_sync()),
            root: Hash::empty_hash(),
            write_log: WriteLog::new(),
            keys: BTreeSet::new(),
        }
    }

    fn insert(&mut self, keys: &[&str]) {
        for key in keys {
            self.tree
                .insert(key.as_bytes(), PREFIX_LEAF_TEST_VALUE)
                .expect("insert");
            self.write_log.push(LogEntry {
                key: key.as_bytes().to_vec(),
                value: Some(PREFIX_LEAF_TEST_VALUE.to_vec()),
            });
            self.keys.insert(key.to_string());
        }
    }

    fn remove(&mut self, key: &str) {
        self.tree.remove(key.as_bytes()).expect("remove");
        self.write_log.push(LogEntry {
            key: key.as_bytes().to_vec(),
            value: None,
        });
        self.keys.remove(key);
    }

    fn get(&mut self, keys: &[&str]) {
        for key in keys {
            let value = self.tree.get(key.as_bytes()).expect("get");
            assert_eq!(
                value.as_deref(),
                Some(PREFIX_LEAF_TEST_VALUE),
                "get({:?})",
                key
            );
        }
    }

    /// Commit the tree, check that its root matches the expected keys and make the root available
    /// to the protocol server.
    fn commit(&mut self) {
        let root = Tree::commit(&mut self.tree, Default::default(), 0).expect("commit");
        let expected_root = prefix_leaf_test_root(self.keys.iter().map(String::as_str));
        assert_eq!(root, expected_root, "root hash (keys: {:?})", self.keys);

        self.server
            .apply_existing(&self.write_log, self.root, root, Default::default(), 0);
        self.write_log.clear();
        self.root = root;
    }
}

/// Create a tree with the internal node "foo" carrying the prefix leaf "foo" (inserted and
/// committed by this tree instance) with the children "foo/a" and "foo/b", plus "zzz". The leaf
/// cache only fits three leaves.
///
/// The operations make "foo/a" get evicted and "foo" be the least recently used leaf, in case
/// prefix leaves would be tracked by the leaf cache separately from their internal node.
fn setup_prefix_leaf_tree(server: &ProtocolServer) -> PrefixLeafTestTree<'_> {
    let mut tree = PrefixLeafTestTree::new(server, 3);
    tree.insert(&["foo", "foo/a", "foo/b"]);
    tree.commit();
    tree.get(&["foo"]);
    tree.insert(&["zzz"]);
    tree.commit();
    tree.get(&["foo/b", "zzz"]);
    tree
}

#[test]
fn test_prefix_leaf_remove() {
    let server = ProtocolServer::new(None);
    let mut tree = setup_prefix_leaf_tree(&server);

    // Removing "foo/a" needs to fetch it which causes leaf eviction. This must not affect the
    // prefix leaf "foo".
    tree.remove("foo/a");
    tree.get(&["foo", "foo/b", "zzz"]);
    tree.commit();
}

#[test]
fn test_prefix_leaf_dirty_parent() {
    let server = ProtocolServer::new(None);
    let mut tree = setup_prefix_leaf_tree(&server);

    // Make the internal node "foo" dirty, then fetch "foo/a" which causes leaf eviction. This must
    // not affect the prefix leaf "foo" or the rest of the dirty subtree.
    tree.insert(&["foo0"]);
    tree.get(&["foo/a", "foo", "foo/b", "foo0", "zzz"]);
    tree.remove("foo/b");
    tree.commit();
}

#[test]
fn test_prefix_leaf_insert_cached() {
    let server = ProtocolServer::new(None);
    let mut tree = PrefixLeafTestTree::new(&server, 3);

    // The leaf "foo" is committed as a regular leaf and is then turned into a prefix leaf by
    // inserting "foo/a". The operations make "foo/a" get evicted and "foo" be the least recently
    // used leaf, in case the prefix leaf would remain tracked by the leaf cache.
    tree.insert(&["foo", "zzz"]);
    tree.commit();
    tree.get(&["foo"]);
    tree.insert(&["foo/a"]);
    tree.commit();
    tree.get(&["zzz"]);
    tree.insert(&["yyy"]);
    tree.commit();

    tree.remove("foo/a");
    tree.get(&["foo", "yyy", "zzz"]);
    tree.commit();
}

#[test]
fn test_prefix_leaf_random_eviction() {
    let server = ProtocolServer::new(None);

    // Simple deterministic xorshift PRNG.
    let mut state: u64 = 0x9e3779b97f4a7c15;
    let mut next_rand = |n: usize| -> usize {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % n as u64) as usize
    };

    // Use keys of which many are prefixes of other keys so that many internal nodes carry leaves.
    let mut keys: Vec<Vec<u8>> = Vec::new();
    let mut level: Vec<Vec<u8>> = vec![vec![]];
    for _ in 0..4 {
        level = level
            .iter()
            .flat_map(|prefix| {
                b"ab".iter().map(move |c| {
                    let mut key = prefix.clone();
                    key.push(*c);
                    key
                })
            })
            .collect();
        keys.extend(level.iter().cloned());
    }

    // Use the same tree across commits with a tiny leaf cache, compare against a tree without
    // eviction.
    let mut tree = Tree::builder()
        .with_capacity(0, 4)
        .with_root_type(RootType::State)
        .build(server.read_sync());
    let mut reference = Tree::builder()
        .with_capacity(0, 0)
        .with_root_type(RootType::State)
        .build(Box::new(NoopReadSyncer));
    let mut expected: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut root = Hash::empty_hash();

    for round in 0..300 {
        let mut write_log = WriteLog::new();
        for _ in 0..=next_rand(10) {
            let key = keys[next_rand(keys.len())].clone();
            match next_rand(3) {
                0 => {
                    let value: Vec<u8> =
                        (0..=next_rand(16)).map(|_| next_rand(256) as u8).collect();
                    tree.insert(&key, &value).expect("insert");
                    reference.insert(&key, &value).expect("insert");
                    expected.insert(key.clone(), value.clone());
                    write_log.push(LogEntry {
                        key,
                        value: Some(value),
                    });
                }
                1 => {
                    tree.remove(&key).expect("remove");
                    reference.remove(&key).expect("remove");
                    expected.remove(&key);
                    write_log.push(LogEntry { key, value: None });
                }
                _ => {
                    let value = tree.get(&key).expect("get");
                    assert_eq!(
                        value.as_ref(),
                        expected.get(&key),
                        "get({:?}) in round {}",
                        key,
                        round
                    );
                }
            }
        }

        let new_root = Tree::commit(&mut tree, Default::default(), 0).expect("commit");
        let expected_root = Tree::commit(&mut reference, Default::default(), 0).expect("commit");
        assert_eq!(new_root, expected_root, "root hash in round {}", round);

        server.apply_existing(&write_log, root, new_root, Default::default(), 0);
        root = new_root;
    }
}

#[test]
fn test_prefix_leaf_missing_below_root() {
    let mut tree = prefix_leaf_test_local_tree(&["foo", "foo/a", "foo/b", "zzz"]);
    tree.insert(b"foo0", PREFIX_LEAF_TEST_VALUE)
        .expect("insert");

    // Simulate the dirty internal node "foo" below the root missing its leaf node.
    let root_node = tree.cache.borrow().get_pending_root().borrow().get_node();
    let foo_ptr = noderef_as!(root_node, Internal).left.clone();
    let foo_node = foo_ptr.borrow().get_node();
    let leaf_ptr = noderef_as!(foo_node, Internal).leaf_node.clone();
    let leaf = leaf_ptr.borrow_mut().node.take();

    // The removal fails before modifying the tree, so the subtree must remain linked and the tree
    // must remain usable.
    let err = tree.remove(b"foo/a").expect_err("remove should fail");
    assert!(is_tree_error(&err, TreeError::LeafNodeMissing), "{:?}", err);
    assert!(
        Rc::ptr_eq(&foo_ptr, &noderef_as!(root_node, Internal).left),
        "subtree should remain linked"
    );

    // Committing must fail as the internal node cannot be committed without its leaf node.
    let err = Tree::commit(&mut tree, Default::default(), 0).expect_err("commit should fail");
    assert!(is_tree_error(&err, TreeError::LeafNodeMissing), "{:?}", err);

    // Once the leaf node is available again, nothing must have been lost.
    leaf_ptr.borrow_mut().node = leaf;
    tree.remove(b"foo/a").expect("remove");
    let root_hash = Tree::commit(&mut tree, Default::default(), 0).expect("commit");
    assert_eq!(
        root_hash,
        prefix_leaf_test_root(["foo", "foo/b", "foo0", "zzz"]),
        "root hash"
    );
    for key in ["foo", "foo/b", "foo0", "zzz"] {
        let value = tree.get(key.as_bytes()).expect("get");
        assert_eq!(
            value.as_deref(),
            Some(PREFIX_LEAF_TEST_VALUE),
            "get({:?})",
            key
        );
    }
}

#[test]
fn test_remove_failure_after_modification() {
    let mut tree = prefix_leaf_test_local_tree(&["foo/a", "foo/b", "zzz"]);

    // Make the sibling of "foo/a" unavailable.
    let root_node = tree.cache.borrow().get_pending_root().borrow().get_node();
    let inode = noderef_as!(root_node, Internal).left.borrow().get_node();
    noderef_as_mut!(inode, Internal).right = Rc::new(RefCell::new(NodePointer {
        clean: true,
        hash: Hash::digest_bytes(b"unavailable"),
        ..Default::default()
    }));
    let is_inconsistent = |err: &anyhow::Error| is_tree_error(err, TreeError::Inconsistent);

    // A removal that fails before modifying the tree keeps the tree usable.
    let err = tree.remove(b"foo/b").expect_err("remove should fail");
    assert!(
        !is_inconsistent(&err),
        "tree should remain usable: {:?}",
        err
    );
    tree.get(b"zzz").expect("get");

    // A removal that fails after "foo/a" has already been removed makes the tree unusable.
    let err = tree.remove(b"foo/a").expect_err("remove should fail");
    assert!(
        is_inconsistent(&err),
        "tree should be inconsistent: {:?}",
        err
    );

    assert!(is_inconsistent(&tree.get(b"zzz").expect_err("get")));
    assert!(is_inconsistent(
        &tree
            .insert(b"foo/c", PREFIX_LEAF_TEST_VALUE)
            .expect_err("insert")
    ));
    assert!(is_inconsistent(&tree.remove(b"zzz").expect_err("remove")));
    assert!(is_inconsistent(
        &Tree::commit(&mut tree, Default::default(), 0).expect_err("commit")
    ));

    let mut it = tree.iter();
    it.rewind();
    assert!(!it.is_valid(), "iterator should be invalid");
    assert!(
        it.error().as_ref().is_some_and(is_inconsistent),
        "iterator error"
    );
}

#[test]
fn test_collapse_dirty_child_not_evicted() {
    let server = ProtocolServer::new(None);
    let mut tree = PrefixLeafTestTree::new(&server, 0);
    let mut keys = vec!["a".to_string(), "b1".to_string(), "b2".to_string()];
    keys.extend((0..64).map(|i| format!("z{:02}", i)));
    let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
    tree.insert(&keys);
    tree.commit();

    // Use a tree with a small internal node cache.
    let mut tree = PrefixLeafTestTree {
        tree: Tree::builder()
            .with_capacity(16, 0)
            .with_root(Root {
                root_type: RootType::State,
                hash: tree.root,
                ..Default::default()
            })
            .build(server.read_sync()),
        ..tree
    };

    // Removing "a" collapses its parent so that the internal node above "b1" and "b2" becomes dirty.
    // Cache pressure must not evict it.
    tree.get(&["a", "b1"]);
    tree.remove("a");
    tree.get(&keys[3..]);
    tree.get(&["b1", "b2"]);
    tree.commit();
}

#[test]
fn test_prefix_leaf_promoted() {
    let mut tree = prefix_leaf_test_local_tree(&["foo", "foo/a", "zzz"]);

    // Removing "foo/a" collapses the internal node "foo" into its leaf node, which then becomes a
    // regular leaf that must be eligible for eviction once committed.
    tree.remove(b"foo/a").expect("remove");
    Tree::commit(&mut tree, Default::default(), 0).expect("commit");

    assert_eq!(
        2,
        tree.cache.borrow().stats().leaf_value_size,
        "cache.leaf_value_size"
    );
}

/// Location of the test vectors directory (from Go).
const TEST_VECTORS_DIR: &str = "../go/storage/mkvs/testdata";

fn test_special_case_from_json(fixture: &'static str) {
    let server = ProtocolServer::new(None);

    let file =
        File::open(Path::new(TEST_VECTORS_DIR).join(fixture)).expect("failed to open fixture");
    let reader = BufReader::new(file);

    let ops: tests::TestVector = serde_json::from_reader(reader).expect("failed to parse fixture");

    let mut tree = Tree::builder()
        .with_capacity(0, 0)
        .with_root_type(RootType::State)
        .build(Box::new(NoopReadSyncer));
    let mut overlay = OverlayTree::new(&mut tree);
    let mut remote_tree: Option<Tree> = None;
    let mut root = Hash::empty_hash();

    let mut commit_remote = |tree: &mut OverlayTree<_>, remote_tree: &mut Option<Tree>| {
        let (write_log, hash) = tree.commit_both(Default::default(), 0).expect("commit");
        server.apply_existing(&write_log, root, hash, Default::default(), 0);

        remote_tree.replace(
            Tree::builder()
                .with_capacity(0, 0)
                .with_root(Root {
                    root_type: RootType::State,
                    hash,
                    ..Default::default()
                })
                .build(server.read_sync()),
        );
        root = hash;
    };

    for op in ops {
        match op.op {
            tests::OpKind::Insert => {
                let key = op.key.unwrap();
                let value = op.value.unwrap_or_default();

                if let Some(ref mut remote_tree) = remote_tree {
                    remote_tree.insert(&key, &value).expect("insert");
                }

                overlay.insert(&key, &value).expect("insert");

                commit_remote(&mut overlay, &mut remote_tree);
            }
            tests::OpKind::Remove => {
                let key = op.key.unwrap();

                if let Some(ref mut remote_tree) = remote_tree {
                    // If we want a mutable remote synced tree, we must use an overlay.
                    let mut overlay = OverlayTree::new(remote_tree);

                    overlay.remove(&key).expect("remove");
                    let value = overlay.get(&key).expect("get (after remove)");
                    assert!(value.is_none(), "get (after remove) should return None");
                }

                overlay.remove(&key).expect("remove");
                let value = overlay.get(&key).expect("get (after remove)");
                assert!(value.is_none(), "get (after remove) should return None");

                commit_remote(&mut overlay, &mut remote_tree);
            }
            tests::OpKind::Get => {
                let value = overlay.get(&op.key.unwrap()).expect("get");
                assert_eq!(value, op.value, "get should return the correct value");
            }
            tests::OpKind::IteratorSeek => {
                let key = op.key.unwrap();
                let expected_key = op.expected_key.as_ref();
                let value = op.value.as_ref();

                if let Some(ref mut remote_tree) = remote_tree {
                    let mut it = remote_tree.iter();
                    it.seek(&key);
                    assert!(it.error().is_none(), "seek");

                    let item = iter::Iterator::next(&mut it);
                    assert_eq!(
                        expected_key,
                        item.as_ref().map(|p| &p.0),
                        "iterator should be at correct key"
                    );
                    assert_eq!(
                        value,
                        item.as_ref().map(|p| &p.1),
                        "iterator should be at correct value"
                    );
                }

                let mut it = overlay.iter();
                it.seek(&key);
                assert!(it.error().is_none(), "seek");

                let item = iter::Iterator::next(&mut it);
                assert_eq!(
                    expected_key,
                    item.as_ref().map(|p| &p.0),
                    "iterator should be at correct key"
                );
                assert_eq!(
                    value,
                    item.as_ref().map(|p| &p.1),
                    "iterator should be at correct value"
                );
            }
        }
    }
}

#[test]
fn test_special_case_1() {
    test_special_case_from_json("case-1.json")
}

#[test]
fn test_special_case_2() {
    test_special_case_from_json("case-2.json")
}

#[test]
fn test_special_case_3() {
    test_special_case_from_json("case-3.json")
}

#[test]
fn test_special_case_4() {
    test_special_case_from_json("case-4.json")
}

#[test]
fn test_special_case_5() {
    test_special_case_from_json("case-5.json")
}
