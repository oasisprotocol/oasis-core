use std::str::FromStr;

use crate::storage::mkvs::{marshal::*, tree::*};

#[test]
fn test_serialization_leaf() {
    let leaf_node = LeafNode {
        key: b"a golden key".to_vec(),
        value: b"value".to_vec(),
        ..Default::default()
    };

    let marshaled = leaf_node.marshal_binary().expect("marshal");

    let mut decoded_leaf_node = LeafNode {
        ..Default::default()
    };
    decoded_leaf_node
        .unmarshal_binary(marshaled.as_slice())
        .expect("unmarshal");

    assert!(decoded_leaf_node.clean);
    assert_eq!(leaf_node.key, decoded_leaf_node.key);
    assert_eq!(leaf_node.value, decoded_leaf_node.value);
}

#[test]
fn test_serialization_internal() {
    let mut leaf_node = LeafNode {
        key: b"a golden key".to_vec(),
        value: b"value".to_vec(),
        ..Default::default()
    };
    leaf_node.update_hash();
    let left_hash = Hash::digest_bytes(b"everyone move to the left");
    let right_hash = Hash::digest_bytes(b"everyone move to the right");

    let label: Key = b"abc".to_vec();
    let label_bit_length = 24 as Depth;

    let int_node = InternalNode {
        label,
        label_bit_length,
        leaf_node: Rc::new(RefCell::new(NodePointer {
            clean: true,
            hash: leaf_node.get_hash(),
            node: Some(Rc::new(RefCell::new(NodeBox::Leaf(leaf_node)))),
            ..Default::default()
        })),
        left: Rc::new(RefCell::new(NodePointer {
            clean: true,
            hash: left_hash,
            ..Default::default()
        })),
        right: Rc::new(RefCell::new(NodePointer {
            clean: true,
            hash: right_hash,
            ..Default::default()
        })),
        ..Default::default()
    };

    let marshaled = int_node.marshal_binary().expect("marshal");

    let mut decoded_int_node = InternalNode {
        ..Default::default()
    };
    decoded_int_node
        .unmarshal_binary(marshaled.as_slice())
        .expect("unmarshal");

    assert!(decoded_int_node.clean);
    assert_eq!(int_node.label, decoded_int_node.label);
    assert_eq!(int_node.label_bit_length, decoded_int_node.label_bit_length);
    assert_eq!(
        int_node.leaf_node.borrow().hash,
        decoded_int_node.leaf_node.borrow().hash
    );
    assert_eq!(
        int_node.left.borrow().hash,
        decoded_int_node.left.borrow().hash
    );
    assert_eq!(
        int_node.right.borrow().hash,
        decoded_int_node.right.borrow().hash
    );
    assert!(decoded_int_node.leaf_node.borrow().clean);
    assert!(decoded_int_node.left.borrow().clean);
    assert!(decoded_int_node.right.borrow().clean);
    assert!(decoded_int_node.leaf_node.borrow().node.is_some());
    assert!(!decoded_int_node.left.borrow().node.is_some());
    assert!(!decoded_int_node.right.borrow().node.is_some());
}

#[test]
fn test_hash_leaf() {
    let mut leaf_node = LeafNode {
        key: b"a golden key".to_vec(),
        value: b"value".to_vec(),
        ..Default::default()
    };

    leaf_node.update_hash();
    assert_eq!(
        leaf_node.hash,
        Hash::from_str("5c05183d4158b5920b16833acb78ccda464da83f720f824177b3a55a75f9fd88").unwrap()
    );
}

#[test]
fn test_hash_internal() {
    let leaf_node_hash = Hash::digest_bytes(b"everyone stop here");
    let left_hash = Hash::digest_bytes(b"everyone move to the left");
    let right_hash = Hash::digest_bytes(b"everyone move to the right");

    let mut int_node = InternalNode {
        label: b"abc".to_vec(),
        label_bit_length: 23,
        leaf_node: Rc::new(RefCell::new(NodePointer {
            clean: true,
            hash: leaf_node_hash,
            ..Default::default()
        })),
        left: Rc::new(RefCell::new(NodePointer {
            clean: true,
            hash: left_hash,
            ..Default::default()
        })),
        right: Rc::new(RefCell::new(NodePointer {
            clean: true,
            hash: right_hash,
            ..Default::default()
        })),
        ..Default::default()
    };

    int_node.update_hash();
    assert_eq!(
        int_node.hash,
        Hash::from_str("75c37c67c265e2c836f76dec35173fa336e976938ea46f088390a983e46efced").unwrap()
    );
}

#[test]
fn test_depth_type() {
    assert_eq! {0, (0 as Depth).to_bytes()};
    assert_eq! {2, (16 as Depth).to_bytes()};
    assert_eq! {3, (17 as Depth).to_bytes()};

    let mut dt: Depth = 0;
    assert_eq! {[0x0a_u8, 0x00].to_vec(), (10 as Depth).marshal_binary().unwrap()};
    dt.unmarshal_binary(&[0x0a, 0x00]).expect("unmarshal");
    assert_eq! {(10 as Depth), dt};
    assert_eq! {[0x04_u8, 0x01].to_vec(), (260 as Depth).marshal_binary().unwrap()};
    dt.unmarshal_binary(&[0x04, 0x01]).expect("unmarshal");
    assert_eq! {(260 as Depth), dt};
}

#[test]
fn test_key_append_split_merge() {
    // append a single bit
    let key: Key = vec![0xf0];
    let new_key = key.append_bit(4, true);
    assert_eq!(vec![0xf8], new_key);
    let key: Key = vec![0xff];
    let new_key = key.append_bit(4, false);
    assert_eq!(vec![0xf7], new_key);
    let key: Key = vec![0xff];
    let new_key = key.append_bit(8, true);
    assert_eq!(vec![0xff, 0x80], new_key);
    let key: Key = vec![0xff];
    let new_key = key.append_bit(8, false);
    assert_eq!(vec![0xff, 0x00], new_key);

    // byte-aligned split
    let key: Key = vec![0xaa, 0xbb, 0xcc, 0xdd];
    let (p, s) = key.split(16, 32);
    assert_eq!(vec![0xaa, 0xbb], p);
    assert_eq!(vec![0xcc, 0xdd], s);

    // byte-aligned merge
    let key: Key = vec![0xaa, 0xbb];
    let new_key = key.merge(16, &vec![0xcc, 0xdd], 16);
    assert_eq!(vec![0xaa, 0xbb, 0xcc, 0xdd], new_key);

    // empty/full splits
    let key: Key = vec![0xaa, 0xbb, 0xcc, 0xdd];
    let (p, s) = key.split(0, 32);
    assert_eq!(Key::new(), p);
    assert_eq!(key, s);
    let (p, s) = key.split(32, 32);
    assert_eq!(key, p);
    assert_eq!(Key::new(), s);

    // empty merges
    let new_key = Key::new().merge(0, &vec![0xaa, 0xbb], 16);
    assert_eq!(vec![0xaa, 0xbb], new_key);
    let new_key: Key = vec![0xaa, 0xbb].merge(16, &Key::new(), 0);
    assert_eq!(vec![0xaa, 0xbb], new_key);

    // non byte-aligned split
    let key: Key = vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
    let (p, s) = key.split(17, 64);
    assert_eq!(vec![0x01, 0x23, 0x00], p);
    assert_eq!(vec![0x8a, 0xcf, 0x13, 0x57, 0x9b, 0xde], s);

    // ...and merge
    let new_key = p.merge(17, &s, 64 - 17);
    assert_eq!(key, new_key);

    // non byte-aligned key length split.
    let key: Key = vec![0xff, 0xff, 0xff, 0xff];
    let (p, s) = key.split(21, 29);
    // Check that split cleans the last 3 unused bits!
    assert_eq!(vec![0xff, 0xff, 0xf8], p);
    assert_eq!(vec![0xff], s);

    // ...and merge
    let new_key = p.merge(21, &s, 8);
    // Merge doesn't obtain original key, because the split cleaned unused bits!
    assert_eq!(vec![0xff, 0xff, 0xff, 0xf8], new_key);

    // Special case with zero-length key.
    let key: Key = vec![0x80];
    let new_key = key.merge(0, &vec![0xf0], 4);
    assert_eq!(vec![0xf0], new_key);

    // Special case with extra bytes.
    let key: Key = vec![0x41, 0x6b, 0x00];
    let new_key = key.merge(16, &vec![0x37], 8);
    assert_eq!(vec![0x41, 0x6b, 0x37], new_key);
}

#[test]
fn test_key_common_prefix_len() {
    let key = Key::new();
    assert_eq!(0, key.common_prefix_len(0, &Key::new(), 0));

    let key: Key = vec![0xff, 0xff];
    assert_eq!(16, key.common_prefix_len(16, &vec![0xff, 0xff, 0xff], 24));

    let key: Key = vec![0xff, 0xff, 0xff];
    assert_eq!(16, key.common_prefix_len(24, &vec![0xff, 0xff], 16));

    let key: Key = vec![0xff, 0xff, 0xff];
    assert_eq!(24, key.common_prefix_len(24, &vec![0xff, 0xff, 0xff], 24));

    let key: Key = vec![0xab, 0xcd, 0xef, 0xff];
    assert_eq!(
        23,
        key.common_prefix_len(32, &vec![0xab, 0xcd, 0xee, 0xff], 32)
    );

    let key: Key = vec![0xab, 0xcd];
    assert_eq!(12, key.common_prefix_len(13, &vec![0xab, 0xcd], 12));
    assert_eq!(12, key.common_prefix_len(12, &vec![0xab, 0xcd], 13));
}

#[test]
fn test_key_has_prefix_at() {
    let key: Key = vec![0xab, 0xcd];
    for (offset, prefix, prefix_len, expected) in [
        (0, vec![], 0, true),
        (16, vec![], 0, true),
        (0, vec![0xab, 0xcd], 16, true),
        (0, vec![0xab, 0xcc], 16, false),
        (0, vec![0xab, 0xcc], 15, true),
        (4, vec![0xbc], 8, true),
        (4, vec![0xbc, 0xd0], 12, true),
        (4, vec![0xbc, 0xd0], 13, false),
        (5, vec![0x79, 0xa0], 11, true),
        (5, vec![0x79, 0xa0], 12, false),
        (8, vec![0xcd], 8, true),
        (8, vec![0xcd, 0x00], 9, false),
        (17, vec![], 0, false),
    ] {
        assert_eq!(
            expected,
            key.has_prefix_at(16, offset, &prefix, prefix_len),
            "prefix {:?} ({} bits) at offset {}",
            prefix,
            prefix_len,
            offset
        );
    }

    // Compare with splitting the key and computing the common prefix length.
    struct Rng(u64);
    impl Rng {
        // Simple deterministic xorshift PRNG.
        fn next(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }

        fn bytes(&mut self, n: usize) -> Vec<u8> {
            // Use few distinct bytes so that keys often begin with the prefix.
            (0..n)
                .map(|_| [0x00, 0x0f, 0x80, 0xff][self.next(4)])
                .collect()
        }
    }
    let mut rng = Rng(0x9e3779b97f4a7c15);

    for _ in 0..100000 {
        let key: Key = {
            let len = rng.next(6);
            rng.bytes(len)
        };
        let offset = rng.next(key.bit_length() as usize + 1) as Depth;
        let (_, suffix) = key.split(offset, key.bit_length());

        // Take the prefix either from the key, so that the key begins with it at the offset up to a
        // random bit, or at random.
        let prefix_len = rng.next(24) as Depth;
        let prefix: Key = if rng.next(2) == 0 {
            let mut prefix = suffix.clone();
            prefix.extend(rng.bytes(prefix_len.to_bytes()));
            prefix.truncate(prefix_len.to_bytes());
            if prefix_len > 0 && rng.next(2) == 0 {
                let bit = rng.next(prefix_len as usize);
                prefix[bit / 8] ^= 0x80 >> (bit % 8);
            }
            prefix
        } else {
            rng.bytes(prefix_len.to_bytes())
        };

        let cp_len = prefix.common_prefix_len(prefix_len, &suffix, key.bit_length() - offset);
        assert_eq!(
            cp_len == prefix_len,
            key.has_prefix_at(key.bit_length(), offset, &prefix, prefix_len),
            "key {:?} with prefix {:?} ({} bits) at offset {}",
            key,
            prefix,
            prefix_len,
            offset
        );
    }
}
