//! Helpers for testing MKVS trees.
use std::fmt;

use base64::prelude::*;
use serde::Deserialize;

use crate::{
    common::crypto::hash::Hash,
    storage::mkvs::{cache::Cache, sync::NoopReadSyncer, NodeBox, Root, RootType, Tree},
};

/// Tree operation kind.
#[derive(Clone, Debug, Deserialize)]
pub enum OpKind {
    Insert,
    Remove,
    Get,
    IteratorSeek,
}

/// Tree operation used in test vectors.
#[derive(Clone, Debug, Deserialize)]
pub struct Op {
    /// Operation kind.
    pub op: OpKind,
    /// Key that is inserted, removed or looked up.
    #[serde(default, deserialize_with = "deserialize_base64")]
    pub key: Option<Vec<u8>>,
    /// Value that is inserted or that is expected for the given key during lookup.
    #[serde(default, deserialize_with = "deserialize_base64")]
    pub value: Option<Vec<u8>>,
    /// Key that is expected for the given operation (e.g., iterator seek).
    #[serde(default, deserialize_with = "deserialize_base64")]
    pub expected_key: Option<Vec<u8>>,
}

/// A MKVS tree test vector (a series of tree operations).
pub type TestVector = Vec<Op>;

fn deserialize_base64<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
where
    D: serde::de::Deserializer<'de>,
{
    struct Base64Visitor;

    impl<'de> serde::de::Visitor<'de> for Base64Visitor {
        type Value = Option<Vec<u8>>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            write!(formatter, "base64 ASCII text")
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            BASE64_STANDARD
                .decode(v)
                .map_err(serde::de::Error::custom)
                .map(Some)
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(None)
        }
    }

    deserializer.deserialize_str(Base64Visitor)
}

/// Builds a tree whose nodes cannot be fetched, as if the host failed to serve them.
pub fn unavailable_tree() -> Tree {
    Tree::builder()
        .with_root(Root {
            root_type: RootType::State,
            hash: Hash::digest_bytes(b"unavailable"),
            ..Default::default()
        })
        .build(Box::new(NoopReadSyncer))
}

/// Builds a tree with the given keys and makes the root's right subtree unavailable, as if the
/// host failed to serve it.
pub fn tree_with_unavailable_right_subtree(keys: &[&[u8]]) -> Tree {
    let mut tree = Tree::builder()
        .with_capacity(0, 0)
        .with_root_type(RootType::State)
        .build(Box::new(NoopReadSyncer));
    for key in keys {
        tree.insert(key, b"value").expect("insert");
    }
    Tree::commit(&mut tree, Default::default(), 0).expect("commit");

    let root = tree.cache.borrow().get_pending_root().borrow().get_node();
    match *root.borrow() {
        NodeBox::Internal(ref n) => n.right.borrow_mut().node = None,
        NodeBox::Leaf(_) => panic!("root must be an internal node"),
    }
    tree
}
