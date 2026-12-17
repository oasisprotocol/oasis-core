//! Consensus state wrappers.
use std::sync::Arc;

use anyhow::{Error, Result};
use thiserror::Error;

use crate::{
    protocol::Protocol,
    storage::mkvs::{self, sync::HostReadSyncer, ImmutableMKVS, Root, Tree},
    types::{self, HostStorageEndpoint},
};

pub mod beacon;
pub mod keymanager;
pub mod registry;
pub mod roothash;
pub mod staking;

#[derive(Error, Debug)]
pub enum StateError {
    #[error("consensus state: unavailable/corrupted state: {0}")]
    Unavailable(#[from] Error),
}

/// Visits consecutive entries starting at the given key for as long as their keys can be decoded,
/// e.g., all entries of a single key format.
///
/// The key of the current entry is checked before advancing the iterator, so failures to fetch
/// entries beyond the scanned range are not reported. Failures within the scanned range are
/// returned as errors, as otherwise a failed scan would be indistinguishable from a successful one
/// that found fewer entries.
fn scan<T, K>(
    mkvs: &T,
    start: &[u8],
    decode: impl Fn(&[u8]) -> Option<K>,
    mut visit: impl FnMut(K, &[u8]) -> Result<(), StateError>,
) -> Result<(), StateError>
where
    T: ImmutableMKVS + ?Sized,
{
    let mut it = mkvs.iter();
    it.seek(start);
    while it.is_valid() {
        let key = it.get_key().as_ref().expect("iterator is valid");
        let decoded = match decode(&key[..]) {
            Some(decoded) => decoded,
            None => break,
        };
        let value = it.get_value().as_ref().expect("iterator is valid");
        visit(decoded, &value[..])?;
        mkvs::Iterator::next(&mut *it);
    }

    match it.error() {
        Some(err) => Err(StateError::Unavailable(anyhow::anyhow!(
            "iteration failed: {}",
            err
        ))),
        None => Ok(()),
    }
}

impl From<StateError> for types::Error {
    fn from(e: StateError) -> Self {
        Self {
            module: "consensus".to_string(),
            code: 1,
            message: e.to_string(),
        }
    }
}

/// Provides consensus state tree from the host.
pub struct ConsensusState {
    // An explicit height field is needed because the relationship between the underlying consensus
    // height and the corresponding state root is a consensus backend implementation detail.
    height: u64,
    mkvs: Tree,
}

impl ConsensusState {
    /// Creates a consensus state wrapping the provided tree.
    pub fn new(height: u64, tree: Tree) -> Self {
        Self { height, mkvs: tree }
    }

    /// Creates consensus state using host protocol.
    pub fn from_protocol(protocol: Arc<Protocol>, height: u64, root: Root) -> Self {
        let read_syncer = HostReadSyncer::new(protocol, HostStorageEndpoint::Consensus);
        Self {
            height,
            mkvs: Tree::builder()
                .with_capacity(100_000, 10_000_000)
                .with_root(root)
                .build(Box::new(read_syncer)),
        }
    }

    /// Consensus layer height that this data is for.
    pub fn height(&self) -> u64 {
        self.height
    }
}

impl ImmutableMKVS for ConsensusState {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.mkvs.get(key)
    }

    fn get_proof(&self, key: &[u8]) -> Result<Option<crate::storage::mkvs::sync::Proof>> {
        self.mkvs.get_proof(key)
    }

    fn prefetch_prefixes(
        &self,
        prefixes: &[crate::storage::mkvs::Prefix],
        limit: u16,
    ) -> Result<()> {
        self.mkvs.prefetch_prefixes(prefixes, limit)
    }

    fn iter(&self) -> Box<dyn crate::storage::mkvs::Iterator + '_> {
        Box::new(self.mkvs.iter())
    }
}

impl ImmutableMKVS for &ConsensusState {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.mkvs.get(key)
    }

    fn get_proof(&self, key: &[u8]) -> Result<Option<crate::storage::mkvs::sync::Proof>> {
        self.mkvs.get_proof(key)
    }

    fn prefetch_prefixes(
        &self,
        prefixes: &[crate::storage::mkvs::Prefix],
        limit: u16,
    ) -> Result<()> {
        self.mkvs.prefetch_prefixes(prefixes, limit)
    }

    fn iter(&self) -> Box<dyn crate::storage::mkvs::Iterator + '_> {
        Box::new(self.mkvs.iter())
    }
}

#[cfg(test)]
mod test {
    use crate::{
        common::namespace::Namespace,
        storage::mkvs::tests::{tree_with_unavailable_right_subtree, unavailable_tree},
    };

    use super::*;

    #[test]
    fn test_iteration_errors_are_reported() {
        let mkvs = unavailable_tree();

        assert!(registry::ImmutableState::new(&mkvs).nodes().is_err());
        assert!(keymanager::ImmutableState::new(&mkvs).statuses().is_err());
        assert!(roothash::ImmutableState::new(&mkvs)
            .past_round_roots(Namespace::default())
            .is_err());
        let staking = staking::ImmutableState::new(&mkvs);
        assert!(staking.addresses().is_err());
        assert!(staking.delegations().is_err());
        assert!(staking.debonding_delegations().is_err());
    }

    #[test]
    fn test_scan_ignores_errors_beyond_range() {
        // The key [0x51] is available while the key [0x52] after it cannot be fetched.
        let mkvs = tree_with_unavailable_right_subtree(&[&[0x51], &[0x52]]);

        // Scans ending before the unavailable key must succeed.
        let registry = registry::ImmutableState::new(&mkvs);
        assert!(registry.nodes().expect("nodes").is_empty());
        let keymanager = keymanager::ImmutableState::new(&mkvs);
        assert!(keymanager.statuses().expect("statuses").is_empty());
        let roothash = roothash::ImmutableState::new(&mkvs);
        assert!(roothash
            .past_round_roots(Namespace::default())
            .expect("past round roots")
            .is_empty());
        let staking = staking::ImmutableState::new(&mkvs);
        assert!(staking.addresses().expect("addresses").is_empty());
        assert!(staking
            .debonding_delegations()
            .expect("debonding delegations")
            .is_empty());

        // The unavailable key could be a delegation (0x53), so this scan must fail.
        assert!(staking.delegations().is_err());
    }
}
