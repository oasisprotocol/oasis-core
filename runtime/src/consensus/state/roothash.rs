//! Roothash state in the consensus layer.
use std::{collections::BTreeMap, convert::TryInto};

use anyhow::anyhow;

use crate::{
    common::{
        crypto::hash::Hash,
        key_format::{KeyFormat, KeyFormatAtom},
        namespace::Namespace,
    },
    consensus::{
        roothash::{Error, RoundResults, RoundRoots, RuntimeState},
        state::StateError,
    },
    key_format,
    storage::mkvs::ImmutableMKVS,
};

/// Consensus roothash state wrapper.
pub struct ImmutableState<'a, T: ImmutableMKVS> {
    mkvs: &'a T,
}

impl<T: ImmutableMKVS> ImmutableState<'_, T> {
    /// Constructs a new ImmutableMKVS.
    pub fn new(mkvs: &T) -> ImmutableState<'_, T> {
        ImmutableState { mkvs }
    }
}

key_format!(RuntimeKeyFmt, 0x20, Hash);
key_format!(StateRootKeyFmt, 0x25, Hash);
key_format!(LastRoundResultsKeyFmt, 0x27, Hash);
key_format!(PastRootsKeyFmt, 0x2a, (Hash, u64));

impl<T: ImmutableMKVS> ImmutableState<'_, T> {
    /// Returns the latest runtime state.
    pub fn runtime_state(&self, id: Namespace) -> Result<RuntimeState, Error> {
        match self
            .mkvs
            .get(&RuntimeKeyFmt(Hash::digest_bytes(id.as_ref())).encode())
        {
            Ok(Some(b)) => {
                cbor::from_slice(&b).map_err(|err| StateError::Unavailable(anyhow!(err)).into())
            }
            Ok(None) => Err(Error::InvalidRuntime(id)),
            Err(err) => Err(StateError::Unavailable(anyhow!(err)).into()),
        }
    }

    /// Returns the state root for a specific runtime.
    pub fn state_root(&self, id: Namespace) -> Result<Hash, Error> {
        match self
            .mkvs
            .get(&StateRootKeyFmt(Hash::digest_bytes(id.as_ref())).encode())
        {
            Ok(Some(b)) => Ok(Hash(b.try_into().map_err(|_| -> Error {
                StateError::Unavailable(anyhow!("corrupted hash value")).into()
            })?)),
            Ok(None) => Err(Error::InvalidRuntime(id)),
            Err(err) => Err(StateError::Unavailable(anyhow!(err)).into()),
        }
    }

    /// Returns the last round results for a specific runtime.
    pub fn last_round_results(&self, id: Namespace) -> Result<RoundResults, Error> {
        match self
            .mkvs
            .get(&LastRoundResultsKeyFmt(Hash::digest_bytes(id.as_ref())).encode())
        {
            Ok(Some(b)) => {
                cbor::from_slice(&b).map_err(|err| StateError::Unavailable(anyhow!(err)).into())
            }
            Ok(None) => Err(Error::InvalidRuntime(id)),
            Err(err) => Err(StateError::Unavailable(anyhow!(err)).into()),
        }
    }

    // Returns the state and I/O roots for the given runtime and round.
    pub fn round_roots(&self, id: Namespace, round: u64) -> Result<Option<RoundRoots>, StateError> {
        match self
            .mkvs
            .get(&PastRootsKeyFmt((Hash::digest_bytes(id.as_ref()), round)).encode())
        {
            Ok(Some(b)) => {
                cbor::from_slice(&b).map_err(|err| StateError::Unavailable(anyhow!(err)))
            }
            Ok(None) => Ok(None),
            Err(err) => Err(StateError::Unavailable(anyhow!(err))),
        }
    }

    // Returns all past round roots for the given runtime.
    pub fn past_round_roots(&self, id: Namespace) -> Result<BTreeMap<u64, RoundRoots>, StateError> {
        let h = Hash::digest_bytes(id.as_ref());
        let mut result: BTreeMap<u64, RoundRoots> = BTreeMap::new();
        super::scan(
            self.mkvs,
            &PastRootsKeyFmt((h, Default::default())).encode_partial(1),
            |key| {
                PastRootsKeyFmt::decode(key)
                    .filter(|PastRootsKeyFmt((ns, _))| ns == &h)
                    .map(|PastRootsKeyFmt((_, round))| round)
            },
            |round, value| {
                result.insert(
                    round,
                    cbor::from_slice(value).map_err(|err| StateError::Unavailable(anyhow!(err)))?,
                );
                Ok(())
            },
        )?;

        Ok(result)
    }
}

#[cfg(test)]
mod test {
    use std::collections::HashMap;

    use crate::{
        common::{
            crypto::signature::{PublicKey, Signature},
            quantity::Quantity,
            version::{ProtocolVersions, Version},
            versioned::Versioned,
        },
        consensus::{
            address::Address,
            governance::{
                CancelUpgradeProposal, ChangeParametersProposal, ProposalContent, ProposalMetadata,
                ProposalVote, UpgradeProposal, Vote,
            },
            registry::{
                AnyNodeRuntimeAdmissionPolicy, EntityWhitelistConfig,
                EntityWhitelistRoleAdmissionPolicy, EntityWhitelistRoleConfig,
                EntityWhitelistRuntimeAdmissionPolicy, ExecutorParameters, MaxNodesConstraint,
                MinPoolSizeConstraint, PerRoleAdmissionPolicy, RolesMask, Runtime,
                RuntimeAdmissionPolicy, RuntimeGenesis, RuntimeGovernanceModel, RuntimeKind,
                RuntimeStakingParameters, SchedulingConstraints, StorageParameters, TEEHardware,
                TxnSchedulerParameters, ValidatorSetConstraint, VersionInfo,
            },
            roothash::{
                ComputeResultsHeader, ExecutorCommitment, ExecutorCommitmentFailure,
                ExecutorCommitmentHeader, GovernanceMessage, Message, RegistryMessage,
                SchedulerCommitment, StakingMessage,
            },
            scheduler::{self, CommitteeKind, Role},
            staking::{
                Escrow, ReclaimEscrow, Slash, SlashReason, ThresholdKind, Transfer, Withdraw,
            },
        },
        storage::mkvs::{
            interop::{Fixture, ProtocolServer},
            Root, RootType, Tree,
        },
    };

    use super::*;
    #[test]
    fn test_roothash_state_interop() {
        // Keep in sync with go/consensus/cometbft/apps/roothash/state/interop/interop.go.
        // If mock consensus state changes, update the root hash bellow.
        // See protocol server stdout for hash.
        // To make the hash show up during tests, run "cargo test" as
        // "cargo test -- --nocapture".

        // Setup protocol server with initialized mock consensus state.
        let server = ProtocolServer::new(Fixture::ConsensusMock.into());
        let mock_consensus_root = Root {
            version: 1,
            root_type: RootType::State,
            hash: Hash::from("af4c960d7c4e3e090c278125ea2edff45895e20a3b96103be480cbc67870819d"),
            ..Default::default()
        };
        let mkvs = Tree::builder()
            .with_capacity(100_000, 10_000_000)
            .with_root(mock_consensus_root)
            .build(server.read_sync());
        let state = ImmutableState::new(&mkvs);

        let runtime_id =
            Namespace::from("8000000000000000000000000000000000000000000000000000000000000010");

        let signers = [
            PublicKey::from("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0"),
            PublicKey::from("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff1"),
        ];

        // Test fetching runtime state.
        let runtime_state = state
            .runtime_state(runtime_id)
            .expect("runtime state query should work");

        assert_eq!(runtime_state.runtime.id, runtime_id);
        assert!(runtime_state.suspended);
        assert_eq!(runtime_state.genesis_block.header.round, 1);
        assert_eq!(
            runtime_state.genesis_block.header.io_root,
            Hash::digest_bytes("genesis".as_bytes())
        );
        assert_eq!(
            runtime_state.genesis_block.header.state_root,
            Hash::digest_bytes("genesis".as_bytes())
        );
        assert_eq!(runtime_state.last_block.header.round, 10);
        assert_eq!(
            runtime_state.last_block.header.io_root,
            Hash::digest_bytes("io 10".as_bytes())
        );
        assert_eq!(
            runtime_state.last_block.header.state_root,
            Hash::digest_bytes("state 10".as_bytes())
        );
        assert_eq!(runtime_state.last_block_height, 90);
        assert_eq!(runtime_state.last_normal_round, 10);
        assert_eq!(runtime_state.last_normal_height, 90);

        let committee = runtime_state.committee.unwrap();
        assert_eq!(committee.runtime_id, runtime_id);
        assert_eq!(committee.kind, scheduler::CommitteeKind::ComputeExecutor);
        assert_eq!(committee.members.len(), 2);
        assert_eq!(committee.members[0].role, scheduler::Role::Worker);
        assert_eq!(committee.members[0].public_key, signers[0]);
        assert_eq!(committee.members[1].role, scheduler::Role::BackupWorker);
        assert_eq!(committee.members[1].public_key, signers[1]);
        assert_eq!(committee.valid_for, 123);

        let commitment_pool = runtime_state.commitment_pool.unwrap();
        assert_eq!(commitment_pool.highest_rank, 1);
        assert_eq!(commitment_pool.scheduler_commitments.len(), 3);
        assert!(commitment_pool.scheduler_commitments.contains_key(&0));
        assert_eq!(
            commitment_pool.scheduler_commitments[&0],
            SchedulerCommitment {
                commitment: Some(ExecutorCommitment {
                    node_id: signers[0],
                    header: ExecutorCommitmentHeader {
                        scheduler_id: signers[0],
                        header: ComputeResultsHeader {
                            round: 1,
                            previous_hash: Hash::digest_bytes("previous hash 1".as_bytes()),
                            io_root: Some(Hash::digest_bytes("io root 1".as_bytes())),
                            state_root: Some(Hash::digest_bytes("state root 1".as_bytes())),
                            messages_hash: Some(Hash::digest_bytes("messages hash 1".as_bytes())),
                            in_msgs_hash: Some(Hash::digest_bytes("in msgs hash 1".as_bytes())),
                            in_msgs_count: 10,
                        },
                        failure: ExecutorCommitmentFailure::FailureUnknown,
                        rak_signature: Some(Signature([
                            1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
                        ])),
                    },
                    signature: Signature([
                        2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
                    ]),
                    messages: vec![
                        Message::Staking(Versioned {
                            version: 1,
                            inner: StakingMessage::Transfer(Transfer {
                                to: Address::from(&[
                                    1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
                                ]),
                                amount: Quantity::from(11u8),
                            }),
                        }),
                        Message::Staking(Versioned {
                            version: 2,
                            inner: StakingMessage::Withdraw(Withdraw {
                                from: Address::from(&[
                                    2, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
                                ]),
                                amount: Quantity::from(22u8),
                            }),
                        }),
                        Message::Staking(Versioned {
                            version: 3,
                            inner: StakingMessage::AddEscrow(Escrow {
                                account: Address::from(&[
                                    3, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
                                ]),
                                amount: Quantity::from(33u8),
                            }),
                        }),
                        Message::Staking(Versioned {
                            version: 4,
                            inner: StakingMessage::ReclaimEscrow(ReclaimEscrow {
                                account: Address::from(&[
                                    4, 4, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
                                ]),
                                shares: Quantity::from(44u8),
                            }),
                        }),
                        Message::Registry(Versioned {
                            version: 5,
                            inner: RegistryMessage::UpdateRuntime(Box::new(Runtime {
                                v: 10,
                                id: runtime_id,
                                entity_id: signers[0],
                                genesis: RuntimeGenesis {
                                    state_root: Hash::digest_bytes("genesis state root".as_bytes()),
                                    round: 42,
                                },
                                kind: RuntimeKind::KindCompute,
                                tee_hardware: TEEHardware::TEEHardwareIntelSGX,
                                deployments: vec![VersionInfo {
                                    version: Version::new(1, 2, 3),
                                    valid_from: 123,
                                    tee: vec![1, 1, 1, 1, 1],
                                    bundle_checksum: vec![2, 2, 2, 2, 2],
                                }],
                                key_manager: Some(runtime_id),
                                executor: ExecutorParameters {
                                    group_size: 1,
                                    group_backup_size: 2,
                                    allowed_stragglers: 3,
                                    round_timeout: 4,
                                    max_messages: 5,
                                    min_live_rounds_percent: 6,
                                    max_missed_proposals_percent: 7,
                                    min_live_rounds_eval: 8,
                                    max_liveness_fails: 9,
                                },
                                txn_scheduler: TxnSchedulerParameters {
                                    batch_flush_timeout: 1,
                                    max_batch_size: 2,
                                    max_batch_size_bytes: 3,
                                    max_in_messages: 4,
                                    propose_batch_timeout: 5
                                },
                                storage: StorageParameters {
                                    checkpoint_interval: 1,
                                    checkpoint_num_kept: 2,
                                    checkpoint_chunk_size: 3
                                },
                                admission_policy: RuntimeAdmissionPolicy {
                                    any_node: Some(AnyNodeRuntimeAdmissionPolicy {}),
                                    entity_whitelist: Some(EntityWhitelistRuntimeAdmissionPolicy {
                                        entities: BTreeMap::from([(
                                            signers[0],
                                            EntityWhitelistConfig {
                                                max_nodes: BTreeMap::from([(
                                                    RolesMask::ROLE_COMPUTE_WORKER,
                                                    1
                                                )])
                                            }
                                        ),])
                                    }),
                                    per_role: BTreeMap::from([(
                                        RolesMask::ROLE_COMPUTE_WORKER,
                                        PerRoleAdmissionPolicy {
                                            entity_whitelist: Some(
                                                EntityWhitelistRoleAdmissionPolicy {
                                                    entities: BTreeMap::from([(
                                                        signers[1],
                                                        EntityWhitelistRoleConfig { max_nodes: 2 }
                                                    ),])
                                                }
                                            )
                                        }
                                    ),])
                                },
                                constraints: BTreeMap::from([(
                                    CommitteeKind::ComputeExecutor,
                                    BTreeMap::from([(
                                        Role::Worker,
                                        SchedulingConstraints {
                                            validator_set: Some(ValidatorSetConstraint {}),
                                            max_nodes: Some(MaxNodesConstraint { limit: 1 }),
                                            min_pool_size: Some(MinPoolSizeConstraint { limit: 2 }),
                                        }
                                    ),])
                                ),]),
                                staking: RuntimeStakingParameters {
                                    thresholds: BTreeMap::from([(
                                        ThresholdKind::KindNodeValidator,
                                        Quantity::from(1u8)
                                    ),]),
                                    slashing: BTreeMap::from([(
                                        SlashReason::RuntimeIncorrectResults,
                                        Slash {
                                            amount: Quantity::from(1u8),
                                            freeze_interval: 2,
                                        }
                                    ),]),
                                    reward_equivocation: 1,
                                    reward_bad_results: 2,
                                    min_in_message_fee: Quantity::from(3u8),
                                },
                                governance_model: RuntimeGovernanceModel::GovernanceEntity,
                            })),
                        }),
                        Message::Governance(Versioned {
                            version: 6,
                            inner: GovernanceMessage::CastVote(ProposalVote {
                                id: 1,
                                vote: Vote::No
                            }),
                        }),
                        Message::Governance(Versioned {
                            version: 7,
                            inner: GovernanceMessage::SubmitProposal(ProposalContent {
                                metadata: Some(ProposalMetadata {
                                    title: "upgrade proposal title".to_string(),
                                    description: "upgrade proposal description".to_string()
                                }),
                                upgrade: Some(UpgradeProposal {
                                    v: 1,
                                    handler: "upgrade handler".to_string(),
                                    target: ProtocolVersions {
                                        consensus_protocol: Version::new(1, 0, 0),
                                        runtime_host_protocol: Version::new(0, 1, 0),
                                        runtime_committee_protocol: Version::new(0, 0, 1),
                                    },
                                    epoch: 100,
                                }),
                                cancel_upgrade: None,
                                change_parameters: None,
                            })
                        }),
                        Message::Governance(Versioned {
                            version: 8,
                            inner: GovernanceMessage::SubmitProposal(ProposalContent {
                                metadata: Some(ProposalMetadata {
                                    title: "cancel upgrade proposal title".to_string(),
                                    description: "cancel upgrade proposal description".to_string()
                                }),
                                upgrade: None,
                                cancel_upgrade: Some(CancelUpgradeProposal { proposal_id: 210 }),
                                change_parameters: None,
                            })
                        }),
                        Message::Governance(Versioned {
                            version: 9,
                            inner: GovernanceMessage::SubmitProposal(ProposalContent {
                                metadata: Some(ProposalMetadata {
                                    title: "change parameters proposal title".to_string(),
                                    description: "change parameters proposal description"
                                        .to_string()
                                }),
                                upgrade: None,
                                cancel_upgrade: None,
                                change_parameters: Some(ChangeParametersProposal {
                                    module: "module".to_string(),
                                    changes: Some(cbor::to_value("changes")),
                                })
                            })
                        }),
                    ],
                }),
                votes: HashMap::from([
                    (
                        signers[0],
                        Some(Hash::digest_bytes("vote signer 0".as_bytes()))
                    ),
                    (signers[1], None),
                ]),
            }
        );
        assert!(commitment_pool.scheduler_commitments.contains_key(&1));
        assert_eq!(
            commitment_pool.scheduler_commitments[&1],
            SchedulerCommitment {
                commitment: Some(ExecutorCommitment {
                    node_id: signers[1],
                    header: ExecutorCommitmentHeader {
                        scheduler_id: signers[1],
                        header: ComputeResultsHeader {
                            round: 2,
                            previous_hash: Hash::digest_bytes("previous hash 2".as_bytes()),
                            io_root: Some(Hash::digest_bytes("io root 2".as_bytes())),
                            state_root: Some(Hash::digest_bytes("state root 2".as_bytes())),
                            messages_hash: Some(Hash::digest_bytes("messages hash 2".as_bytes())),
                            in_msgs_hash: Some(Hash::digest_bytes("in msgs hash 2".as_bytes())),
                            in_msgs_count: 20,
                        },
                        failure: ExecutorCommitmentFailure::FailureUnknown,
                        rak_signature: Some(Signature([
                            1, 3, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
                        ])),
                    },
                    signature: Signature([
                        2, 4, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
                    ]),
                    messages: vec![],
                }),
                votes: HashMap::from([(
                    signers[1],
                    Some(Hash::digest_bytes("vote signer 1".as_bytes()))
                ),]),
            }
        );
        assert!(commitment_pool.scheduler_commitments.contains_key(&2));
        assert_eq!(
            commitment_pool.scheduler_commitments[&2],
            SchedulerCommitment {
                commitment: None,
                votes: HashMap::new(),
            }
        );
        assert!(commitment_pool.discrepancy);

        assert_eq!(runtime_state.next_timeout, 1);

        let liveness_stats = runtime_state.liveness_stats.unwrap();
        assert_eq!(liveness_stats.total_rounds, 1);
        assert_eq!(liveness_stats.live_rounds, [1, 2, 3]);
        assert_eq!(liveness_stats.finalized_proposals, [4, 5, 6]);
        assert_eq!(liveness_stats.missed_proposals, [7, 8, 9]);

        // Test fetching past round roots.
        let past_round_roots = state
            .past_round_roots(runtime_id)
            .expect("past round roots query should work");
        assert_eq!(
            10,
            past_round_roots.len(),
            "expected number of roots should match"
        );
        past_round_roots.iter().for_each(|(round, roots)| {
            assert_eq!(
                RoundRoots {
                    state_root: Hash::digest_bytes(format!("state {}", round).as_bytes()),
                    io_root: Hash::digest_bytes(format!("io {}", round).as_bytes())
                },
                *roots,
                "expected roots should match"
            );
        });

        // Test fetching latest round roots.
        let round_roots = state
            .round_roots(runtime_id, 100)
            .expect("round roots query should work");
        assert_eq!(None, round_roots, "round root should be missing");

        let round_roots = state
            .round_roots(runtime_id, 10)
            .expect("round roots query should work");
        assert_eq!(
            Some(RoundRoots {
                state_root: Hash::digest_bytes(format!("state {}", 10).as_bytes()),
                io_root: Hash::digest_bytes(format!("io {}", 10).as_bytes())
            }),
            round_roots,
            "round root should be missing"
        );

        // Test non-existing runtime.
        let runtime_id =
            Namespace::from("8000000000000000000000000000000000000000000000000000000000000000");
        let past_round_roots = state
            .past_round_roots(runtime_id)
            .expect("past round roots query should work");
        assert_eq!(
            0,
            past_round_roots.len(),
            "there should be no roots for non-existing runtime"
        );
        let round_roots = state
            .round_roots(runtime_id, 10)
            .expect("round roots query should work");
        assert_eq!(
            None, round_roots,
            "round root should be missing for non-existing runtime"
        )
    }
}
