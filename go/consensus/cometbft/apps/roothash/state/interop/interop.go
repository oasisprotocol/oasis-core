package interop

import (
	"context"
	"fmt"

	"github.com/oasisprotocol/oasis-core/go/common"
	"github.com/oasisprotocol/oasis-core/go/common/cbor"
	"github.com/oasisprotocol/oasis-core/go/common/crypto/hash"
	"github.com/oasisprotocol/oasis-core/go/common/crypto/signature"
	"github.com/oasisprotocol/oasis-core/go/common/node"
	"github.com/oasisprotocol/oasis-core/go/common/quantity"
	"github.com/oasisprotocol/oasis-core/go/common/version"
	roothashState "github.com/oasisprotocol/oasis-core/go/consensus/cometbft/apps/roothash/state"
	governance "github.com/oasisprotocol/oasis-core/go/governance/api"
	registry "github.com/oasisprotocol/oasis-core/go/registry/api"
	"github.com/oasisprotocol/oasis-core/go/roothash/api"
	"github.com/oasisprotocol/oasis-core/go/roothash/api/block"
	"github.com/oasisprotocol/oasis-core/go/roothash/api/commitment"
	"github.com/oasisprotocol/oasis-core/go/roothash/api/message"
	scheduler "github.com/oasisprotocol/oasis-core/go/scheduler/api"
	staking "github.com/oasisprotocol/oasis-core/go/staking/api"
	"github.com/oasisprotocol/oasis-core/go/storage/mkvs"
)

// InitializeTestRoothashState must be kept in sync with tests in runtimes/consensus/state/roothash.rs.
func InitializeTestRoothashState(ctx context.Context, mkvs mkvs.Tree) error {
	var runtimeID common.Namespace
	if err := runtimeID.UnmarshalHex("8000000000000000000000000000000000000000000000000000000000000010"); err != nil {
		return err
	}

	signers := []signature.PublicKey{
		signature.NewPublicKey("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0"),
		signature.NewPublicKey("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff1"),
	}

	state := roothashState.NewMutableState(mkvs)

	if err := state.SetConsensusParameters(ctx, &api.ConsensusParameters{
		MaxPastRootsStored: 100,
	}); err != nil {
		return err
	}

	// Prepare initial runtime state.
	// TODO: fill the rest if needed for interop tests in future.
	runtimeState := &api.RuntimeState{
		Runtime: &registry.Runtime{
			ID: runtimeID,
		},
		Suspended: true,
		GenesisBlock: &block.Block{Header: block.Header{
			Round:     1,
			IORoot:    hash.NewFromBytes([]byte("genesis")),
			StateRoot: hash.NewFromBytes([]byte("genesis")),
		}},
		LastBlock: &block.Block{Header: block.Header{
			Round:     1,
			IORoot:    hash.NewFromBytes([]byte("genesis")),
			StateRoot: hash.NewFromBytes([]byte("genesis")),
		}},
		LastBlockHeight:  1,
		LastNormalRound:  1,
		LastNormalHeight: 1,
		Committee: &scheduler.Committee{
			RuntimeID: runtimeID,
			Kind:      scheduler.KindComputeExecutor,
			Members: []*scheduler.CommitteeNode{
				{
					Role:      scheduler.RoleWorker,
					PublicKey: signers[0],
				},
				{
					Role:      scheduler.RoleBackupWorker,
					PublicKey: signers[1],
				},
			},
			ValidFor: 123,
		},
		CommitmentPool: &commitment.Pool{
			HighestRank: 1,
			SchedulerCommitments: map[uint64]*commitment.SchedulerCommitment{
				0: {
					Commitment: &commitment.ExecutorCommitment{
						NodeID: signers[0],
						Header: commitment.ExecutorCommitmentHeader{
							SchedulerID: signers[0],
							Header: commitment.ComputeResultsHeader{
								Round:           1,
								PreviousHash:    hash.NewFromBytes([]byte("previous hash 1")),
								IORoot:          new(hash.NewFromBytes([]byte("io root 1"))),
								StateRoot:       new(hash.NewFromBytes([]byte("state root 1"))),
								MessagesHash:    new(hash.NewFromBytes([]byte("messages hash 1"))),
								InMessagesHash:  new(hash.NewFromBytes([]byte("in msgs hash 1"))),
								InMessagesCount: 10,
							},
							Failure:      commitment.FailureUnknown,
							RAKSignature: &signature.RawSignature{1, 2, 3},
						},
						Signature: signature.RawSignature{2, 3, 4},
						Messages: []message.Message{
							{
								Staking: &message.StakingMessage{
									V: 1,
									Transfer: &staking.Transfer{
										To:     staking.Address{1, 1, 1},
										Amount: *quantity.NewFromUint64(11),
									},
								},
							},
							{
								Staking: &message.StakingMessage{
									V: 2,
									Withdraw: &staking.Withdraw{
										From:   staking.Address{2, 2, 2},
										Amount: *quantity.NewFromUint64(22),
									},
								},
							},
							{
								Staking: &message.StakingMessage{
									V: 3,
									AddEscrow: &staking.Escrow{
										Account: staking.Address{3, 3, 3},
										Amount:  *quantity.NewFromUint64(33),
									},
								},
							},
							{
								Staking: &message.StakingMessage{
									V: 4,
									ReclaimEscrow: &staking.ReclaimEscrow{
										Account: staking.Address{4, 4, 4},
										Shares:  *quantity.NewFromUint64(44),
									},
								},
							},
							{
								Registry: &message.RegistryMessage{
									V: 5,
									UpdateRuntime: &registry.Runtime{
										V:        10,
										ID:       runtimeID,
										EntityID: signers[0],
										Genesis: registry.RuntimeGenesis{
											StateRoot: hash.NewFromBytes([]byte("genesis state root")),
											Round:     42,
										},
										Kind:        registry.KindCompute,
										TEEHardware: node.TEEHardwareIntelSGX,
										Deployments: []*registry.VersionInfo{
											{
												Version:        version.Version{Major: 1, Minor: 2, Patch: 3},
												ValidFrom:      123,
												TEE:            []byte{1, 1, 1, 1, 1},
												BundleChecksum: []byte{2, 2, 2, 2, 2},
											},
										},
										KeyManager: &runtimeID,
										Executor: registry.ExecutorParameters{
											GroupSize:                  1,
											GroupBackupSize:            2,
											AllowedStragglers:          3,
											RoundTimeout:               4,
											MaxMessages:                5,
											MinLiveRoundsPercent:       6,
											MaxMissedProposalsPercent:  7,
											MinLiveRoundsForEvaluation: 8,
											MaxLivenessFailures:        9,
										},
										TxnScheduler: registry.TxnSchedulerParameters{
											BatchFlushTimeout: 1,
											MaxBatchSize:      2,
											MaxBatchSizeBytes: 3,
											MaxInMessages:     4,
											ProposerTimeout:   5,
										},
										Storage: registry.StorageParameters{
											CheckpointInterval:  1,
											CheckpointNumKept:   2,
											CheckpointChunkSize: 3,
										},
										AdmissionPolicy: registry.RuntimeAdmissionPolicy{
											AnyNode: &registry.AnyNodeRuntimeAdmissionPolicy{},
											EntityWhitelist: &registry.EntityWhitelistRuntimeAdmissionPolicy{
												Entities: map[signature.PublicKey]registry.EntityWhitelistConfig{
													signers[0]: {MaxNodes: map[node.RolesMask]uint16{
														node.RoleComputeWorker: 1,
													}},
												},
											},
											PerRole: map[node.RolesMask]registry.PerRoleAdmissionPolicy{
												node.RoleComputeWorker: {
													EntityWhitelist: &registry.EntityWhitelistRoleAdmissionPolicy{
														Entities: map[signature.PublicKey]registry.EntityWhitelistRoleConfig{
															signers[1]: {MaxNodes: 2},
														},
													},
												},
											},
										},
										Constraints: map[scheduler.CommitteeKind]map[scheduler.Role]registry.SchedulingConstraints{
											scheduler.KindComputeExecutor: {
												scheduler.RoleWorker: registry.SchedulingConstraints{
													ValidatorSet: &registry.ValidatorSetConstraint{},
													MaxNodes:     &registry.MaxNodesConstraint{Limit: 1},
													MinPoolSize:  &registry.MinPoolSizeConstraint{Limit: 2},
												},
											},
										},
										Staking: registry.RuntimeStakingParameters{
											Thresholds: map[staking.ThresholdKind]quantity.Quantity{
												staking.KindNodeValidator: *quantity.NewFromUint64(1),
											},
											Slashing: map[staking.SlashReason]staking.Slash{
												staking.SlashRuntimeIncorrectResults: {
													Amount:         *quantity.NewFromUint64(1),
													FreezeInterval: 2,
												},
											},
											DeprecatedRewardSlashEquivocationRuntimePercent: 1,
											DeprecatedRewardSlashBadResultsRuntimePercent:   2,
											MinInMessageFee: *quantity.NewFromUint64(3),
										},
										GovernanceModel: registry.GovernanceEntity,
									},
								},
							},
							{
								Governance: &message.GovernanceMessage{
									V: 6,
									CastVote: &governance.ProposalVote{
										ID:   1,
										Vote: governance.VoteNo,
									},
								},
							},
							{
								Governance: &message.GovernanceMessage{
									V: 7,
									SubmitProposal: &governance.ProposalContent{
										Metadata: &governance.ProposalMetadata{
											Title:       "upgrade proposal title",
											Description: "upgrade proposal description",
										},
										Upgrade: &governance.UpgradeProposal{
											V:       1,
											Handler: "upgrade handler",
											Target: version.ProtocolVersions{
												ConsensusProtocol:        version.Version{Major: 1},
												RuntimeHostProtocol:      version.Version{Minor: 1},
												RuntimeCommitteeProtocol: version.Version{Patch: 1},
											},
											Epoch: 100,
										},
									},
								},
							},
							{
								Governance: &message.GovernanceMessage{
									V: 8,
									SubmitProposal: &governance.ProposalContent{
										Metadata: &governance.ProposalMetadata{
											Title:       "cancel upgrade proposal title",
											Description: "cancel upgrade proposal description",
										},
										CancelUpgrade: &governance.CancelUpgradeProposal{
											ProposalID: 210,
										},
									},
								},
							},
							{
								Governance: &message.GovernanceMessage{
									V: 9,
									SubmitProposal: &governance.ProposalContent{
										Metadata: &governance.ProposalMetadata{
											Title:       "change parameters proposal title",
											Description: "change parameters proposal description",
										},
										ChangeParameters: &governance.ChangeParametersProposal{
											Module:  "module",
											Changes: cbor.Marshal("changes"),
										},
									},
								},
							},
						},
					},
					Votes: map[signature.PublicKey]*hash.Hash{
						signers[0]: new(hash.NewFromBytes([]byte("vote signer 0"))),
						signers[1]: nil,
					},
				},
				1: {
					Commitment: &commitment.ExecutorCommitment{
						NodeID: signers[1],
						Header: commitment.ExecutorCommitmentHeader{
							SchedulerID: signers[1],
							Header: commitment.ComputeResultsHeader{
								Round:           2,
								PreviousHash:    hash.NewFromBytes([]byte("previous hash 2")),
								IORoot:          new(hash.NewFromBytes([]byte("io root 2"))),
								StateRoot:       new(hash.NewFromBytes([]byte("state root 2"))),
								MessagesHash:    new(hash.NewFromBytes([]byte("messages hash 2"))),
								InMessagesHash:  new(hash.NewFromBytes([]byte("in msgs hash 2"))),
								InMessagesCount: 20,
							},
							Failure:      commitment.FailureUnknown,
							RAKSignature: &signature.RawSignature{1, 3, 5},
						},
						Signature: signature.RawSignature{2, 4, 6},
					},
					Votes: map[signature.PublicKey]*hash.Hash{
						signers[1]: new(hash.NewFromBytes([]byte("vote signer 1"))),
					},
				},
				2: {},
			},
			Discrepancy: true,
		},
		NextTimeout: 1,
		LivenessStatistics: &api.LivenessStatistics{
			TotalRounds:        1,
			LiveRounds:         []uint64{1, 2, 3},
			FinalizedProposals: []uint64{4, 5, 6},
			MissedProposals:    []uint64{7, 8, 9},
		},
	}
	if err := state.SetRuntimeState(ctx, runtimeState); err != nil {
		return err
	}

	// Save some runtime state rounds, so we fill past roots state.
	for i := 0; i < 10; i++ {
		runtimeState.LastBlock = &block.Block{Header: block.Header{
			Round:     uint64(i + 1),
			IORoot:    hash.NewFromBytes(fmt.Appendf(nil, "io %d", i+1)),
			StateRoot: hash.NewFromBytes(fmt.Appendf(nil, "state %d", i+1)),
		}}
		runtimeState.LastNormalRound = uint64(i + 1)
		runtimeState.LastBlockHeight = int64(i * 10)
		runtimeState.LastNormalHeight = int64(i * 10)

		if err := state.SetRuntimeState(ctx, runtimeState); err != nil {
			return err
		}
	}

	return nil
}
