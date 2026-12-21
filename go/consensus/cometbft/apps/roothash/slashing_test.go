package roothash

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/oasisprotocol/oasis-core/go/common/cbor"
	"github.com/oasisprotocol/oasis-core/go/common/crypto/signature"
	memorySigner "github.com/oasisprotocol/oasis-core/go/common/crypto/signature/signers/memory"
	"github.com/oasisprotocol/oasis-core/go/common/entity"
	"github.com/oasisprotocol/oasis-core/go/common/node"
	"github.com/oasisprotocol/oasis-core/go/common/quantity"
	abciAPI "github.com/oasisprotocol/oasis-core/go/consensus/cometbft/api"
	registryState "github.com/oasisprotocol/oasis-core/go/consensus/cometbft/apps/registry/state"
	stakingState "github.com/oasisprotocol/oasis-core/go/consensus/cometbft/apps/staking/state"
	registry "github.com/oasisprotocol/oasis-core/go/registry/api"
	staking "github.com/oasisprotocol/oasis-core/go/staking/api"
)

func TestOnEvidenceRuntimeEquivocation(t *testing.T) {
	for _, isFeatureVersion261 := range []bool{false, true} {
		require := require.New(t)

		amount := quantity.NewFromUint64(100)

		appState := abciAPI.NewMockApplicationState(&abciAPI.MockApplicationStateConfig{})
		ctx := appState.NewContext(abciAPI.ContextDeliverTx)
		defer ctx.Close()

		regState := registryState.NewMutableState(ctx.State())
		stakeState := stakingState.NewMutableState(ctx.State())

		runtime := &registry.Runtime{
			Staking: registry.RuntimeStakingParameters{
				DeprecatedRewardSlashEquivocationRuntimePercent: 50,
			},
		}
		testNodeSigner := memorySigner.NewTestSigner("runtime test signer")

		// Signer is not known as there are no nodes.
		err := onEvidenceRuntimeEquivocation(
			ctx,
			testNodeSigner.Public(),
			runtime,
			amount,
			isFeatureVersion261,
		)
		require.Error(err, "should fail when evidence signer address is not known")

		// Add entity.
		ent, entitySigner, _ := entity.TestEntity()
		sigEntity, err := entity.SignEntity(entitySigner, registry.RegisterEntitySignatureContext, ent)
		require.NoError(err, "SignEntity")
		err = regState.SetEntity(ctx, ent, sigEntity)
		require.NoError(err, "SetEntity")
		// Add node.
		nodeSigner := memorySigner.NewTestSigner("node test signer")
		nod := &node.Node{
			Versioned: cbor.NewVersioned(node.LatestNodeDescriptorVersion),
			ID:        testNodeSigner.Public(),
			EntityID:  ent.ID,
			Consensus: node.ConsensusInfo{},
		}
		sigNode, err := node.MultiSignNode([]signature.Signer{nodeSigner}, registry.RegisterNodeSignatureContext, nod)
		require.NoError(err, "MultiSignNode")
		err = regState.SetNode(ctx, nil, nod, sigNode)
		require.NoError(err, "SetNode")

		// Should not fail if the entity has no stake.
		err = onEvidenceRuntimeEquivocation(
			ctx,
			testNodeSigner.Public(),
			runtime,
			amount,
			isFeatureVersion261,
		)
		require.NoError(err, "should not fail when entity has no stake")

		// Give entity some stake.
		addr := staking.NewAddress(ent.ID)
		var balance quantity.Quantity
		_ = balance.FromUint64(300)
		var totalShares quantity.Quantity
		_ = totalShares.FromUint64(300)
		err = stakeState.SetAccount(ctx, addr, &staking.Account{
			Escrow: staking.EscrowAccount{
				Active: staking.SharePool{
					Balance:     balance,
					TotalShares: totalShares,
				},
				CommissionSchedule: staking.CommissionSchedule{
					Rates: []staking.CommissionRateStep{{
						Start: 0,
						Rate:  *quantity.NewFromUint64(20_000), // 20%
					}},
					Bounds: []staking.CommissionRateBoundStep{{
						Start:   0,
						RateMin: *quantity.NewFromUint64(0),
						RateMax: *quantity.NewFromUint64(100_000), // 100%
					}},
				},
			},
		})
		require.NoError(err, "SetAccount")

		// Should slash.
		err = onEvidenceRuntimeEquivocation(
			ctx,
			testNodeSigner.Public(),
			runtime,
			amount,
			isFeatureVersion261,
		)
		require.NoError(err, "slashing should succeed")

		// Entity stake should be slashed.
		acct, err := stakeState.Account(ctx, addr)
		require.NoError(err, "Account")
		require.NoError(balance.Sub(amount))
		require.EqualValues(balance, acct.Escrow.Active.Balance, "entity stake should be slashed")

		switch isFeatureVersion261 {
		case false:
			// Runtime account should get the slashed amount.
			rtAcc, err := stakeState.Account(ctx, staking.NewRuntimeAddress(runtime.ID))
			require.NoError(err, "runtime Addr")

			// Expected reward: (slashAmount / runtimeRewardPercentage).
			expectedReward := amount.Clone()
			runtimePercentage := quantity.NewFromUint64(uint64(runtime.Staking.DeprecatedRewardSlashEquivocationRuntimePercent))
			require.NoError(expectedReward.Mul(runtimePercentage))
			require.NoError(expectedReward.Quo(quantity.NewFromUint64(100)))
			require.EqualValues(expectedReward, &rtAcc.General.Balance, "runtime account should get part of the slashed amount")

			// Transaction signer should get the rest (in escrow).
			require.NoError(amount.Sub(expectedReward))
			callerAcc, err := stakeState.Account(ctx, ctx.CallerAddress())
			require.NoError(err, "caller Account")
			require.EqualValues(amount, &callerAcc.Escrow.Active.Balance, "caller account should get the rest in escrow")
		case true:
			// Common pool should get the slashed amount.
			commonPool, err := stakeState.CommonPool(ctx)
			require.NoError(err, "CommonPool")
			require.EqualValues(amount, commonPool, "common pool account should get slashed funds")

			// Runtime account should not get the slashed amount.
			rtAcc, err := stakeState.Account(ctx, staking.NewRuntimeAddress(runtime.ID))
			require.NoError(err, "runtime Addr")
			require.True(rtAcc.General.Balance.IsZero(), "runtime account should not get the slashed amount")

			// Transaction signer should not get the slashed amount.
			callerAcc, err := stakeState.Account(ctx, ctx.CallerAddress())
			require.NoError(err, "caller Account")
			require.True(callerAcc.Escrow.Active.Balance.IsZero(), "caller account should not get the slashed amount")
		}

		// If the transaction signer is a node, the entity should get the rest.
		penalty := quantity.NewFromUint64(100)

		ctx.SetTxSigner(testNodeSigner.Public())

		// Should slash.
		err = onEvidenceRuntimeEquivocation(
			ctx,
			testNodeSigner.Public(),
			runtime,
			penalty,
			isFeatureVersion261,
		)
		require.NoError(err, "slashing should succeed")

		switch isFeatureVersion261 {
		case false:
			// Entity stake should be slashed, but since the same entity got slashed and also provided
			// evidence, the entity should be rewarded as well.
			acct, err = stakeState.Account(ctx, addr)
			require.NoError(err, "Account")
			require.NoError(balance.Sub(penalty)) // Slashed amount.
			require.NoError(balance.Add(amount))  // Earned rewards.
			require.EqualValues(balance, acct.Escrow.Active.Balance, "entity stake should be slashed")
		case true:
			// Common pool should get the slashed amount.
			commonPool, err := stakeState.CommonPool(ctx)
			require.NoError(err, "CommonPool")
			require.NoError(amount.Add(penalty)) // Slashed amount + earned rewards.
			require.EqualValues(amount, commonPool, "common pool account should get slashed funds")

			// Entity stake should be slashed.
			acct, err = stakeState.Account(ctx, addr)
			require.NoError(err, "Account")
			require.NoError(balance.Sub(penalty)) // Slashed amount.
			require.EqualValues(balance, acct.Escrow.Active.Balance, "entity stake should be slashed")
		}
	}
}

func TestOnRuntimeIncorrectResults(t *testing.T) {
	for _, isFeatureVersion261 := range []bool{false, true} {
		require := require.New(t)

		amount := quantity.NewFromUint64(100)

		appState := abciAPI.NewMockApplicationState(&abciAPI.MockApplicationStateConfig{})
		ctx := appState.NewContext(abciAPI.ContextEndBlock)
		defer ctx.Close()

		regState := registryState.NewMutableState(ctx.State())
		stakeState := stakingState.NewMutableState(ctx.State())

		require.NoError(stakeState.SetConsensusParameters(ctx, &staking.ConsensusParameters{
			MinDelegationAmount: *quantity.NewFromUint64(0),
		}), "SetConsensusParameters")

		runtime := &registry.Runtime{
			Staking: registry.RuntimeStakingParameters{
				DeprecatedRewardSlashBadResultsRuntimePercent: 50,
			},
		}
		missingNodeSigner := memorySigner.NewTestSigner("TestOnRuntimeIncorrectResults missing node signer")

		// Empty lists.
		err := onRuntimeIncorrectResults(
			ctx,
			[]signature.PublicKey{},
			[]signature.PublicKey{},
			runtime,
			amount,
			isFeatureVersion261,
		)
		require.NoError(err, "should not fail when there's no nodes to be slashed")

		// Signer not known.
		err = onRuntimeIncorrectResults(
			ctx,
			[]signature.PublicKey{missingNodeSigner.Public()},
			[]signature.PublicKey{},
			runtime,
			amount,
			isFeatureVersion261,
		)
		require.NoError(err, "should not fail when node to be slashed cannot be found")

		// Add state.
		const numNodes, numSlashed = 20, 13
		var testNodes []*node.Node
		for i := 0; i < numNodes; i++ {
			// Add entity.
			entitySigner := memorySigner.NewTestSigner(fmt.Sprintf("TestOnRuntimeIncorrectResults entity signer: %d", i))
			ent := &entity.Entity{
				ID: entitySigner.Public(),
			}
			var sigEntity *entity.SignedEntity
			sigEntity, err = entity.SignEntity(entitySigner, registry.RegisterEntitySignatureContext, ent)
			require.NoError(err, "SignEntity")
			err = regState.SetEntity(ctx, ent, sigEntity)
			require.NoError(err, "SetEntity")
			// Add node.
			nodeSigner := memorySigner.NewTestSigner(fmt.Sprintf("TestOnRuntimeIncorrectResults node signer: %d", i))
			nod := &node.Node{
				Versioned: cbor.NewVersioned(node.LatestNodeDescriptorVersion),
				ID:        nodeSigner.Public(),
				EntityID:  ent.ID,
				Consensus: node.ConsensusInfo{},
			}
			var sigNode *node.MultiSignedNode
			sigNode, err = node.MultiSignNode([]signature.Signer{nodeSigner}, registry.RegisterNodeSignatureContext, nod)
			require.NoError(err, "MultiSignNode")
			err = regState.SetNode(ctx, nil, nod, sigNode)
			require.NoError(err, "SetNode")

			testNodes = append(testNodes, nod)
		}

		// Signers have no stake.
		err = onRuntimeIncorrectResults(
			ctx,
			[]signature.PublicKey{testNodes[0].ID},
			[]signature.PublicKey{testNodes[1].ID},
			runtime,
			amount,
			isFeatureVersion261,
		)
		require.NoError(err, "should not fail when entity to be slashed has no stake")

		// Add stake.
		initialEscrow := quantity.NewFromUint64(200)
		for _, nod := range testNodes {
			addr := staking.NewAddress(nod.EntityID)
			var totalShares quantity.Quantity
			_ = totalShares.FromUint64(200)
			err = stakeState.SetAccount(ctx, addr, &staking.Account{
				Escrow: staking.EscrowAccount{
					Active: staking.SharePool{
						Balance:     *initialEscrow,
						TotalShares: totalShares,
					},
				},
			})
			require.NoError(err, "SetAccount")
		}

		// TODO: No reward nodes.

		// Multiple slash and reward entities.
		var toSlash, toReward []signature.PublicKey
		for i, nod := range testNodes {
			if i < numSlashed {
				toSlash = append(toSlash, nod.EntityID)
			} else {
				toReward = append(toReward, nod.EntityID)
			}
		}
		err = onRuntimeIncorrectResults(
			ctx,
			toSlash,
			toReward,
			runtime,
			amount,
			isFeatureVersion261,
		)
		require.NoError(err, "should not fail")
		runtimePercentage := quantity.NewFromUint64(uint64(runtime.Staking.DeprecatedRewardSlashBadResultsRuntimePercent))
		// Ensure entities were slash, and rewards were distributed.
		for i, nod := range testNodes {
			acc, err := stakeState.Account(ctx, staking.NewAddress(nod.EntityID))
			require.NoError(err, "stakeState.Account")

			expectedEscrow := initialEscrow.Clone()
			switch i < numSlashed {
			case true:
				// Should be slashed.
				require.NoError(expectedEscrow.Sub(amount), "expectedEscrow.Sub(slashAmount)")
				require.EqualValues(*expectedEscrow, acc.Escrow.Active.Balance, "Expected amount should be slashed")
			case false:
				switch isFeatureVersion261 {
				case false:
					// Expected reward: ((slashAmount * n_slashed_nodes) / runtimeRewardPercentage) / n_reward_nodes.
					expectedReward := amount.Clone()
					require.NoError(expectedReward.Mul(quantity.NewFromUint64(numSlashed)))
					require.NoError(expectedReward.Mul(runtimePercentage))
					require.NoError(expectedReward.Quo(quantity.NewFromUint64(100)))
					require.NoError(expectedReward.Quo(quantity.NewFromUint64(numNodes - numSlashed)))
					// Rewards are escrowed so they should add up to initial escrow.
					require.NoError(expectedEscrow.Add(expectedReward))
					require.EqualValues(*expectedEscrow, acc.Escrow.Active.Balance, "Expected amount should be rewarded")
				case true:
					// Common pool should get the slashed amount.
					commonPool, err := stakeState.CommonPool(ctx)
					require.NoError(err, "CommonPool")
					expectedReward := amount.Clone()
					require.NoError(expectedReward.Mul(quantity.NewFromUint64(numSlashed)))
					require.EqualValues(expectedReward, commonPool, "Expected amount should be in the common pool")

					// Initial escrow should not change.
					require.EqualValues(*expectedEscrow, acc.Escrow.Active.Balance, "Expected amount should not be rewarded")
				}
			}
		}
		// Ensure runtime acc got the reward.
	}
}
