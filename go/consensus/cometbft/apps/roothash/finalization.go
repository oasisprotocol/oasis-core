package roothash

import (
	"fmt"

	"github.com/oasisprotocol/oasis-core/go/common"
	"github.com/oasisprotocol/oasis-core/go/common/crypto/signature"
	"github.com/oasisprotocol/oasis-core/go/common/logging"
	"github.com/oasisprotocol/oasis-core/go/common/node"
	tmapi "github.com/oasisprotocol/oasis-core/go/consensus/cometbft/api"
	registryState "github.com/oasisprotocol/oasis-core/go/consensus/cometbft/apps/registry/state"
	roothashApi "github.com/oasisprotocol/oasis-core/go/consensus/cometbft/apps/roothash/api"
	roothashState "github.com/oasisprotocol/oasis-core/go/consensus/cometbft/apps/roothash/state"
	"github.com/oasisprotocol/oasis-core/go/consensus/cometbft/features"
	registry "github.com/oasisprotocol/oasis-core/go/registry/api"
	roothash "github.com/oasisprotocol/oasis-core/go/roothash/api"
	"github.com/oasisprotocol/oasis-core/go/roothash/api/block"
	"github.com/oasisprotocol/oasis-core/go/roothash/api/commitment"
	staking "github.com/oasisprotocol/oasis-core/go/staking/api"
	"github.com/oasisprotocol/oasis-core/go/upgrade/migrations"
)

func (app *Application) tryFinalizeRounds(
	ctx *tmapi.Context,
) error {
	for _, runtimeID := range roothashApi.RuntimesToFinalize(ctx) {
		if err := app.tryFinalizeRound(ctx, runtimeID, false); err != nil {
			ctx.Logger().Error(
				"failed to finalize block",
				"err", err,
			)
			return err
		}
	}

	return nil
}

func (app *Application) tryFinalizeRound(
	ctx *tmapi.Context,
	runtimeID common.Namespace,
	timeout bool,
) error {
	ctx = ctx.NewTransaction()
	defer ctx.Close()

	state := roothashState.NewMutableState(ctx.State())

	// Fetch runtime state.
	rtState, err := app.getRuntimeState(ctx, state, runtimeID)
	if err != nil {
		return fmt.Errorf("failed to get runtime state: %w", err)
	}

	// Finalize round.
	if err = app.tryFinalizeRoundInsideTx(ctx, rtState, timeout); err != nil {
		return err
	}

	// Update runtime state.
	if err := state.SetRuntimeState(ctx, rtState); err != nil {
		return fmt.Errorf("failed to set runtime state: %w", err)
	}

	ctx.Commit()

	return nil
}

func (app *Application) tryFinalizeRoundInsideTx( //nolint: gocyclo
	ctx *tmapi.Context,
	rtState *roothash.RuntimeState,
	timeout bool,
) error {
	round := rtState.LastBlock.Header.Round + 1
	pool := rtState.CommitmentPool

	// Initialize per-epoch liveness statistics.
	if rtState.LivenessStatistics == nil {
		rtState.LivenessStatistics = roothash.NewLivenessStatistics(len(rtState.Committee.Members))
	}

	sc, err := pool.ProcessCommitments(rtState.Committee, rtState.Runtime.Executor.AllowedStragglers, timeout)
	switch err {
	case commitment.ErrDiscrepancyDetected:
		ctx.Logger().Warn(
			"executor discrepancy detected",
			"runtime_id", rtState.Runtime.ID,
			"round", round,
			"rank", rtState.CommitmentPool.HighestRank,
			"timeout", timeout,
			logging.LogEvent, roothash.LogEventExecutionDiscrepancyDetected,
		)

		ctx.EmitEvent(
			tmapi.NewEventBuilder(app.Name()).
				TypedAttribute(&roothash.ExecutionDiscrepancyDetectedEvent{
					Round:   round,
					Rank:    rtState.CommitmentPool.HighestRank,
					Timeout: timeout,
				}).
				TypedAttribute(&roothash.RuntimeIDAttribute{ID: rtState.Runtime.ID}),
		)

		// Re-arm round timeout. Give backup workers enough time to submit commitments.
		prevTimeout := rtState.NextTimeout
		rtState.NextTimeout = ctx.CurrentHeight() + (rtState.Runtime.Executor.RoundTimeout*backupWorkerTimeoutFactorNumerator)/backupWorkerTimeoutFactorDenominator

		if err = rearmRoundTimeout(ctx, rtState.Runtime.ID, round, prevTimeout, rtState.NextTimeout); err != nil {
			return err
		}

		// Update the timeout flag to correctly handle the case when the round timeout is set to 0.
		timeout = rtState.NextTimeout == ctx.CurrentHeight()

		// Retry as we may be able to already perform discrepancy resolution.
		sc, err = pool.ProcessCommitments(rtState.Committee, rtState.Runtime.Executor.AllowedStragglers, timeout)
	}

	switch err {
	case nil:
		// The round has been finalized.
	case commitment.ErrStillWaiting:
		// Need more commits.
		ctx.Logger().Debug(
			"insufficient commitments for finality, waiting",
			"runtime_id", rtState.Runtime.ID,
			"round", round,
		)
		return nil
	case commitment.ErrNoSchedulerCommitment, commitment.ErrBadSchedulerCommitment:
		// TODO: Consider slashing the primary scheduler for these offenses.
		fallthrough
	case commitment.ErrInsufficientVotes:
		// Emit empty block and fail the round.
		return app.failRound(ctx, rtState, err)
	case commitment.ErrDiscrepancyDetected:
		// This was already handled above, so it should not happen.
		fallthrough
	default:
		return err
	}

	state := roothashState.NewMutableState(ctx.State())

	var msgEvents []*roothash.MessageEvent

	isFeatureVersion261, err := features.IsFeatureVersion(ctx, migrations.Version261)
	if err != nil {
		return err
	}
	if isFeatureVersion261 {
		// Update the incoming message queue by removing processed messages. Do one final check to
		// make sure that the processed messages actually correspond to the provided hash.
		msgs, err := fetchRuntimeMessages(ctx, state, rtState.Runtime.ID, sc.Commitment.Header.Header.InMessagesCount)
		if err != nil {
			return err
		}
		if err = verifyRuntimeMessages(ctx, msgs, sc.Commitment.Header.Header.InMessagesHash); err != nil {
			// TODO: All nodes contributing to this round should be penalized.
			return app.failRound(ctx, rtState, err)
		}
		if err = app.removeRuntimeMessages(ctx, state, rtState.Runtime.ID, msgs, round); err != nil {
			return err
		}
		msgEvents, _ = app.processRuntimeMessages(ctx, rtState, sc.Commitment.Messages, isFeatureVersion261)
	}

	// The round has been finalized.
	ctx.Logger().Debug(
		"finalized round",
		"runtime_id", rtState.Runtime.ID,
		"round", round,
		"rank", pool.HighestRank,
		"scheduler_id", sc.Commitment.Header.SchedulerID,
		"timeout", timeout,
	)

	rtState.LivenessStatistics.TotalRounds++

	// Record if the highest-ranked scheduler received enough commitments.
	firstSchedulerIdx, ok := rtState.Committee.SchedulerIdx(round, 0)
	if !ok {
		// Should never happen.
		return fmt.Errorf("failed to query primary scheduler, no workers in committee")
	}
	firstScheduler := rtState.Committee.Members[firstSchedulerIdx]

	switch firstScheduler.PublicKey.Equal(sc.Commitment.Header.SchedulerID) {
	case true:
		rtState.LivenessStatistics.FinalizedProposals[firstSchedulerIdx]++
	case false:
		rtState.LivenessStatistics.MissedProposals[firstSchedulerIdx]++
	}

	if !isFeatureVersion261 {
		// Update the incoming message queue by removing processed messages. Do one final check to
		// make sure that the processed messages actually correspond to the provided hash.
		msgs, err := fetchRuntimeMessages(ctx, state, rtState.Runtime.ID, sc.Commitment.Header.Header.InMessagesCount)
		if err != nil {
			return err
		}
		if err = verifyRuntimeMessages(ctx, msgs, sc.Commitment.Header.Header.InMessagesHash); err != nil {
			// TODO: All nodes contributing to this round should be penalized.
			return app.failRound(ctx, rtState, err)
		}
		if err = app.removeRuntimeMessages(ctx, state, rtState.Runtime.ID, msgs, round); err != nil {
			return err
		}
		msgEvents, _ = app.processRuntimeMessages(ctx, rtState, sc.Commitment.Messages, isFeatureVersion261)
	}

	// Compute good and bad entities.
	var (
		goodComputeEntities []signature.PublicKey
		badComputeEntities  []signature.PublicKey
	)
	seen := make(map[signature.PublicKey]struct{})
	regState := registryState.NewMutableState(ctx.State())
	schedulerVote := sc.Commitment.ToVote()
	for i, n := range rtState.Committee.Members {
		vote, ok := sc.Votes[n.PublicKey]
		switch {
		case !ok:
			continue
		case vote == nil:
			// Skip failures.
			continue
		}

		// Make sure to not include nodes in multiple roles multiple times.
		if _, ok := seen[n.PublicKey]; ok {
			continue
		}
		seen[n.PublicKey] = struct{}{}

		// Resolve the entity owning the node.
		var node *node.Node
		node, err = regState.Node(ctx, n.PublicKey)
		switch err {
		case nil:
		case registry.ErrNoSuchNode:
			// This should never happen as nodes cannot disappear mid-epoch.
			ctx.Logger().Error(
				"runtime node not found by commitment signature public key",
				"public_key", n.PublicKey,
			)
			continue
		default:
			ctx.Logger().Error(
				"failed to get runtime node by commitment signature public key",
				"public_key", n.PublicKey,
				"err", err,
			)
			return fmt.Errorf("cometbft/roothash: getting node %s: %w", n.PublicKey, err)
		}

		// Determine whether the entity was good or bad.
		switch vote.Equal(&schedulerVote) {
		case true:
			goodComputeEntities = append(goodComputeEntities, node.EntityID)
			rtState.LivenessStatistics.LiveRounds[i]++
		case false:
			badComputeEntities = append(badComputeEntities, node.EntityID)
		}
	}

	// If there was a discrepancy, slash entities for incorrect results if configured.
	switch rtState.CommitmentPool.Discrepancy {
	case true:
		ctx.Logger().Debug(
			"executor pool discrepancy",
			"runtime_id", rtState.Runtime.ID,
			"round", round,
			"slashing", rtState.Runtime.Staking.Slashing,
		)

		penalty, ok := rtState.Runtime.Staking.Slashing[staking.SlashRuntimeIncorrectResults]
		if !ok || penalty.Amount.IsZero() {
			break
		}

		// Slash for incorrect results.
		if err = onRuntimeIncorrectResults(
			ctx,
			badComputeEntities,
			goodComputeEntities,
			rtState.Runtime,
			&penalty.Amount,
			isFeatureVersion261,
		); err != nil {
			return fmt.Errorf("failed to slash for incorrect results: %w", err)
		}
	case false:
		// No slashing needed.
	}

	// Set last normal round results.
	results := roothash.RoundResults{
		Messages:            msgEvents,
		GoodComputeEntities: goodComputeEntities,
		BadComputeEntities:  badComputeEntities,
	}
	if err = state.SetLastRoundResults(ctx, rtState.Runtime.ID, &results); err != nil {
		return fmt.Errorf("failed to set last round results: %w", err)
	}

	// Generate the final block.
	return app.finalizeBlock(ctx, rtState, block.Normal, &sc.Commitment.Header.Header)
}

func (app *Application) finalizeBlock(ctx *tmapi.Context, rtState *roothash.RuntimeState, hdrType block.HeaderType, hdr *commitment.ComputeResultsHeader) error {
	// Generate a new block.
	blk := block.NewEmptyBlock(rtState.LastBlock, uint64(ctx.Now().Unix()), hdrType)

	switch hdrType {
	case block.Normal:
		blk.Header.IORoot = *hdr.IORoot
		blk.Header.StateRoot = *hdr.StateRoot
		blk.Header.MessagesHash = *hdr.MessagesHash
		blk.Header.InMessagesHash = *hdr.InMessagesHash
	}

	// Hook up the new block.
	rtState.LastBlock = blk
	rtState.LastBlockHeight = ctx.CurrentHeight()

	switch hdrType {
	case block.Normal:
		rtState.LastNormalRound = blk.Header.Round
		rtState.LastNormalHeight = ctx.CurrentHeight()
	}

	// Emit event.
	ctx.Logger().Debug(
		"new runtime block",
		"runtime_id", rtState.Runtime.ID,
		"height", ctx.CurrentHeight(),
		"round", blk.Header.Round,
		"type", blk.Header.HeaderType,
		"time", blk.Header.Timestamp,
	)

	ctx.EmitEvent(
		tmapi.NewEventBuilder(app.Name()).
			TypedAttribute(&roothash.FinalizedEvent{Round: blk.Header.Round}).
			TypedAttribute(&roothash.RuntimeIDAttribute{ID: rtState.Runtime.ID}),
	)

	// Reset scheduler commitments.
	switch hdrType {
	case block.Suspended:
		rtState.CommitmentPool = nil
	default:
		rtState.CommitmentPool = commitment.NewPool()
	}

	// Re-arm round timeout. Give schedulers unlimited time to submit commitments.
	prevTimeout := rtState.NextTimeout
	rtState.NextTimeout = roothash.TimeoutNever

	return rearmRoundTimeout(ctx, rtState.Runtime.ID, blk.Header.Round, prevTimeout, rtState.NextTimeout)
}

func (app *Application) failRound(
	ctx *tmapi.Context,
	rtState *roothash.RuntimeState,
	err error,
) error {
	round := rtState.LastBlock.Header.Round + 1

	ctx.Logger().Debug(
		"round failed",
		"runtime_id", rtState.Runtime.ID,
		"round", round,
		"err", err,
		logging.LogEvent, roothash.LogEventRoundFailed,
	)

	// Record that the scheduler did not receive enough commitments.
	firstSchedulerIdx, ok := rtState.Committee.SchedulerIdx(round, 0)
	if !ok {
		return fmt.Errorf("failed to query primary scheduler, no workers in committee")
	}

	rtState.LivenessStatistics.MissedProposals[firstSchedulerIdx]++

	if err := app.finalizeBlock(ctx, rtState, block.RoundFailed, nil); err != nil {
		return fmt.Errorf("failed to emit empty block: %w", err)
	}

	return nil
}
