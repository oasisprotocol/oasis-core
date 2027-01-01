package oasis

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	beacon "github.com/oasisprotocol/oasis-core/go/beacon/api"
	"github.com/oasisprotocol/oasis-core/go/common"
	"github.com/oasisprotocol/oasis-core/go/common/crypto/signature"
	"github.com/oasisprotocol/oasis-core/go/common/pubsub"
	consensus "github.com/oasisprotocol/oasis-core/go/consensus/api"
	beaconState "github.com/oasisprotocol/oasis-core/go/consensus/cometbft/apps/beacon/state"
	"github.com/oasisprotocol/oasis-core/go/storage/mkvs"
	"github.com/oasisprotocol/oasis-core/go/storage/mkvs/node"
	"github.com/oasisprotocol/oasis-core/go/storage/mkvs/syncer"
)

type vrfTestBackend struct {
	consensus.Backend
	syncer.ReadSyncer
	blocks chan *consensus.Block
	trees  []mkvs.Tree
}

func (b *vrfTestBackend) WatchBlocks(ctx context.Context) (<-chan *consensus.Block, pubsub.ClosableSubscription, error) {
	_, sub := pubsub.NewContextSubscription(ctx)
	return b.blocks, sub, nil
}

func (b *vrfTestBackend) State() syncer.ReadSyncer {
	return b
}

func (b *vrfTestBackend) SyncGet(ctx context.Context, req *syncer.GetRequest) (*syncer.ProofResponse, error) {
	return b.trees[req.Tree.Root.Version].SyncGet(ctx, req)
}

func TestWaitVRFProofs(t *testing.T) {
	ctx := t.Context()
	backend := &vrfTestBackend{blocks: make(chan *consensus.Block, 3)}
	ctrl := Controller{Consensus: backend}
	addBlock := func(epoch beacon.EpochTime, ids ...signature.PublicKey) {
		t.Helper()
		tree := mkvs.New(nil, nil, node.RootTypeState)
		t.Cleanup(tree.Close)
		state := &beacon.VRFState{Epoch: epoch, Pi: make(map[signature.PublicKey]*signature.Proof)}
		for _, id := range ids {
			state.Pi[id] = &signature.Proof{}
		}
		require.NoError(t, beaconState.NewMutableState(tree).SetVRFState(ctx, state))
		version := uint64(len(backend.trees))
		_, root, err := tree.Commit(ctx, common.Namespace{}, version)
		require.NoError(t, err)
		backend.trees = append(backend.trees, tree)
		backend.blocks <- &consensus.Block{
			StateRoot: node.Root{Type: node.RootTypeState, Version: version, Hash: root},
		}
	}

	workers := []signature.PublicKey{{1}, {2}}
	validator := signature.PublicKey{3}
	addBlock(0, workers...)
	addBlock(1, workers[0], validator)
	addBlock(1, workers[0], validator, workers[1])
	close(backend.blocks)

	require.NoError(t, ctrl.WaitVRFProofs(ctx, 1, workers))
	require.Empty(t, backend.blocks, "neither stale proofs nor a validator's proof should count")
}

func TestWaitVRFProofsCanceled(t *testing.T) {
	ctrl := Controller{Consensus: &vrfTestBackend{}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	worker := signature.PublicKey{1}
	err := ctrl.WaitVRFProofs(ctx, 1, []signature.PublicKey{worker})
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorContains(t, err, worker.String())
}
