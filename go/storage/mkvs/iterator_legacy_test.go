package mkvs

import (
	"context"

	"github.com/oasisprotocol/oasis-core/go/storage/mkvs/node"
	"github.com/oasisprotocol/oasis-core/go/storage/mkvs/syncer"
)

// legacyIterator is a copy of the tree iterator before it started skipping subtrees whose keys all
// sort before the seek key. Such iterators still descend into these subtrees, so hosts must
// continue to serve the nodes they need, and hosts using them must serve current iterators.
type legacyIterator struct {
	ctx      context.Context
	tree     *tree
	prefetch uint16
	err      error
	pos      []pathAtom
	key      node.Key
	value    []byte

	proofBuilder *syncer.ProofBuilder
}

func newLegacyIterator(ctx context.Context, tree *tree, prefetch uint16) *legacyIterator {
	return &legacyIterator{
		ctx:      ctx,
		tree:     tree,
		prefetch: prefetch,
	}
}

// legacyHost is a read syncer that serves SyncIterate like hosts using legacy iterators.
type legacyHost struct {
	syncer.ReadSyncer

	tree *tree
}

// SyncIterate is a copy of tree.SyncIterate before iterators started skipping subtrees.
func (h *legacyHost) SyncIterate(ctx context.Context, request *syncer.IterateRequest) (*syncer.ProofResponse, error) {
	t := h.tree
	t.cache.Lock()
	defer t.cache.Unlock()

	if t.cache.isClosed() {
		return nil, ErrClosed
	}
	if !request.Tree.Root.Equal(&t.cache.syncRoot) {
		return nil, syncer.ErrInvalidRoot
	}
	if !t.cache.pendingRoot.IsClean() {
		return nil, syncer.ErrDirtyRoot
	}
	pb, err := syncer.NewProofBuilderForVersion(request.Tree.Root.Hash, request.Tree.Root.Hash, request.ProofVersion)
	if err != nil {
		return nil, err
	}

	it := newLegacyIterator(ctx, t, request.Prefetch)
	it.proofBuilder = pb

	key := node.Key(request.Key)
	if err := key.Validate(); err != nil {
		return nil, err
	}

	it.Seek(key)
	if it.Err() != nil {
		return nil, it.Err()
	}
	for i := 0; it.Valid() && i < int(request.Prefetch); i++ {
		it.Next()
	}
	if it.Err() != nil {
		return nil, it.Err()
	}

	proof, err := pb.Build(ctx)
	if err != nil {
		return nil, err
	}
	return &syncer.ProofResponse{
		Proof: *proof,
	}, nil
}

func (it *legacyIterator) Valid() bool {
	return it.key != nil
}

func (it *legacyIterator) Err() error {
	return it.err
}

func (it *legacyIterator) Key() node.Key {
	return it.key
}

func (it *legacyIterator) Value() []byte {
	return it.value
}

func (it *legacyIterator) reset() {
	it.pos = nil
	it.key = nil
	it.value = nil
}

func (it *legacyIterator) setError(err error) {
	it.err = err
	it.reset()
}

func (it *legacyIterator) Seek(key node.Key) {
	if it.err != nil {
		return
	}

	it.reset()
	err := it.doNext(it.tree.cache.pendingRoot, 0, node.Key{}, key, visitBefore)
	if err != nil {
		// Make sure to invalidate the iterator on error.
		it.setError(err)
	}
}

func (it *legacyIterator) Next() {
	if it.err != nil {
		return
	}

	for len(it.pos) > 0 {
		// Start where we left off.
		atom := it.pos[0]
		remainder := it.pos[1:]

		// Remember where the path from root to target node ends (will end).
		it.tree.cache.markPosition()
		for _, a := range remainder {
			it.tree.cache.useNode(a.ptr)
		}

		// Try to proceed with the current node. If we don't succeed, proceed to the
		// next node.
		key := it.key
		it.reset()
		err := it.doNext(atom.ptr, atom.bitDepth, atom.path, key, atom.state)
		if err != nil {
			it.setError(err)
			return
		}
		if it.key != nil {
			// Key has been found.
			it.pos = append(it.pos, remainder...)
			return
		}

		it.key = key
		it.pos = remainder
	}

	// We have reached the end of the tree, make sure everything is reset.
	it.key = nil
	it.value = nil
}

func (it *legacyIterator) doNext(ptr *node.Pointer, bitDepth node.Depth, path, key node.Key, state visitState) error { // nolint: gocyclo
	// Dereference the node, possibly making a remote request.
	nd, err := it.tree.cache.derefNodePtr(it.ctx, ptr, it.tree.newFetcherSyncIterate(key, it.prefetch))
	if err != nil {
		return err
	}

	// Include nodes in proof if we have a proof builder.
	if pb := it.proofBuilder; pb != nil && ptr != nil {
		pb.Include(nd)
	}

	switch n := nd.(type) {
	case nil:
		return nil
	case *node.InternalNode:
		newBitDepth := bitDepth + n.LabelBitLength
		newPath, err := path.Merge(bitDepth, n.Label, n.LabelBitLength)
		if err != nil {
			return err
		}

		tryNext := func(next *node.Pointer, nextKey node.Key, parentState visitState) (bool, error) {
			if err := it.doNext(next, newBitDepth, newPath, nextKey, visitBefore); err != nil {
				return false, err
			}
			if it.key != nil { // Key has been found.
				it.pos = append(it.pos, pathAtom{state: parentState, ptr: ptr, bitDepth: bitDepth, path: path})
				return true, nil
			}
			return false, nil
		}

		advanceKeyToRight := func(k node.Key) (node.Key, error) {
			keyBitLength, err := k.BitLength()
			if err != nil {
				return nil, err
			}
			k, _ = k.MustSplit(newBitDepth, keyBitLength)
			return k.AppendBit(newBitDepth, true)
		}

		// Check if the key is longer than the current path but lexicographically smaller. In this
		// case everything in this subtree will be larger so we need to take the first value.
		keyBitLength, err := key.BitLength()
		if err != nil {
			return err
		}

		takeFirst := newBitDepth > 0 && keyBitLength >= newBitDepth && key.Compare(newPath) < 0
		keyNotLonger := keyBitLength <= newBitDepth

		switch state {
		case visitBefore:
			if keyNotLonger || takeFirst {
				// Try leaf first, since it is lexicographically smallest.
				if ok, err := tryNext(n.LeafNode, key, visitAt); ok || err != nil {
					return err
				}
			}
			fallthrough
		case visitAt:
			if keyNotLonger {
				key, err = key.AppendBit(newBitDepth, false)
				if err != nil {
					return err
				}
			}

			if !key.MustGetBit(newBitDepth) || takeFirst {
				if ok, err := tryNext(n.Left, key, visitAtLeft); ok || err != nil {
					return err
				}
				key, err = advanceKeyToRight(key)
				if err != nil {
					return err
				}
			}

			if ok, err := tryNext(n.Right, key, visitAfter); ok || err != nil {
				return err
			}
		case visitAtLeft:
			key, err = advanceKeyToRight(key)
			if err != nil {
				return err
			}
			if ok, err := tryNext(n.Right, key, visitAfter); ok || err != nil {
				return err
			}
		}
	case *node.LeafNode:
		if n.Key.Compare(key) >= 0 {
			it.key = n.Key
			it.value = n.Value
		}
	}

	return nil
}
