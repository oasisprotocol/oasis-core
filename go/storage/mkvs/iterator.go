package mkvs

import (
	"context"
	"errors"

	"github.com/oasisprotocol/oasis-core/go/common/crypto/hash"
	"github.com/oasisprotocol/oasis-core/go/storage/mkvs/node"
	"github.com/oasisprotocol/oasis-core/go/storage/mkvs/syncer"
)

// legacySeekChunkSize is the proof size up to which SyncIterate includes nodes for iterators that
// descend into subtrees whose keys all sort before the key.
var legacySeekChunkSize uint64 = 1024 * 1024

var errClosed = errors.New("iterator: use of closed iterator")

// Implements syncer.ReadSyncer.
func (t *tree) SyncIterate(ctx context.Context, request *syncer.IterateRequest) (*syncer.ProofResponse, error) {
	t.cache.Lock()
	defer t.cache.Unlock()

	if err := t.checkUsable(); err != nil {
		return nil, err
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

	// Create an iterator which generates proofs. Always anchor the proof at the
	// root as an iterator may encompass many subtrees. Make sure to propagate
	// prefetching to any upstream remote syncers.
	it := t.NewIterator(ctx,
		WithProofBuilder(pb),
		IteratorPrefetch(request.Prefetch),
	)
	defer it.Close()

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

	// Iterators predating subtree skipping still descend into subtrees whose keys all sort before
	// the key, so they request nodes that the iteration did not visit. Neither an unset position
	// nor the hash of an empty subtree identifies a node to include.
	position := request.Tree.Position
	if !position.Equal(&request.Tree.Root.Hash) && position != (hash.Hash{}) && !position.IsEmpty() &&
		!pb.HasNode(position) {
		if err := t.includeLegacySeekSubtree(ctx, pb, key, position, request.Prefetch); err != nil {
			return nil, err
		}
	}

	// Retrieve the proof for the items iterated over.
	proof, err := it.GetProof()
	if err != nil {
		return nil, err
	}

	return &syncer.ProofResponse{
		Proof: *proof,
	}, nil
}

// includeLegacySeekSubtree includes the node at the given position in the proof, followed by the
// nodes that iterators predating subtree skipping visit after it in a subtree whose keys all sort
// before the key, until the proof reaches legacySeekChunkSize or a node cannot be fetched. If the
// node cannot be located, the proof is unchanged.
//
// Such iterators request a node with a key whose bit at the branching depth of each ancestor
// selects the path to the node, so the node is located by following the key from the root. As
// they do not find any keys in such a subtree, they visit all of it, except for the left subtrees
// of nodes on the path selected by the key where the key continues to the right.
func (t *tree) includeLegacySeekSubtree(
	ctx context.Context,
	pb *syncer.ProofBuilder,
	key node.Key,
	position hash.Hash,
	prefetch uint16,
) error {
	fetcher := t.newFetcherSyncIterate(key, prefetch)
	keyBitLength, err := key.BitLength()
	if err != nil {
		return err
	}

	type pending struct {
		ptr      *node.Pointer
		bitDepth node.Depth
		// onKeyPath is true while the node is on the path selected by the key.
		onKeyPath bool
	}
	// Subtrees that remain to be visited, the next one is last.
	var stack []pending

	// Locate the node. The path from the root is only included in the proof, which is anchored at
	// the root, once the node has been located. Copy the internal nodes on the path, as fetching a
	// descendant can evict them from the cache, which clears their child pointers.
	var ancestors []node.InternalNode
	var (
		ptr      = t.cache.pendingRoot
		bitDepth node.Depth
		path     node.Key
		// skipped is true once all keys in the current subtree sort before the key.
		skipped bool
	)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if ptr == nil {
			return nil
		}
		if ptr.Hash.Equal(&position) {
			break
		}

		nd, err := t.cache.derefNodePtr(ctx, ptr, fetcher)
		if err != nil {
			return err
		}
		n, ok := nd.(*node.InternalNode)
		if !ok {
			return nil
		}
		ancestors = append(ancestors, *n)

		newBitDepth := bitDepth + n.LabelBitLength
		if !skipped {
			if path, err = path.Merge(bitDepth, n.Label, n.LabelBitLength); err != nil {
				return err
			}
			cpLength, err := key.CommonPrefixLen(keyBitLength, path, newBitDepth)
			if err != nil {
				return err
			}
			skipped = cpLength < min(keyBitLength, newBitDepth) && key.MustGetBit(cpLength)
		}

		switch {
		case n.LeafNode != nil && n.LeafNode.Hash.Equal(&position):
			if skipped {
				stack = append(stack, pending{n.Right, newBitDepth, false}, pending{n.Left, newBitDepth, false})
			}
			ptr = n.LeafNode
		case keyBitLength <= newBitDepth:
			return nil
		case key.MustGetBit(newBitDepth):
			ptr = n.Right
		default:
			if skipped {
				stack = append(stack, pending{n.Right, newBitDepth, false})
			}
			ptr = n.Left
		}
		bitDepth = newBitDepth
	}
	stack = append(stack, pending{ptr, bitDepth, true})

	// Visit the subtrees in the same order as such iterators.
	for len(stack) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Always include the requested node so that the caller makes progress.
		if pb.HasNode(position) && pb.Size() >= legacySeekChunkSize {
			break
		}

		p := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		nd, err := t.cache.derefNodePtr(ctx, p.ptr, fetcher)
		if err != nil {
			if pb.HasNode(position) {
				// Nodes after the requested one only save round trips, so return the proof as is
				// instead. Fetching them from a remote syncer can fail as it is not their key that
				// is used, and the caller requests them itself if needed.
				break
			}
			return err
		}
		// The requested node is visited first, at which point the path to it is included.
		for i := range ancestors {
			pb.Include(&ancestors[i])
		}
		ancestors = nil
		pb.Include(nd)

		n, ok := nd.(*node.InternalNode)
		if !ok {
			continue
		}
		if n.LeafNode != nil {
			pb.Include(n.LeafNode.Node)
		}

		newBitDepth := p.bitDepth + n.LabelBitLength
		switch {
		case !p.onKeyPath || keyBitLength <= newBitDepth:
			stack = append(stack, pending{n.Right, newBitDepth, false}, pending{n.Left, newBitDepth, false})
		case key.MustGetBit(newBitDepth):
			stack = append(stack, pending{n.Right, newBitDepth, true})
		default:
			stack = append(stack, pending{n.Right, newBitDepth, false}, pending{n.Left, newBitDepth, true})
		}
	}
	return nil
}

func (t *tree) newFetcherSyncIterate(key node.Key, prefetch uint16) readSyncFetcher {
	return func(ctx context.Context, ptr *node.Pointer, rs syncer.ReadSyncer) (*syncer.Proof, error) {
		rsp, err := rs.SyncIterate(ctx, &syncer.IterateRequest{
			Tree: syncer.TreeID{
				Root:     t.cache.syncRoot,
				Position: ptr.Hash,
			},
			Key:          key,
			Prefetch:     prefetch,
			ProofVersion: syncProofsVersion,
		})
		if err != nil {
			return nil, err
		}
		return &rsp.Proof, nil
	}
}

// Iterator is a tree iterator.
//
// Iterators are not safe for concurrent use.
type Iterator interface {
	// Valid checks whether the iterator points to a valid item.
	Valid() bool
	// Err returns an error in case iteration failed due to an error.
	Err() error
	// Rewind moves the iterator to the first key in the tree.
	Rewind()
	// Seek moves the iterator either at the given key or at the next larger
	// key.
	Seek(node.Key)
	// Next advances the iterator to the next key.
	Next()
	// Key returns the key under the iterator.
	Key() node.Key
	// Value returns the value under the iterator.
	Value() []byte
	// GetProof builds a proof for all items iterated over by the iterator.
	//
	// In case iteration failed, the iteration error is returned instead.
	//
	// You must initialize the iterator with a WithProof option, otherwise
	// calling this method will panic.
	GetProof() (*syncer.Proof, error)
	// GetProofBuilder returns the proof builder associated with this iterator.
	GetProofBuilder() *syncer.ProofBuilder
	// Close releases resources associated with the iterator.
	//
	// Not calling this method leads to memory leaks.
	Close()
}

type visitState uint8

const (
	visitBefore visitState = iota
	visitAt
	visitAtLeft
	visitAfter
)

type pathAtom struct {
	path     node.Key
	ptr      *node.Pointer
	bitDepth node.Depth
	state    visitState
}

type treeIterator struct {
	ctx      context.Context
	tree     *tree
	prefetch uint16
	err      error
	pos      []pathAtom
	key      node.Key
	value    []byte

	proofBuilder *syncer.ProofBuilder
}

// IteratorOption is a configuration option for a tree iterator.
type IteratorOption func(it Iterator)

// IteratorPrefetch sets the number of next elements to prefetch.
//
// If no prefetch is specified, no prefetching will be done.
func IteratorPrefetch(prefetch uint16) IteratorOption {
	return func(it Iterator) {
		it.(*treeIterator).prefetch = prefetch
	}
}

// WithProofBuilder configures the iterator for generating proofs of all
// visited nodes with the given proof builder.
func WithProofBuilder(pb *syncer.ProofBuilder) IteratorOption {
	return func(it Iterator) {
		it.(*treeIterator).proofBuilder = pb
	}
}

func newTreeIterator(ctx context.Context, tree *tree, options ...IteratorOption) Iterator {
	it := &treeIterator{
		ctx:  ctx,
		tree: tree,
	}

	for _, v := range options {
		v(it)
	}
	return it
}

func (it *treeIterator) Valid() bool {
	return it.key != nil
}

func (it *treeIterator) Err() error {
	return it.err
}

func (it *treeIterator) Rewind() {
	it.Seek(node.Key{})
}

func (it *treeIterator) reset() {
	it.pos = nil
	it.key = nil
	it.value = nil
}

func (it *treeIterator) setError(err error) {
	it.err = err
	it.reset()
}

func (it *treeIterator) Seek(key node.Key) {
	if it.err != nil {
		return
	}
	if err := it.tree.checkUsable(); err != nil {
		it.setError(err)
		return
	}

	it.reset()
	err := it.doNext(it.tree.cache.pendingRoot, 0, node.Key{}, key, visitBefore)
	if err != nil {
		// Make sure to invalidate the iterator on error.
		it.setError(err)
	}
}

func (it *treeIterator) Next() {
	if it.err != nil {
		return
	}
	if err := it.tree.checkUsable(); err != nil {
		it.setError(err)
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

func (it *treeIterator) doNext(ptr *node.Pointer, bitDepth node.Depth, path, key node.Key, state visitState) error { // nolint: gocyclo
	if err := it.ctx.Err(); err != nil {
		return err
	}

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

		keyBitLength, err := key.BitLength()
		if err != nil {
			return err
		}

		// Check if the key diverges from the current path. In this case all keys in this subtree are
		// smaller than the key, so the subtree can be skipped.
		cpLength, err := key.CommonPrefixLen(keyBitLength, newPath, newBitDepth)
		if err != nil {
			return err
		}
		if cpLength < min(keyBitLength, newBitDepth) && key.MustGetBit(cpLength) {
			return nil
		}
		if cpLength < newBitDepth {
			// Otherwise, if the key does not follow the whole path, all keys in this subtree are
			// larger than the key, so we need to take the first value. Continue with the path as the
			// key, which all keys in this subtree are at least as large as. This makes the key select
			// the path to any node that needs to be fetched, so that the remote syncer includes the
			// node even when the tree above it has local modifications.
			key, _ = newPath.MustSplit(newBitDepth, newBitDepth)
			if keyBitLength, err = key.BitLength(); err != nil {
				return err
			}
		}
		keyNotLonger := keyBitLength <= newBitDepth

		switch state {
		case visitBefore:
			if keyNotLonger {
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

			if !key.MustGetBit(newBitDepth) {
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

func (it *treeIterator) Key() node.Key {
	return it.key
}

func (it *treeIterator) Value() []byte {
	return it.value
}

func (it *treeIterator) GetProof() (*syncer.Proof, error) {
	if it.proofBuilder == nil {
		panic("iterator: called GetProof on an iterator without WithProof option")
	}
	if it.err != nil {
		// The proof would not cover all items that should have been iterated over.
		return nil, it.err
	}
	return it.proofBuilder.Build(it.ctx)
}

func (it *treeIterator) GetProofBuilder() *syncer.ProofBuilder {
	return it.proofBuilder
}

func (it *treeIterator) Close() {
	it.reset()
	it.ctx = nil
	it.tree = nil
	it.err = errClosed
}
