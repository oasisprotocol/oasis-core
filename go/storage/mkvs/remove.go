package mkvs

import (
	"context"
	"fmt"

	"github.com/oasisprotocol/oasis-core/go/storage/mkvs/node"
)

// Implements Tree.
func (t *tree) RemoveExisting(ctx context.Context, key []byte) ([]byte, error) {
	t.cache.Lock()
	defer t.cache.Unlock()

	if err := t.checkUsable(); err != nil {
		return nil, err
	}

	// If the key has already been removed locally, don't try to remove it again.
	var entry *pendingEntry
	if !t.withoutWriteLog {
		if entry = t.pendingWriteLog[node.ToMapKey(key)]; entry != nil && entry.value == nil {
			return nil, nil
		}
	}

	// Remember where the path from root to target node ends (will end).
	t.cache.markPosition()
	defer t.cache.unpinNodes()

	newRoot, changed, existing, err := t.doRemove(ctx, t.cache.pendingRoot, 0, key)
	if err != nil {
		if changed {
			// The removal failed after it has already modified the in-memory tree.
			t.inconsistent = fmt.Errorf("%w: %w", ErrInconsistent, err)
			return nil, t.inconsistent
		}
		return nil, err
	}

	// Update the pending write log.
	if !t.withoutWriteLog {
		if entry == nil {
			t.pendingWriteLog[node.ToMapKey(key)] = &pendingEntry{key, nil, changed, nil}
		} else {
			entry.value = nil
			entry.insertedLeaf = nil
		}
	}

	t.cache.setPendingRoot(newRoot)
	return existing, nil
}

// Implements Tree.
func (t *tree) Remove(ctx context.Context, key []byte) error {
	_, err := t.RemoveExisting(ctx, key)
	return err
}

// hasNode returns true iff the pointer refers to an existing node, without fetching it.
//
// This must be consistent with derefNodePtr, which returns no node for all other pointers.
func hasNode(ptr *node.Pointer) bool {
	if ptr == nil {
		return false
	}
	if ptr.Node != nil {
		return true
	}
	return ptr.Clean && !ptr.Hash.IsEmpty()
}

// countNodes returns the number of pointers that refer to existing nodes.
func countNodes(ptrs ...*node.Pointer) int {
	var count int
	for _, ptr := range ptrs {
		if hasNode(ptr) {
			count++
		}
	}
	return count
}

// doRemove removes the key from the subtree rooted at ptr.
//
// On error, the returned changed flag indicates whether the in-memory tree has already been
// modified before the error occurred.
func (t *tree) doRemove(
	ctx context.Context,
	ptr *node.Pointer,
	bitDepth node.Depth,
	key node.Key,
) (*node.Pointer, bool, []byte, error) {
	if ctx.Err() != nil {
		return nil, false, nil, ctx.Err()
	}

	// Dereference the node, possibly making a remote request.
	nd, err := t.cache.derefNodePtr(ctx, ptr, t.newFetcherSyncGet(key, true))
	if err != nil {
		return nil, false, nil, err
	}

	keyBitLength, err := key.BitLength()
	if err != nil {
		return nil, false, nil, err
	}

	switch n := nd.(type) {
	case nil:
		// Remove from nil node.
		return nil, false, nil, nil
	case *node.InternalNode:
		// Keep the node resident while it is being updated.
		t.cache.pinNode(ptr)

		// Remove from internal node and recursively collapse the branch, if
		// needed.
		bitLength := bitDepth + n.LabelBitLength

		// A key that does not continue with the label of a node with local modifications is not
		// stored in this subtree, and a remote syncer may not be able to locate its children with the
		// key (see doGet).
		if !n.Clean {
			follows, err := key.HasPrefixAt(keyBitLength, bitDepth, n.Label, n.LabelBitLength)
			if err != nil {
				return nil, false, nil, err
			}
			if !follows {
				return ptr, false, nil, nil
			}
		}

		var child **node.Pointer
		switch {
		case keyBitLength < bitLength:
			// Lookup key is too short for the current n.Label, so it doesn't exist.
			return ptr, false, nil, nil
		case keyBitLength == bitLength:
			child = &n.LeafNode
		case key.MustGetBit(bitLength):
			child = &n.Right
		default:
			child = &n.Left
		}
		newChild, changed, existing, err := t.doRemove(ctx, *child, bitLength, key)
		if err != nil {
			// Keep the existing child as replacing it would unlink a live subtree.
			return nil, changed, nil, err
		}
		*child = newChild

		// NOTE: The leaf node is always included with the internal node.
		if n.LeafNode != nil && n.LeafNode.Node == nil {
			// Never treat an existing leaf as removed.
			return nil, changed, nil, errLeafNodeMissing
		}

		// The branch can only collapse when the removal emptied a child and at most one child
		// remains, so avoid fetching the remaining children otherwise.

		if !changed || hasNode(newChild) || countNodes(n.LeafNode, n.Left, n.Right) > 1 {
			if changed {
				if n.Clean {
					// Node was clean so old node is eligible for removal.
					t.pendingRemovedNodes = append(t.pendingRemovedNodes, ptr.ExtractUnchecked())
				}

				n.Clean = false
				ptr.SetDirty()
				// No longer eligible for eviction as it is dirty.
				t.cache.rollbackNode(ptr)
			}

			return ptr, changed, existing, nil
		}

		newPtr, err := t.collapseBranch(ctx, ptr, n, key)
		if err != nil {
			return nil, true, nil, err
		}
		return newPtr, true, existing, nil
	case *node.LeafNode:
		// Remove from leaf node.
		if n.Key.Equal(key) {
			t.pendingRemovedNodes = append(t.pendingRemovedNodes, ptr)
			t.cache.removeNode(ptr)
			return nil, true, n.Value, nil
		}

		return ptr, false, nil, nil
	default:
		panic(fmt.Sprintf("mkvs: unknown node type: %+v", n))
	}
}

// collapseBranch replaces the internal node at ptr, from which a removal of the key has emptied a
// child, with its only remaining child, if any, and returns the pointer to the node that takes its
// place.
//
// As the removal has already modified the in-memory tree, it remains modified on error.
func (t *tree) collapseBranch(
	ctx context.Context,
	ptr *node.Pointer,
	n *node.InternalNode,
	key node.Key,
) (*node.Pointer, error) {
	// Fetch the remaining child, if any.
	var remainingLeaf, remainingLeft, remainingRight node.Node
	var err error
	if n.LeafNode != nil {
		remainingLeaf = n.LeafNode.Node
	}
	if hasNode(n.Left) {
		remainingLeft, err = t.cache.derefNodePtr(ctx, n.Left, t.newFetcherSyncGet(key, true))
		if err != nil {
			return nil, err
		}
	}
	if hasNode(n.Right) {
		remainingRight, err = t.cache.derefNodePtr(ctx, n.Right, t.newFetcherSyncGet(key, true))
		if err != nil {
			return nil, err
		}
	}

	// Collapse the remaining child, if any, into this node's position.
	if remainingLeaf != nil {
		ndLeaf := n.LeafNode
		n.LeafNode = nil
		t.pendingRemovedNodes = append(t.pendingRemovedNodes, ptr)
		t.cache.removeNode(ptr)
		return ndLeaf, nil
	}

	var nodePtr *node.Pointer
	var ndChild node.Node
	if remainingLeft != nil {
		nodePtr = n.Left
		n.Left = nil
		ndChild = remainingLeft
	} else {
		nodePtr = n.Right
		n.Right = nil
		ndChild = remainingRight
	}

	// If child is an internal node, also fix the label.
	switch inode := ndChild.(type) {
	case *node.InternalNode:
		inode.Label, err = n.Label.Merge(n.LabelBitLength, inode.Label, inode.LabelBitLength)
		if err != nil {
			// The child has already been detached from this node.
			return nil, err
		}
		inode.LabelBitLength += n.LabelBitLength
		if inode.Clean {
			// Node was clean so old node is eligible for removal.
			t.pendingRemovedNodes = append(t.pendingRemovedNodes, nodePtr.ExtractUnchecked())
		}
		inode.Clean = false
		nodePtr.SetDirty()
		// No longer eligible for eviction as it is dirty.
		t.cache.rollbackNode(nodePtr)
	case *node.LeafNode:
		// The leaf moves closer to the root, where a remote syncer cannot locate it in the synced
		// tree, so it must not be evicted until it is committed.
		t.cache.rollbackNode(nodePtr)
	}

	t.pendingRemovedNodes = append(t.pendingRemovedNodes, ptr)
	t.cache.removeNode(ptr)
	return nodePtr, nil
}
