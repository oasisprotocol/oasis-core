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
		// Remove from internal node and recursively collapse the branch, if
		// needed.
		bitLength := bitDepth + n.LabelBitLength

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

		// Fetch and check the remaining children.
		var remainingLeaf node.Node
		if n.LeafNode != nil {
			// NOTE: The leaf node is always included with the internal node.
			if n.LeafNode.Node == nil {
				// Never treat an existing leaf as removed.
				return nil, changed, nil, errLeafNodeMissing
			}
			remainingLeaf = n.LeafNode.Node
		}
		remainingLeft, err := t.cache.derefNodePtr(ctx, n.Left, t.newFetcherSyncGet(key, true))
		if err != nil {
			return nil, changed, nil, err
		}
		remainingRight, err := t.cache.derefNodePtr(ctx, n.Right, t.newFetcherSyncGet(key, true))
		if err != nil {
			return nil, changed, nil, err
		}

		// If exactly one child including LeafNode remains, collapse it.
		if remainingLeaf != nil && remainingLeft == nil && remainingRight == nil {
			ndLeaf := n.LeafNode
			n.LeafNode = nil
			t.pendingRemovedNodes = append(t.pendingRemovedNodes, ptr)
			t.cache.removeNode(ptr)
			return ndLeaf, true, existing, nil
		} else if remainingLeaf == nil && (remainingLeft == nil || remainingRight == nil) {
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
					return nil, true, nil, err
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
			}

			t.pendingRemovedNodes = append(t.pendingRemovedNodes, ptr)
			t.cache.removeNode(ptr)
			return nodePtr, true, existing, nil
		}

		// Two or more children including LeafNode remain, just mark dirty bit.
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
