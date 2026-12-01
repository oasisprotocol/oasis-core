package mkvs

import (
	"bytes"
	"context"
	"fmt"

	"github.com/oasisprotocol/oasis-core/go/storage/mkvs/node"
)

// Implements Tree.
func (t *tree) Insert(ctx context.Context, key, value []byte) error {
	if value == nil {
		value = []byte{}
	}

	t.cache.Lock()
	defer t.cache.Unlock()

	if err := t.checkUsable(); err != nil {
		return err
	}

	// Remember where the path from root to target node ends (will end).
	t.cache.markPosition()
	defer t.cache.unpinNodes()

	var result insertResult
	result, err := t.doInsert(ctx, t.cache.pendingRoot, 0, key, value)
	if err != nil {
		return err
	}

	// Update the pending write log.
	if !t.withoutWriteLog {
		entry := t.pendingWriteLog[node.ToMapKey(key)]
		if entry == nil {
			t.pendingWriteLog[node.ToMapKey(key)] = &pendingEntry{
				key:          key,
				value:        value,
				existed:      result.existed,
				insertedLeaf: result.insertedLeaf,
			}
		} else {
			entry.value = value
			entry.insertedLeaf = result.insertedLeaf
		}
	}

	t.cache.setPendingRoot(result.newRoot)
	return nil
}

type insertResult struct {
	newRoot      *node.Pointer
	insertedLeaf *node.Pointer
	existed      bool
}

func (t *tree) doInsert( // nolint: gocyclo
	ctx context.Context,
	ptr *node.Pointer,
	bitDepth node.Depth,
	key node.Key,
	val []byte,
) (insertResult, error) {
	if ctx.Err() != nil {
		return insertResult{}, ctx.Err()
	}

	// Dereference the node, possibly making a remote request.
	nd, err := t.cache.derefNodePtr(ctx, ptr, t.newFetcherSyncGet(key, false))
	if err != nil {
		return insertResult{}, err
	}

	keyBitLength, err := key.BitLength()
	if err != nil {
		return insertResult{}, err
	}
	_, keyRemainder := key.MustSplit(bitDepth, keyBitLength)

	switch n := nd.(type) {
	case nil:
		// Insert into nil node, create a new leaf node.
		newLeaf := t.cache.newLeafNode(key, val)
		result := insertResult{
			newRoot:      newLeaf,
			insertedLeaf: newLeaf,
			existed:      false,
		}
		return result, nil
	case *node.InternalNode:
		// Keep the node resident while it is being updated.
		t.cache.pinNode(ptr)

		cpLength, err := n.Label.CommonPrefixLen(n.LabelBitLength, keyRemainder, keyBitLength-bitDepth)
		if err != nil {
			return insertResult{}, err
		}
		var result insertResult

		if cpLength == n.LabelBitLength {
			bitLength := bitDepth + n.LabelBitLength

			// The current part of key matched the node's Label. Do recursion.
			if keyBitLength == bitLength {
				// Key to insert ends exactly at this node. Add it to the
				// existing internal node as LeafNode.
				result, err = t.doInsert(ctx, n.LeafNode, bitLength, key, val)
			} else if key.MustGetBit(bitLength) {
				// Insert recursively based on the bit value.
				result, err = t.doInsert(ctx, n.Right, bitLength, key, val)
			} else {
				result, err = t.doInsert(ctx, n.Left, bitLength, key, val)
			}

			if err != nil {
				return insertResult{}, err
			}

			if keyBitLength == bitLength {
				n.LeafNode = result.newRoot
			} else if key.MustGetBit(bitLength) {
				n.Right = result.newRoot
			} else {
				n.Left = result.newRoot
			}

			if !n.LeafNode.IsClean() || !n.Left.IsClean() || !n.Right.IsClean() {
				if n.Clean {
					// Node was clean so old node is eligible for removal.
					t.pendingRemovedNodes = append(t.pendingRemovedNodes, ptr.ExtractUnchecked())
				}

				n.Clean = false
				ptr.SetDirty()
				// No longer eligible for eviction as it is dirty.
				t.cache.rollbackNode(ptr)
			}

			result.newRoot = ptr
			return result, nil
		}

		// Key mismatches the label at position cpLength. Split the edge and
		// insert new leaf.
		labelPrefix, labelSuffix := n.Label.MustSplit(cpLength, n.LabelBitLength)
		n.Label = labelSuffix
		n.LabelBitLength = n.LabelBitLength - cpLength

		if n.Clean {
			// Node was clean so old node is eligible for removal.
			t.pendingRemovedNodes = append(t.pendingRemovedNodes, ptr.ExtractUnchecked())
		}

		n.Clean = false
		ptr.SetDirty()
		// No longer eligible for eviction as it is dirty.
		t.cache.rollbackNode(ptr)

		newLeaf := t.cache.newLeafNode(key, val)
		var leafNode, left, right *node.Pointer

		if keyBitLength-bitDepth == cpLength {
			// The key is a prefix of existing path.
			leafNode = newLeaf
			if labelSuffix.MustGetBit(0) {
				left = nil
				right = ptr
			} else {
				left = ptr
				right = nil
			}
		} else if keyRemainder.MustGetBit(cpLength) {
			left = ptr
			right = newLeaf
		} else {
			left = newLeaf
			right = ptr
		}
		return insertResult{
			newRoot:      t.cache.newInternalNode(labelPrefix, cpLength, leafNode, left, right),
			insertedLeaf: newLeaf,
			existed:      false,
		}, nil
	case *node.LeafNode:
		// If the key matches, we can just update the value.
		if n.Key.Equal(key) {
			if bytes.Equal(n.Value, val) {
				return insertResult{
					newRoot:      ptr,
					insertedLeaf: ptr,
					existed:      true,
				}, nil
			}

			if n.Clean {
				// Node is dirty so old node is eligible for removal.
				t.pendingRemovedNodes = append(t.pendingRemovedNodes, ptr.ExtractUnchecked())
			}

			n.Value = val
			n.Clean = false
			ptr.SetDirty()
			// No longer eligible for eviction as it is dirty.
			t.cache.rollbackNode(ptr)
			return insertResult{
				newRoot:      ptr,
				insertedLeaf: ptr,
				existed:      true,
			}, nil
		}

		nodeKeyBitLength, err := n.Key.BitLength()
		if err != nil {
			return insertResult{}, err
		}

		var result insertResult
		_, leafKeyRemainder := n.Key.MustSplit(bitDepth, nodeKeyBitLength)
		cpLength, err := leafKeyRemainder.CommonPrefixLen(nodeKeyBitLength-bitDepth, keyRemainder, keyBitLength-bitDepth)
		if err != nil {
			return insertResult{}, err
		}

		// Key mismatches the label at position cpLength. Split the edge.
		leafKeyBitLength, err := leafKeyRemainder.BitLength()
		if err != nil {
			return insertResult{}, err
		}
		labelPrefix, _ := leafKeyRemainder.MustSplit(cpLength, leafKeyBitLength)
		newLeaf := t.cache.newLeafNode(key, val)
		result.insertedLeaf = newLeaf
		var leafNode, left, right *node.Pointer

		if keyBitLength-bitDepth == cpLength {
			// Inserted key is a prefix of the label.
			leafNode = newLeaf
			if leafKeyRemainder.MustGetBit(cpLength) {
				left = nil
				right = ptr
			} else {
				left = ptr
				right = nil
			}
		} else if nodeKeyBitLength-bitDepth == cpLength {
			// Label is a prefix of the inserted key.
			leafNode = ptr
			// The leaf is now cached together with the new internal node, so it must no longer be
			// eligible for eviction on its own.
			t.cache.rollbackNode(ptr)
			if keyRemainder.MustGetBit(cpLength) {
				left = nil
				right = newLeaf
			} else {
				left = newLeaf
				right = nil
			}
		} else if keyRemainder.MustGetBit(cpLength) {
			left = ptr
			right = newLeaf
		} else {
			left = newLeaf
			right = ptr
		}

		result.newRoot = t.cache.newInternalNode(labelPrefix, cpLength, leafNode, left, right)
		return result, nil
	default:
		panic(fmt.Sprintf("mkvs: unknown node type: %+v", n))
	}
}
