package mkvs

import (
	"context"

	"github.com/oasisprotocol/oasis-core/go/common"
	"github.com/oasisprotocol/oasis-core/go/common/crypto/hash"
	db "github.com/oasisprotocol/oasis-core/go/storage/mkvs/db/api"
	"github.com/oasisprotocol/oasis-core/go/storage/mkvs/node"
	"github.com/oasisprotocol/oasis-core/go/storage/mkvs/writelog"
)

// CommitOption is an option that can be specified during Commit.
type CommitOption func(o *commitOptions)

// NoPersist returns a commit option that makes the Commit only compute all the hashes but does not
// actually persist any roots in the database. All dirty data remains in memory.
func NoPersist() CommitOption {
	return func(o *commitOptions) {
		o.noPersist = true
	}
}

type commitOptions struct {
	noPersist bool
}

// Implements Tree.
func (t *tree) CommitKnown(ctx context.Context, root node.Root) (writelog.WriteLog, error) {
	writeLog, _, err := t.commitWithHooks(ctx, root.Namespace, root.Version, func(rootHash hash.Hash) error {
		if !rootHash.Equal(&root.Hash) {
			return ErrKnownRootMismatch
		}

		return nil
	})
	return writeLog, err
}

// Implements Tree.
func (t *tree) Commit(ctx context.Context, namespace common.Namespace, version uint64, options ...CommitOption) (writelog.WriteLog, hash.Hash, error) {
	return t.commitWithHooks(ctx, namespace, version, nil, options...)
}

func (t *tree) commitWithHooks(
	ctx context.Context,
	namespace common.Namespace,
	version uint64,
	beforeDbCommit func(hash.Hash) error,
	options ...CommitOption,
) (writelog.WriteLog, hash.Hash, error) {
	t.cache.Lock()
	defer t.cache.Unlock()

	if err := t.checkUsable(); err != nil {
		return nil, hash.Hash{}, err
	}

	var opts commitOptions
	for _, o := range options {
		o(&opts)
	}

	oldRoot := t.cache.getSyncRoot()
	if oldRoot.IsEmpty() {
		oldRoot.Namespace = namespace
		oldRoot.Version = version
		oldRoot.Type = t.rootType
	}

	var batch db.Batch
	var err error
	switch opts.noPersist {
	case false:
		batch, err = t.cache.db.NewBatch(oldRoot, version, false)
	case true:
		// Do not persist anything -- use a dummy batch.
		nopDb, _ := db.NewNopNodeDB()
		batch, err = nopDb.NewBatch(oldRoot, version, false)
	}
	if err != nil {
		return nil, hash.Hash{}, err
	}
	defer batch.Reset()

	rootHash, err := doCommit(ctx, t.cache, batch, t.cache.pendingRoot, nil, false)
	if err != nil {
		return nil, hash.Hash{}, err
	}

	// Perform pre-commit validation if configured.
	if beforeDbCommit != nil {
		if err := beforeDbCommit(rootHash); err != nil {
			return nil, hash.Hash{}, err
		}
	}

	// Store write log summaries.
	var log writelog.WriteLog
	var logAnns writelog.Annotations
	for _, entry := range t.pendingWriteLog {
		// Skip all entries that do not exist after all the updates and
		// did not exist before.
		if entry.value == nil && !entry.existed {
			continue
		}

		log = append(log, writelog.LogEntry{Key: entry.key, Value: entry.value})
		if entry.value == nil {
			logAnns = append(logAnns, writelog.LogEntryAnnotation{InsertedNode: nil})
		} else {
			logAnns = append(logAnns, writelog.LogEntryAnnotation{InsertedNode: entry.insertedLeaf})
		}
	}

	if opts.noPersist {
		return log, rootHash, nil
	}

	root := node.Root{
		Namespace: namespace,
		Version:   version,
		Type:      oldRoot.Type,
		Hash:      rootHash,
	}
	if err := batch.PutWriteLog(log, logAnns); err != nil {
		return nil, hash.Hash{}, err
	}

	// Store removed nodes.
	if err := batch.RemoveNodes(t.pendingRemovedNodes); err != nil {
		return nil, hash.Hash{}, err
	}

	// And finally commit to the database.
	if err := batch.Commit(root); err != nil {
		return nil, hash.Hash{}, err
	}

	t.pendingWriteLog = make(map[string]*pendingEntry)
	t.pendingRemovedNodes = nil
	t.cache.setSyncRoot(root)

	return log, rootHash, nil
}

// doCommit commits all dirty nodes and values into the underlying node
// database. This operation may cause committed nodes and values to be
// evicted from the in-memory cache.
//
// The embedded flag must be set for the leaf node of an internal node. Such
// a leaf is cached together with its internal node and must never become
// eligible for eviction on its own.
func doCommit(
	ctx context.Context,
	cache *cache,
	batch db.Batch,
	ptr *node.Pointer,
	parent *node.Pointer,
	embedded bool,
) (hash.Hash, error) {
	if ptr == nil {
		var h hash.Hash
		h.Empty()
		return h, nil
	}
	if embedded && ptr.Node == nil {
		// The leaf node is always stored together with its internal node.
		return hash.Hash{}, errLeafNodeMissing
	}
	if ptr.Clean {
		if err := batch.VisitCleanNode(ptr, parent); err != nil {
			return hash.Hash{}, err
		}
		if _, isLeaf := ptr.Node.(*node.LeafNode); isLeaf && !embedded && ptr.LRU == nil {
			// A leaf that is no longer stored on an internal node (e.g., because the internal
			// node was collapsed during removal) is not yet eligible for eviction.
			batch.OnCommit(func() {
				cache.commitNode(ptr)
			})
		}
		return ptr.Hash, nil
	}

	// Pointer is not clean, we need to perform some hash computations.

	// NOTE: Irreversible cache operations like clearing the dirty flags
	//       and updating node/value cache status must be queued via batch
	//       on-commit hooks as the database operations can fail and this
	//       must not cause the in-memory cache to be corrupted.

	switch n := ptr.Node.(type) {
	case nil:
		// Dead node.
		ptr.Hash.Empty()
	case *node.InternalNode:
		// Internal node.
		if n.Clean {
			panic("mkvs: non-clean pointer has clean node")
		}

		if err := batch.VisitDirtyNode(ptr, parent); err != nil {
			return hash.Hash{}, err
		}

		// Commit internal leaf (considered to be on the same depth as the internal node).
		if _, err := doCommit(ctx, cache, batch, n.LeafNode, ptr, true); err != nil {
			return hash.Hash{}, err
		}

		for _, subNode := range []*node.Pointer{n.Left, n.Right} {
			if _, err := doCommit(ctx, cache, batch, subNode, ptr, false); err != nil {
				return hash.Hash{}, err
			}
		}

		n.UpdateHash()

		// Store the node.
		if err := batch.PutNode(ptr); err != nil {
			return hash.Hash{}, err
		}

		batch.OnCommit(func() {
			n.Clean = true
		})
		ptr.Hash = n.Hash
	case *node.LeafNode:
		// Leaf node.
		if n.Clean {
			panic("mkvs: non-clean pointer has clean node")
		}

		if err := batch.VisitDirtyNode(ptr, parent); err != nil {
			return hash.Hash{}, err
		}

		n.UpdateHash()

		// Store the node.
		if err := batch.PutNode(ptr); err != nil {
			return hash.Hash{}, err
		}

		batch.OnCommit(func() {
			n.Clean = true
		})
		ptr.Hash = n.Hash
	}

	batch.OnCommit(func() {
		ptr.Clean = true
		if !embedded {
			// Make node eligible for eviction.
			cache.commitNode(ptr)
		}
	})

	return ptr.Hash, nil
}
