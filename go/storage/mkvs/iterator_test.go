package mkvs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/rand"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/oasisprotocol/oasis-core/go/common/crypto/hash"
	db "github.com/oasisprotocol/oasis-core/go/storage/mkvs/db/api"
	pathBadgerDb "github.com/oasisprotocol/oasis-core/go/storage/mkvs/db/pathbadger"
	"github.com/oasisprotocol/oasis-core/go/storage/mkvs/node"
	"github.com/oasisprotocol/oasis-core/go/storage/mkvs/syncer"
	"github.com/oasisprotocol/oasis-core/go/storage/mkvs/writelog"
)

func TestIterator(t *testing.T) {
	ctx := context.Background()
	tree := New(nil, nil, 0)
	defer tree.Close()

	// Test with an empty tree.
	it := tree.NewIterator(ctx)
	defer it.Close()

	it.Rewind()
	require.False(t, it.Valid(), "iterator should be invalid on an empty tree")

	// Test with one item.
	err := tree.Insert(ctx, []byte("key"), []byte("first"))
	require.NoError(t, err, "Insert")

	it.Rewind()
	require.True(t, it.Valid(), "iterator should valid on a non-empty tree")

	// Insert some items.
	items := writelog.WriteLog{
		writelog.LogEntry{Key: []byte("key"), Value: []byte("first")},
		writelog.LogEntry{Key: []byte("key 1"), Value: []byte("one")},
		writelog.LogEntry{Key: []byte("key 2"), Value: []byte("two")},
		writelog.LogEntry{Key: []byte("key 5"), Value: []byte("five")},
		writelog.LogEntry{Key: []byte("key 8"), Value: []byte("eight")},
		writelog.LogEntry{Key: []byte("key 9"), Value: []byte("nine")},
	}

	tests := []testCase{
		{seek: node.Key("k"), pos: 0},
		{seek: node.Key("key 1"), pos: 1},
		{seek: node.Key("key 3"), pos: 3},
		{seek: node.Key("key 4"), pos: 3},
		{seek: node.Key("key 5"), pos: 3},
		{seek: node.Key("key 6"), pos: 4},
		{seek: node.Key("key 7"), pos: 4},
		{seek: node.Key("key 8"), pos: 4},
		{seek: node.Key("key 9"), pos: 5},
		{seek: node.Key("key A"), pos: -1},
	}

	err = tree.ApplyWriteLog(ctx, writelog.NewStaticIterator(items))
	require.NoError(t, err, "ApplyWriteLog")

	t.Run("Direct", func(t *testing.T) {
		dit := tree.NewIterator(ctx)
		defer dit.Close()
		testIterator(t, items, dit, tests)
	})

	var root node.Root
	_, rootHash, err := tree.Commit(ctx, root.Namespace, root.Version)
	require.NoError(t, err, "Commit")
	root.Hash = rootHash

	stats := syncer.NewStatsCollector(tree)
	remote := NewWithRoot(stats, nil, root)
	defer remote.Close()

	t.Run("Remote", func(t *testing.T) {
		rit := remote.NewIterator(ctx)
		defer rit.Close()

		testIterator(t, items, rit, tests)

		require.EqualValues(t, 0, stats.SyncGetCount, "SyncGetCount")
		require.EqualValues(t, 0, stats.SyncGetPrefixesCount, "SyncGetPrefixesCount")
		require.EqualValues(t, 6, stats.SyncIterateCount, "SyncIterateCount")
	})

	stats = syncer.NewStatsCollector(tree)
	remote = NewWithRoot(stats, nil, root)
	defer remote.Close()

	t.Run("RemoteWithPrefetch10", func(t *testing.T) {
		rpit := remote.NewIterator(ctx, IteratorPrefetch(10))
		defer rpit.Close()

		testIterator(t, items, rpit, tests)

		require.EqualValues(t, 0, stats.SyncGetCount, "SyncGetCount")
		require.EqualValues(t, 0, stats.SyncGetPrefixesCount, "SyncGetPrefixesCount")
		require.EqualValues(t, 1, stats.SyncIterateCount, "SyncIterateCount")
	})

	stats = syncer.NewStatsCollector(tree)
	remote = NewWithRoot(stats, nil, root)
	defer remote.Close()

	t.Run("RemoteWithPrefetch3", func(t *testing.T) {
		rpit := remote.NewIterator(ctx, IteratorPrefetch(3))
		defer rpit.Close()

		testIterator(t, items, rpit, tests)

		require.EqualValues(t, 0, stats.SyncGetCount, "SyncGetCount")
		require.EqualValues(t, 0, stats.SyncGetPrefixesCount, "SyncGetPrefixesCount")
		require.EqualValues(t, 2, stats.SyncIterateCount, "SyncIterateCount")
	})

	statsIntermediate := syncer.NewStatsCollector(tree)
	intermediate := NewWithRoot(statsIntermediate, nil, root)
	defer intermediate.Close()

	stats = syncer.NewStatsCollector(intermediate)
	remote = NewWithRoot(stats, nil, root)
	defer remote.Close()

	t.Run("RemoteIntermediateWithPrefetch10", func(t *testing.T) {
		rpit := remote.NewIterator(ctx, IteratorPrefetch(10))
		defer rpit.Close()

		testIterator(t, items, rpit, tests)

		require.EqualValues(t, 0, stats.SyncGetCount, "SyncGetCount")
		require.EqualValues(t, 0, stats.SyncGetPrefixesCount, "SyncGetPrefixesCount")
		require.EqualValues(t, 1, stats.SyncIterateCount, "SyncIterateCount")

		require.EqualValues(t, 0, statsIntermediate.SyncGetCount, "SyncGetCount")
		require.EqualValues(t, 0, statsIntermediate.SyncGetPrefixesCount, "SyncGetPrefixesCount")
		require.EqualValues(t, 1, statsIntermediate.SyncIterateCount, "SyncIterateCount")
	})
}

func TestIteratorCase1(t *testing.T) {
	ctx := context.Background()
	tree := New(nil, nil, 0)
	defer tree.Close()

	items := writelog.WriteLog{
		writelog.LogEntry{Key: []byte("key 5"), Value: []byte("fivey")},
		writelog.LogEntry{Key: []byte("key 7"), Value: []byte("seven")},
	}

	tests := []testCase{
		{seek: node.Key("key 3"), pos: 0},
	}

	err := tree.ApplyWriteLog(ctx, writelog.NewStaticIterator(items))
	require.NoError(t, err, "ApplyWriteLog")

	it := tree.NewIterator(ctx)
	defer it.Close()

	testIterator(t, items, it, tests)
}

func TestIteratorCase2(t *testing.T) {
	ctx := context.Background()
	tree := New(nil, nil, 0)
	defer tree.Close()

	for _, key := range []string{
		"54dcb497eb46bc7cb1a1a29d143d5d41f1a684c97e12f2ae536eceb828c15fc34c02",
		"54dd32a01981671e87f0ef72cd601a1323f6804ace91bd77cd719473ce40ff6c2b01",
	} {
		rawKey, err := hex.DecodeString(key)
		require.NoError(t, err, "DecodeString")
		err = tree.Insert(ctx, rawKey, []byte("value"))
		require.NoError(t, err, "Insert")
	}

	it := tree.NewIterator(ctx)
	defer it.Close()

	missingKey, err := hex.DecodeString("54da85be3251772db943cba67341d402117c87ada2a9e8aad7171d40b6b4dc9fbc")
	require.NoError(t, err, "DecodeString")
	it.Seek(missingKey)
	require.True(t, it.Valid(), "iterator should be valid")
	require.EqualValues(t, []byte("value"), it.Value(), "value should be correct")
}

func TestIteratorEviction(t *testing.T) {
	ctx := context.Background()
	tree := New(nil, nil, 0, Capacity(0, 0))
	defer tree.Close()

	keys, values := generateKeyValuePairsEx("T", 100)
	var items writelog.WriteLog
	for i, k := range keys {
		err := tree.Insert(ctx, k, values[i])
		require.NoError(t, err, "Insert")
		items = append(items, writelog.LogEntry{Key: k, Value: values[i]})
	}

	var root node.Root
	_, rootHash, err := tree.Commit(ctx, root.Namespace, root.Version)
	require.NoError(t, err, "Commit")
	root.Hash = rootHash

	// Create a remote tree with limited cache capacity so that nodes will
	// be evicted while iterating.
	stats := syncer.NewStatsCollector(tree)
	remote := NewWithRoot(stats, nil, root, Capacity(50, 16*1024*1024))
	defer remote.Close()

	it := remote.NewIterator(ctx, IteratorPrefetch(1000))
	defer it.Close()

	testIterator(t, items, it, nil)

	require.EqualValues(t, 0, stats.SyncGetCount, "SyncGetCount")
	require.EqualValues(t, 0, stats.SyncGetPrefixesCount, "SyncGetPrefixesCount")
	// We require multiple fetches as we can only store a limited amount of
	// results per fetch due to the cache being too small.
	require.EqualValues(t, 2, stats.SyncIterateCount, "SyncIterateCount")
}

type testCase struct {
	seek node.Key
	pos  int
}

// seekSkipsSubtreesTree returns a tree with many keys under prefix 0x40 and a few keys under prefix
// 0x60, and seek keys that sort after all keys under prefix 0x40.
func seekSkipsSubtreesTree(t *testing.T) (Tree, node.Root, [][]byte) {
	ctx := context.Background()
	tree := New(nil, nil, node.RootTypeState)

	for i := 0; i < 1000; i++ {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], uint64(i))
		h := sha256.Sum256(buf[:])
		err := tree.Insert(ctx, append([]byte{0x40}, h[:]...), []byte("value"))
		require.NoError(t, err, "Insert")
	}
	for _, key := range [][]byte{{0x60, 0x01}, {0x60, 0x02}} {
		err := tree.Insert(ctx, key, []byte("value"))
		require.NoError(t, err, "Insert")
	}
	_, rootHash, err := tree.Commit(ctx, testNs, 0)
	require.NoError(t, err, "Commit")
	root := node.Root{Namespace: testNs, Version: 0, Type: node.RootTypeState, Hash: rootHash}

	seeks := [][]byte{
		{0x41},
		{0x5f},
		append([]byte{0x40}, bytes.Repeat([]byte{0xff}, 33)...),
	}
	return tree, root, seeks
}

func TestIteratorSeekSkipsSubtrees(t *testing.T) {
	ctx := context.Background()
	tree, root, seeks := seekSkipsSubtreesTree(t)
	defer tree.Close()

	// Seeking to keys that sort after all keys under prefix 0x40 must not visit that subtree.
	for _, seek := range seeks {
		rsp, err := tree.SyncIterate(ctx, &syncer.IterateRequest{
			Tree:     syncer.TreeID{Root: root, Position: root.Hash},
			Key:      seek,
			Prefetch: 1,
		})
		require.NoError(t, err, "SyncIterate")
		require.Less(t, len(rsp.Proof.Entries), 50, "proof for seek %X should be small", seek)

		stats := syncer.NewStatsCollector(tree)
		remoteTree := NewWithRoot(stats, nil, root)
		it := remoteTree.NewIterator(ctx)
		it.Seek(seek)
		require.NoError(t, it.Err(), "Seek")
		require.True(t, it.Valid(), "iterator should be valid")
		require.EqualValues(t, []byte{0x60, 0x01}, it.Key(), "iterator should be at the next key")
		require.EqualValues(t, 1, stats.SyncIterateCount, "SyncIterateCount")
		it.Close()
		remoteTree.Close()
	}
}

func TestIteratorLegacySeekMissingPosition(t *testing.T) {
	ctx := t.Context()
	host, root, _ := seekSkipsSubtreesTree(t)
	defer host.Close()

	// The first byte skips the subtree under 0x40. The second would lead the legacy
	// search further into that subtree even when it cannot find the requested node.
	var empty hash.Hash
	empty.Empty()
	positions := []hash.Hash{{}, empty, hash.NewFromBytes([]byte("unknown position"))}
	for _, version := range []uint16{0, 1} {
		for _, prefetch := range []uint16{0, 1} {
			req := syncer.IterateRequest{
				Tree:         syncer.TreeID{Root: root, Position: root.Hash},
				Key:          []byte{0x41, 0x00},
				Prefetch:     prefetch,
				ProofVersion: version,
			}
			want, err := host.SyncIterate(ctx, &req)
			require.NoError(t, err)
			for _, position := range positions {
				req.Tree.Position = position
				got, err := host.SyncIterate(ctx, &req)
				require.NoError(t, err)
				require.Equal(t, want.Proof, got.Proof, "version %d, prefetch %d, position %s", version, prefetch, position)
			}
		}
	}
}

func TestIteratorLegacySeekEviction(t *testing.T) {
	ctx := t.Context()
	ndb, err := pathBadgerDb.New(&db.Config{
		DB:           t.TempDir(),
		NoFsync:      true,
		Namespace:    testNs,
		MaxCacheSize: 16 * 1024 * 1024,
	})
	require.NoError(t, err, "New")
	defer ndb.Close()

	// Many keys under prefix 0x40, so that the subtree under it is deep.
	writer := New(nil, ndb, node.RootTypeState, Capacity(0, 0)).(*tree)
	defer writer.Close()
	for i := 0; i < 1000; i++ {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], uint64(i))
		h := sha256.Sum256(buf[:])
		err = writer.Insert(ctx, append([]byte{0x40}, h[:]...), []byte("value"))
		require.NoError(t, err, "Insert")
	}
	err = writer.Insert(ctx, []byte{0x60}, []byte("value"))
	require.NoError(t, err, "Insert")
	_, rootHash, err := writer.Commit(ctx, testNs, 0)
	require.NoError(t, err, "Commit")
	root := node.Root{Namespace: testNs, Version: 0, Type: node.RootTypeState, Hash: rootHash}

	// The nodes on the path selected by the bits of a key that sorts after all keys under prefix
	// 0x40, which iterators predating subtree skipping request with that key.
	seek := append([]byte{0x41}, make([]byte, 32)...)
	seekBitLength, err := node.Key(seek).BitLength()
	require.NoError(t, err, "BitLength")
	seekPath := func(ptr *node.Pointer) []*node.Pointer {
		var path []*node.Pointer
		var bitDepth node.Depth
		for ptr != nil {
			n, ok := ptr.Node.(*node.InternalNode)
			if !ok {
				break
			}
			bitDepth += n.LabelBitLength
			if seekBitLength <= bitDepth {
				break
			}
			ptr = n.Left
			if node.Key(seek).MustGetBit(bitDepth) {
				ptr = n.Right
			}
			if ptr != nil {
				path = append(path, ptr)
			}
		}
		return path
	}
	positions := seekPath(writer.cache.pendingRoot)
	require.Greater(t, len(positions), 4, "the path should be deep")

	// Locating a node on a host with a tiny cache evicts the nodes on the path to it from the cache,
	// which must not affect them in the proof.
	var verifier syncer.ProofVerifier
	for depth, position := range positions {
		host := NewWithRoot(nil, ndb, root, Capacity(2, 0))
		rsp, err := host.SyncIterate(ctx, &syncer.IterateRequest{
			Tree: syncer.TreeID{Root: root, Position: position.Hash},
			Key:  seek,
		})
		host.Close()
		require.NoError(t, err, "SyncIterate (depth %d)", depth+1)
		verified, err := verifier.VerifyProof(ctx, rootHash, &rsp.Proof)
		require.NoError(t, err, "VerifyProof (depth %d)", depth+1)
		path := seekPath(verified)
		require.Greater(t, len(path), depth, "path to the requested node (depth %d)", depth+1)
		require.Equal(t, position.Hash, path[depth].Hash, "requested node (depth %d)", depth+1)
		require.NotNil(t, path[depth].Node, "requested node (depth %d)", depth+1)
	}
}

func TestIteratorLegacySeek(t *testing.T) {
	ctx := context.Background()
	host, root, seeks := seekSkipsSubtreesTree(t)
	defer host.Close()

	// Iterators predating subtree skipping descend into the subtree under prefix 0x40, so the
	// host must serve the nodes they request.
	for _, seek := range seeks {
		var syncIterateCount [2]int
		for i, legacy := range []bool{false, true} {
			stats := syncer.NewStatsCollector(host)
			remoteTree := NewWithRoot(stats, nil, root).(*tree)
			var it interface {
				Seek(node.Key)
				Next()
				Valid() bool
				Key() node.Key
				Err() error
			}
			switch legacy {
			case false:
				it = remoteTree.NewIterator(ctx)
			case true:
				it = newLegacyIterator(ctx, remoteTree, 0)
			}

			var keys [][]byte
			for it.Seek(seek); it.Valid(); it.Next() {
				keys = append(keys, it.Key())
			}
			require.NoError(t, it.Err(), "iterator after seek %X (legacy: %t)", seek, legacy)
			require.EqualValues(t, [][]byte{{0x60, 0x01}, {0x60, 0x02}}, keys, "keys after seek %X (legacy: %t)", seek, legacy)
			syncIterateCount[i] = stats.SyncIterateCount
			remoteTree.Close()
		}

		// The subtree that only legacy iterators visit fits into a single follow-up request.
		require.LessOrEqual(t, syncIterateCount[1], syncIterateCount[0]+1, "SyncIterateCount for seek %X", seek)
	}
}

func TestIteratorLegacySeekIntermediateHost(t *testing.T) {
	ctx := context.Background()
	upstream, root, seeks := seekSkipsSubtreesTree(t)
	defer upstream.Close()

	it := upstream.NewIterator(ctx)
	it.Seek(node.Key{0x40})
	require.True(t, it.Valid(), "iterator should be valid")
	cachedKey := it.Key()
	it.Close()

	// Iterators predating subtree skipping may also reach the host through an intermediate host
	// that fetches missing nodes from the upstream host. When an earlier read cached the path to
	// the smallest key under prefix 0x40, the intermediate host needs to fetch nodes that are not
	// on the path selected by the requested key, which the upstream host cannot locate.
	for _, seek := range seeks {
		for _, warm := range []bool{false, true} {
			intermediate := NewWithRoot(upstream, nil, root)
			if warm {
				value, err := intermediate.Get(ctx, cachedKey)
				require.NoError(t, err, "Get")
				require.NotNil(t, value, "Get")
			}

			remoteTree := NewWithRoot(intermediate, nil, root).(*tree)
			it := newLegacyIterator(ctx, remoteTree, 0)
			var keys [][]byte
			for it.Seek(seek); it.Valid(); it.Next() {
				keys = append(keys, it.Key())
			}
			require.NoError(t, it.Err(), "iterator after seek %X (warm: %t)", seek, warm)
			require.EqualValues(t, [][]byte{{0x60, 0x01}, {0x60, 0x02}}, keys, "keys after seek %X (warm: %t)", seek, warm)
			remoteTree.Close()
			intermediate.Close()
		}
	}
}

func TestIteratorLegacySeekRandom(t *testing.T) {
	ctx := context.Background()
	rng := rand.New(rand.NewSource(1))

	// Use short keys over a small alphabet so that many keys share prefixes or are prefixes of
	// other keys, and seek keys over a larger alphabet so that they often diverge from the path
	// within the label of an internal node.
	randomKey := func(maxLen int, alphabet []byte) []byte {
		key := make([]byte, rng.Intn(maxLen+1))
		for i := range key {
			key[i] = alphabet[rng.Intn(len(alphabet))]
		}
		return key
	}

	host := New(nil, nil, node.RootTypeState)
	defer host.Close()
	keySet := make(map[string]struct{})
	for i := 0; i < 200; i++ {
		key := randomKey(4, []byte{0x00, 0x0f, 0x80, 0xf0, 0xff})
		keySet[string(key)] = struct{}{}
		err := host.Insert(ctx, key, []byte("value"))
		require.NoError(t, err, "Insert")
	}
	keys := make([]string, 0, len(keySet))
	for key := range keySet {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	_, rootHash, err := host.Commit(ctx, testNs, 0)
	require.NoError(t, err, "Commit")
	root := node.Root{Namespace: testNs, Version: 0, Type: node.RootTypeState, Hash: rootHash}

	// Legacy iterators against the current host, also with the host including only the requested
	// node in each follow-up request, and current iterators against a legacy host.
	for _, tc := range []struct {
		legacyHost bool
		chunkSize  uint64
	}{
		{false, legacySeekChunkSize},
		{false, 1},
		{true, legacySeekChunkSize},
	} {
		func() {
			defer func(size uint64) { legacySeekChunkSize = size }(legacySeekChunkSize)
			legacySeekChunkSize = tc.chunkSize

			for i := 0; i < 500; i++ {
				seek := randomKey(5, []byte{0x00, 0x01, 0x0f, 0x10, 0x7f, 0x80, 0x81, 0xf0, 0xf1, 0xff})
				prefetch := []uint16{0, 3}[rng.Intn(2)]
				var it interface {
					Seek(node.Key)
					Next()
					Valid() bool
					Key() node.Key
					Err() error
				}
				var remoteTree *tree
				switch tc.legacyHost {
				case false:
					remoteTree = NewWithRoot(host, nil, root).(*tree)
					it = newLegacyIterator(ctx, remoteTree, prefetch)
				case true:
					rs := &legacyHost{ReadSyncer: host, tree: host.(*tree)}
					remoteTree = NewWithRoot(rs, nil, root).(*tree)
					it = remoteTree.NewIterator(ctx, IteratorPrefetch(prefetch))
				}
				it.Seek(seek)
				for idx := sort.SearchStrings(keys, string(seek)); idx < len(keys); idx++ {
					require.NoError(t, it.Err(), "iterator after seek %X", seek)
					require.True(t, it.Valid(), "iterator should be valid after seek %X", seek)
					require.Equal(t, keys[idx], string(it.Key()), "key after seek %X", seek)
					it.Next()
				}
				require.NoError(t, it.Err(), "iterator after seek %X", seek)
				require.False(t, it.Valid(), "iterator should be exhausted after seek %X", seek)
				remoteTree.Close()
			}
		}()
	}
}

func TestIteratorSeekRandom(t *testing.T) {
	ctx := context.Background()
	rng := rand.New(rand.NewSource(1))

	// Use short keys over a small alphabet so that many keys share prefixes or are prefixes of
	// other keys.
	randomKey := func() []byte {
		key := make([]byte, rng.Intn(4))
		for i := range key {
			key[i] = []byte{0x00, 0x0f, 0x80, 0xf0, 0xff}[rng.Intn(5)]
		}
		return key
	}

	tree := New(nil, nil, node.RootTypeState)
	defer tree.Close()
	keySet := make(map[string]struct{})
	for i := 0; i < 300; i++ {
		key := randomKey()
		keySet[string(key)] = struct{}{}
		err := tree.Insert(ctx, key, []byte("value"))
		require.NoError(t, err, "Insert")
	}
	keys := make([]string, 0, len(keySet))
	for key := range keySet {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	_, rootHash, err := tree.Commit(ctx, testNs, 0)
	require.NoError(t, err, "Commit")
	remoteTree := NewWithRoot(tree, nil, node.Root{Namespace: testNs, Version: 0, Type: node.RootTypeState, Hash: rootHash})
	defer remoteTree.Close()

	for _, tr := range []Tree{tree, remoteTree} {
		for i := 0; i < 500; i++ {
			seek := randomKey()
			it := tr.NewIterator(ctx)
			it.Seek(seek)
			for idx := sort.SearchStrings(keys, string(seek)); idx < len(keys); idx++ {
				require.True(t, it.Valid(), "iterator should be valid after seek %X", seek)
				require.Equal(t, keys[idx], string(it.Key()), "key after seek %X", seek)
				it.Next()
			}
			require.False(t, it.Valid(), "iterator should be exhausted after seek %X", seek)
			require.NoError(t, it.Err(), "iterator after seek %X", seek)
			it.Close()
		}
	}
}

func TestIteratorRemoteModified(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name     string
		keys     []string
		cached   string
		removed  string
		seek     string
		expected []string
	}{
		// Removing the key of the root's leaf keeps the root, but both of its children remain
		// unresolved while the root is dirty.
		{"RemovePrefixKey", []string{"a", "a\x00", "a\x80"}, "a", "a", "a\x00", []string{"a\x00", "a\x80"}},
		// The seek key diverges from the path of a dirty internal node towards smaller keys.
		{"RemovePrefixKeyDiverging", []string{"ab", "ab\x00", "ab\x80", "z"}, "ab", "ab", "a\x00\x80", []string{"ab\x00", "ab\x80", "z"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := New(nil, nil, node.RootTypeState)
			defer host.Close()
			for _, key := range tc.keys {
				err := host.Insert(ctx, []byte(key), []byte("value"))
				require.NoError(t, err, "Insert")
			}
			_, rootHash, err := host.Commit(ctx, testNs, 0)
			require.NoError(t, err, "Commit")
			root := node.Root{Namespace: testNs, Version: 0, Type: node.RootTypeState, Hash: rootHash}

			remoteTree := NewWithRoot(host, nil, root)
			defer remoteTree.Close()
			_, err = remoteTree.Get(ctx, []byte(tc.cached))
			require.NoError(t, err, "Get")
			err = remoteTree.Remove(ctx, []byte(tc.removed))
			require.NoError(t, err, "Remove")

			// Iterating before committing needs to fetch the clean subtrees of the dirty root.
			it := remoteTree.NewIterator(ctx)
			defer it.Close()
			var keys []string
			for it.Seek([]byte(tc.seek)); it.Valid(); it.Next() {
				keys = append(keys, string(it.Key()))
			}
			require.NoError(t, it.Err(), "iterator")
			require.Equal(t, tc.expected, keys, "keys after seek")
		})
	}
}

func TestIteratorRemoteModifiedRandom(t *testing.T) {
	ctx := context.Background()
	rng := rand.New(rand.NewSource(1))

	// Use short keys over a small alphabet so that many keys share prefixes or are prefixes of
	// other keys, and seek keys over a larger alphabet so that they often diverge from the path
	// within the label of an internal node.
	randomKey := func(maxLen int, alphabet []byte) []byte {
		key := make([]byte, rng.Intn(maxLen+1))
		for i := range key {
			key[i] = alphabet[rng.Intn(len(alphabet))]
		}
		return key
	}
	keyAlphabet := []byte{0x00, 0x0f, 0x80, 0xf0, 0xff}
	seekAlphabet := []byte{0x00, 0x01, 0x0f, 0x10, 0x7f, 0x80, 0x81, 0xf0, 0xf1, 0xff}

	for round := 0; round < 200; round++ {
		func() {
			host := New(nil, nil, node.RootTypeState)
			defer host.Close()
			keySet := make(map[string]struct{})
			for i := 0; i < 100; i++ {
				key := randomKey(4, keyAlphabet)
				keySet[string(key)] = struct{}{}
				err := host.Insert(ctx, key, []byte("value"))
				require.NoError(t, err, "Insert")
			}
			_, rootHash, err := host.Commit(ctx, testNs, 0)
			require.NoError(t, err, "Commit")
			root := node.Root{Namespace: testNs, Version: 0, Type: node.RootTypeState, Hash: rootHash}

			// Modify a remote tree without committing, using a small leaf cache so that leaves that
			// are not part of the modified paths get evicted.
			remoteTree := NewWithRoot(host, nil, root, Capacity(0, 64))
			defer remoteTree.Close()
			for i := 0; i < 1+rng.Intn(40); i++ {
				key := randomKey(4, keyAlphabet)
				if len(keySet) > 0 && rng.Intn(2) == 0 {
					// Use an existing key.
					keys := make([]string, 0, len(keySet))
					for key := range keySet {
						keys = append(keys, key)
					}
					sort.Strings(keys)
					key = []byte(keys[rng.Intn(len(keys))])
				}
				_, exists := keySet[string(key)]

				switch rng.Intn(3) {
				case 0:
					value, err := remoteTree.Get(ctx, key)
					require.NoError(t, err, "Get %X in round %d", key, round)
					require.Equal(t, exists, value != nil, "Get %X in round %d", key, round)
				case 1:
					err = remoteTree.Remove(ctx, key)
					require.NoError(t, err, "Remove %X in round %d", key, round)
					delete(keySet, string(key))
				case 2:
					err = remoteTree.Insert(ctx, key, []byte("value"))
					require.NoError(t, err, "Insert %X in round %d", key, round)
					keySet[string(key)] = struct{}{}
				}
			}
			keys := make([]string, 0, len(keySet))
			for key := range keySet {
				keys = append(keys, key)
			}
			sort.Strings(keys)

			for i := 0; i < 20; i++ {
				seek := randomKey(5, seekAlphabet)
				it := remoteTree.NewIterator(ctx, IteratorPrefetch([]uint16{0, 3}[rng.Intn(2)]))
				it.Seek(seek)
				for idx := sort.SearchStrings(keys, string(seek)); idx < len(keys); idx++ {
					require.NoError(t, it.Err(), "iterator after seek %X in round %d", seek, round)
					require.True(t, it.Valid(), "iterator should be valid after seek %X in round %d", seek, round)
					require.Equal(t, keys[idx], string(it.Key()), "key after seek %X in round %d", seek, round)
					it.Next()
				}
				require.NoError(t, it.Err(), "iterator after seek %X in round %d", seek, round)
				require.False(t, it.Valid(), "iterator should be exhausted after seek %X in round %d", seek, round)
				it.Close()
			}
		}()
	}
}

func testIterator(t *testing.T, items writelog.WriteLog, it Iterator, tests []testCase) {
	// Iterate through the whole tree.
	var idx int
	for it.Rewind(); it.Valid(); it.Next() {
		if tests != nil {
			require.EqualValues(t, items[idx].Key, it.Key(), "iterator should have the correct key")
			require.EqualValues(t, items[idx].Value, it.Value(), "iterator should have the correct value")
		}
		idx++
	}
	require.NoError(t, it.Err(), "iterator should not error")
	require.EqualValues(t, len(items), idx, "iterator should go over all items")

	// Perform any specific tests.
	for _, tc := range tests {
		it.Seek(tc.seek)
		if tc.pos == -1 {
			require.False(t, it.Valid(), "iterator should not be valid after Seek")
			continue
		}

		for _, item := range items[tc.pos:] {
			require.True(t, it.Valid(), "iterator should be valid after Seek/Next")
			require.EqualValues(t, item.Key, it.Key(), "iterator should have the correct key")
			require.EqualValues(t, item.Value, it.Value(), "iterator should have the correct value")
			it.Next()
		}

		require.False(t, it.Valid(), "iterator should not be valid after reaching the end")
	}
}
