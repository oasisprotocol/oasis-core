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

func TestIteratorSeekSkipsSubtrees(t *testing.T) {
	ctx := context.Background()
	tree := New(nil, nil, node.RootTypeState)
	defer tree.Close()

	// Many keys under prefix 0x40 and a few keys under prefix 0x60.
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

	// Seeking to keys that sort after all keys under prefix 0x40 must not visit that subtree.
	for _, seek := range [][]byte{
		{0x41},
		{0x5f},
		append([]byte{0x40}, bytes.Repeat([]byte{0xff}, 33)...),
	} {
		rsp, err := tree.SyncIterate(ctx, &syncer.IterateRequest{
			Tree:     syncer.TreeID{Root: root, Position: rootHash},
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
