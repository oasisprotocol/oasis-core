package node

import (
	"math/rand"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSetBit(t *testing.T) {
	testCases := []struct {
		key  Key
		bit  Depth
		val  bool
		want Key
		name string
	}{
		{Key{0b00000000}, 6, true, Key{0b00000010}, "Set bit"},
		{Key{0b00000010}, 6, true, Key{0b00000010}, "Set bit (no change)"},
		{Key{0b00000000, 0b00000000}, 6, true, Key{0b00000010, 0b00000000}, "Set bit in first byte"},
		{Key{0b00000010, 0b00000000}, 6, true, Key{0b00000010, 0b00000000}, "Set bit in first byte (no change)"},
		{Key{0b00000000, 0b00000000}, 14, true, Key{0b00000000, 0b00000010}, "Set bit in last byte"},
		{Key{0b00000000, 0b00000010}, 14, true, Key{0b00000000, 0b00000010}, "Set bit in last byte (no change)"},
		{Key{0b11111111}, 6, false, Key{0b11111101}, "Unset bit"},
		{Key{0b11111101}, 6, false, Key{0b11111101}, "Unset bit (no change)"},
		{Key{0b11111111, 0b11111111}, 6, false, Key{0b11111101, 0b11111111}, "Unset bit in first byte"},
		{Key{0b11111101, 0b11111111}, 6, false, Key{0b11111101, 0b11111111}, "Unset bit in first byte (no change)"},
		{Key{0b11111111, 0b11111111}, 14, false, Key{0b11111111, 0b11111101}, "Unset bit in last byte"},
		{Key{0b11111111, 0b11111101}, 14, false, Key{0b11111111, 0b11111101}, "Unset bit in last byte (no change)"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.key.MustSetBit(tc.bit, tc.val); !got.Equal(tc.want) {
				t.Errorf("%08b.SetBit(%d, %t) = %08b, want %08b", tc.key, tc.bit, tc.val, got, tc.want)
			}
		})
	}
}

func TestKeyAppendSplitMerge(t *testing.T) {
	var key, newKey Key

	// append a single bit
	key = Key{0xf0}
	newKey, err := key.AppendBit(4, true)
	require.NoError(t, err)
	require.Equal(t, Key{0xf8}, newKey)
	key = Key{0xff}
	newKey, err = key.AppendBit(4, false)
	require.NoError(t, err)
	require.Equal(t, Key{0xf7}, newKey)
	key = Key{0xff}
	newKey, err = key.AppendBit(8, true)
	require.NoError(t, err)
	require.Equal(t, Key{0xff, 0x80}, newKey)
	key = Key{0xff}
	newKey, err = key.AppendBit(8, false)
	require.NoError(t, err)
	require.Equal(t, Key{0xff, 0x00}, newKey)
	_, err = key.AppendBit(MaxDepth, false)
	require.Error(t, err)

	// byte-aligned split
	key = Key{0xaa, 0xbb, 0xcc, 0xdd}
	p, s := key.MustSplit(16, 32)
	require.Equal(t, Key{0xaa, 0xbb}, p)
	require.Equal(t, Key{0xcc, 0xdd}, s)

	// byte-aligned merge
	key = Key{0xaa, 0xbb}
	newKey, err = key.Merge(16, Key{0xcc, 0xdd}, 16)
	require.NoError(t, err)
	require.Equal(t, Key{0xaa, 0xbb, 0xcc, 0xdd}, newKey)

	// empty/full splits
	key = Key{0xaa, 0xbb, 0xcc, 0xdd}
	p, s = key.MustSplit(0, 32)
	require.Equal(t, Key{}, p)
	require.Equal(t, key, s)
	p, s = key.MustSplit(32, 32)
	require.Equal(t, key, p)
	require.Equal(t, Key{}, s)

	// empty merges
	newKey, err = Key{}.Merge(0, Key{0xaa, 0xbb}, 16)
	require.NoError(t, err)
	require.Equal(t, Key{0xaa, 0xbb}, newKey)
	newKey, err = Key{0xaa, 0xbb}.Merge(16, Key{}, 0)
	require.NoError(t, err)
	require.Equal(t, Key{0xaa, 0xbb}, newKey)

	// non byte-aligned split
	key = Key{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	p, s = key.MustSplit(17, 64)
	require.Equal(t, Key{0x01, 0x23, 0x00}, p)
	require.Equal(t, Key{0x8a, 0xcf, 0x13, 0x57, 0x9b, 0xde}, s)

	// ...and merge
	newKey, err = p.Merge(17, s, 64-17)
	require.NoError(t, err)
	require.Equal(t, key, newKey)

	// non byte-aligned key length split.
	key = Key{0xff, 0xff, 0xff, 0xff}
	p, s = key.MustSplit(21, 29)
	// Check that split cleans the last 3 unused bits!
	require.Equal(t, Key{0xff, 0xff, 0xf8}, p)
	require.Equal(t, Key{0xff}, s)

	// ...and merge
	newKey, err = p.Merge(21, s, 8)
	require.NoError(t, err)
	// Merge doesn't obtain original key, because the split cleaned unused bits!
	require.Equal(t, Key{0xff, 0xff, 0xff, 0xf8}, newKey)

	// Special case with zero-length key.
	key = Key{0x80}
	newKey, err = key.Merge(0, Key{0xf0}, 4)
	require.NoError(t, err)
	require.Equal(t, Key{0xf0}, newKey)

	// Special case with extra bytes.
	key = Key{0x41, 0x6b, 0x00}
	newKey, err = key.Merge(16, Key{0x37}, 8)
	require.NoError(t, err)
	require.Equal(t, Key{0x41, 0x6b, 0x37}, newKey)

	// Overflow.
	key = Key{0x41}
	_, err = key.Merge(9, key, 1)
	require.Error(t, err)
	_, err = key.Merge(1, key, 9)
	require.Error(t, err)
	longKey := Key(make([]byte, MaxDepth.ToBytes()))
	_, err = key.Merge(1, longKey, MaxDepth)
	require.Error(t, err)
}

func TestKeyCommonPrefixLen(t *testing.T) {
	key := Key{}
	length, err := key.CommonPrefixLen(0, Key{}, 0)
	require.NoError(t, err)
	require.Equal(t, Depth(0), length)

	key = Key{0xff, 0xff}
	length, err = key.CommonPrefixLen(16, Key{0xff, 0xff, 0xff}, 24)
	require.NoError(t, err)
	require.Equal(t, Depth(16), length)

	key = Key{0xff, 0xff, 0xff}
	length, err = key.CommonPrefixLen(24, Key{0xff, 0xff}, 16)
	require.NoError(t, err)
	require.Equal(t, Depth(16), length)

	key = Key{0xff, 0xff, 0xff}
	length, err = key.CommonPrefixLen(24, Key{0xff, 0xff, 0xff}, 24)
	require.NoError(t, err)
	require.Equal(t, Depth(24), length)

	key = Key{0xab, 0xcd, 0xef, 0xff}
	length, err = key.CommonPrefixLen(32, Key{0xab, 0xcd, 0xee, 0xff}, 32)
	require.NoError(t, err)
	require.Equal(t, Depth(23), length)
}

func TestKeyHasPrefixAt(t *testing.T) {
	key := Key{0xab, 0xcd}
	for _, tc := range []struct {
		offset    Depth
		prefix    Key
		prefixLen Depth
		expected  bool
	}{
		{0, Key{}, 0, true},
		{16, Key{}, 0, true},
		{0, Key{0xab, 0xcd}, 16, true},
		{0, Key{0xab, 0xcc}, 16, false},
		{0, Key{0xab, 0xcc}, 15, true},
		{4, Key{0xbc}, 8, true},
		{4, Key{0xbc, 0xd0}, 12, true},
		{4, Key{0xbc, 0xd0}, 13, false},
		{5, Key{0x79, 0xa0}, 11, true},
		{5, Key{0x79, 0xa0}, 12, false},
		{8, Key{0xcd}, 8, true},
		{8, Key{0xcd, 0x00}, 9, false},
		{17, Key{}, 0, false},
	} {
		hasPrefix, err := key.HasPrefixAt(16, tc.offset, tc.prefix, tc.prefixLen)
		require.NoError(t, err)
		require.Equal(t, tc.expected, hasPrefix, "prefix %X (%d bits) at offset %d", tc.prefix, tc.prefixLen, tc.offset)
	}

	_, err := key.HasPrefixAt(24, 0, Key{}, 0)
	require.ErrorIs(t, err, ErrInvalidKeyLength)
	_, err = key.HasPrefixAt(16, 0, Key{0xab}, 9)
	require.ErrorIs(t, err, ErrInvalidKeyLength)

	// Compare with splitting the key and computing the common prefix length.
	rng := rand.New(rand.NewSource(1))
	randomBytes := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			// Use few distinct bytes so that keys often begin with the prefix.
			b[i] = []byte{0x00, 0x0f, 0x80, 0xff}[rng.Intn(4)]
		}
		return b
	}
	for i := 0; i < 100000; i++ {
		key := Key(randomBytes(rng.Intn(6)))
		keyLen, err := key.BitLength()
		require.NoError(t, err, "BitLength")
		offset := Depth(rng.Intn(int(keyLen) + 1))
		_, suffix := key.MustSplit(offset, keyLen)

		// Take the prefix either from the key, so that the key begins with it at the offset up to
		// a random bit, or at random.
		prefixLen := Depth(rng.Intn(24))
		var prefix Key
		switch rng.Intn(2) {
		case 0:
			prefix = append(append(Key{}, suffix...), randomBytes(prefixLen.ToBytes())...)
			prefix = prefix[:prefixLen.ToBytes()]
			if prefixLen > 0 && rng.Intn(2) == 0 {
				prefix = prefix.MustSetBit(Depth(rng.Intn(int(prefixLen))), rng.Intn(2) == 0)
			}
		default:
			prefix = randomBytes(prefixLen.ToBytes())
		}

		cpLength, err := prefix.CommonPrefixLen(prefixLen, suffix, keyLen-offset)
		require.NoError(t, err, "CommonPrefixLen")
		hasPrefix, err := key.HasPrefixAt(keyLen, offset, prefix, prefixLen)
		require.NoError(t, err, "HasPrefixAt")
		require.Equal(t, cpLength == prefixLen, hasPrefix, "key %X with prefix %X (%d bits) at offset %d", key, prefix, prefixLen, offset)
	}
}
