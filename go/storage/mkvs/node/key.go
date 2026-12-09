package node

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math"
	"math/bits"
)

// Key holds variable-length key.
type Key []byte

// String returns a string representation of the key.
func (k Key) String() string {
	return hex.EncodeToString(k[:])
}

// Validate checks that the key does not exceed the maximum supported depth.
func (k Key) Validate() error {
	depth := len(k[:]) * 8
	if depth > int(MaxDepth) {
		return ErrDepthOverflow
	}
	return nil
}

// MarshalBinary encodes a key length in bytes + key into binary form.
func (k Key) MarshalBinary() (data []byte, err error) {
	keyLen := len(k)
	if keyLen > math.MaxUint16 {
		return nil, ErrMalformedKey
	}
	size := 2 + keyLen
	data = make([]byte, size)
	binary.LittleEndian.PutUint16(data[0:2], uint16(keyLen))
	if k != nil {
		copy(data[2:], k[:])
	}
	return data, nil
}

// UnmarshalBinary decodes a binary marshaled key including the length in bytes.
func (k *Key) UnmarshalBinary(data []byte) error {
	_, err := k.SizedUnmarshalBinary(data)
	return err
}

// SizedUnmarshalBinary decodes a binary marshaled key incl. length in bytes.
func (k *Key) SizedUnmarshalBinary(data []byte) (int, error) {
	if len(data) < 2 {
		return 0, ErrMalformedKey
	}

	keyLen := binary.LittleEndian.Uint16(data[0:2])
	size := 2 + int(keyLen)
	if len(data) < size {
		return 0, ErrMalformedKey
	}

	if keyLen > 0 {
		*k = make([]byte, keyLen)
		copy(*k, data[2:size])
	} else if k != nil {
		// If the key we are unmarshaling into is not nil, make sure that
		// it is at least of size zero.
		*k = []byte{}
	}
	return size, nil
}

// Equal compares the key with some other key.
func (k Key) Equal(other Key) bool {
	if k != nil {
		return bytes.Equal(k, other)
	}
	return other == nil
}

// Compare compares the key with some other key and returns 0 if both
// keys are equal, -1 if the key is smaller and 1 if the key is
// larger.
func (k Key) Compare(other Key) int {
	return bytes.Compare(k, other)
}

// ToMapKey returns the key in a form to be used as a Go's map key.
func ToMapKey(k []byte) string {
	return string(k)
}

// BitLength returns the length of the key in bits.
func (k Key) BitLength() (Depth, error) {
	depth := len(k[:]) * 8
	if depth > int(MaxDepth) {
		return 0, ErrDepthOverflow
	}
	return Depth(depth), nil
}

// GetBit returns the given bit of the key.
func (k Key) GetBit(bit Depth) (bool, error) {
	if bit.ToBytes() > len(k[:]) {
		return false, ErrInvalidKeyLength
	}
	return k[bit/8]&(1<<(7-(bit%8))) != 0, nil
}

// MustGetBit returns the given bit of the key.
//
// It panics if the bit is outside the key's length.
func (k Key) MustGetBit(bit Depth) bool {
	b, err := k.GetBit(bit)
	if err != nil {
		panic(err)
	}
	return b
}

// SetBit sets the bit at the given position bit to value val.
//
// This function is immutable and returns a new instance of Key.
func (k Key) SetBit(bit Depth, val bool) (Key, error) {
	if bit.ToBytes() > len(k[:]) {
		return nil, ErrInvalidKeyLength
	}
	kb := make(Key, len(k))
	copy(kb[:], k[:])
	mask := byte(1 << (7 - (bit % 8)))
	if val {
		kb[bit/8] |= mask
	} else {
		kb[bit/8] &^= mask
	}
	return kb, nil
}

// MustSetBit sets the bit at the given position bit to value val.
//
// This function is immutable and returns a new instance of Key.
// It panics if the bit is outside the key's length.
func (k Key) MustSetBit(bit Depth, val bool) Key {
	kb, err := k.SetBit(bit, val)
	if err != nil {
		panic(err)
	}
	return kb
}

// Split performs bit-wise split of the key.
//
// keyLen is the length of the key in bits and splitPoint is the index of the
// first suffix bit.
// This function is immutable and returns two new instances of Key.
func (k Key) Split(splitPoint, keyLen Depth) (prefix, suffix Key, err error) {
	if keyLen.ToBytes() > len(k[:]) {
		return nil, nil, ErrInvalidKeyLength
	}
	if splitPoint > keyLen {
		return nil, nil, ErrInvalidKeyLength
	}
	prefixLen := Depth(splitPoint.ToBytes())
	suffixLen := Depth((keyLen - splitPoint).ToBytes())
	prefix = make(Key, prefixLen)
	suffix = make(Key, suffixLen)

	copy(prefix[:], k[:])
	// Clean the remainder of the byte.
	if splitPoint%8 != 0 {
		prefix[prefixLen-1] &= 0xff << (8 - splitPoint%8)
	}

	for i := Depth(0); i < suffixLen; i++ {
		// First set the left chunk of the byte
		suffix[i] = k[i+splitPoint/8] << (splitPoint % 8)
		// ...and the right chunk, if we haven't reached the end of k yet.
		if splitPoint%8 != 0 && i+splitPoint/8+1 != Depth(len(k)) {
			suffix[i] |= k[i+splitPoint/8+1] >> (8 - splitPoint%8)
		}
	}

	return prefix, suffix, nil
}

// MustSplit performs bit-wise split of the key.
//
// keyLen is the length of the key in bits and splitPoint is the index of the
// first suffix bit.
// This function is immutable and returns two new instances of Key.
// It panics if the split point or key length is outside the key's length.
func (k Key) MustSplit(splitPoint, keyLen Depth) (prefix, suffix Key) {
	prefix, suffix, err := k.Split(splitPoint, keyLen)
	if err != nil {
		panic(err)
	}
	return prefix, suffix
}

// Merge bit-wise merges key of given length with another key of given length.
//
// keyLen is the length of the original key in bits and k2Len is the length of
// another key in bits.
// This function is immutable and returns a new instance of Key.
func (k Key) Merge(keyLen Depth, k2 Key, k2Len Depth) (Key, error) {
	if keyLen.ToBytes() > len(k[:]) {
		return nil, ErrInvalidKeyLength
	}
	if k2Len.ToBytes() > len(k2[:]) {
		return nil, ErrInvalidKeyLength
	}
	if MaxDepth-keyLen < k2Len {
		return nil, ErrDepthOverflow
	}

	keyLenBytes := keyLen.ToBytes()

	newKey := make(Key, (keyLen + k2Len).ToBytes())
	copy(newKey[:], k[:keyLenBytes])

	for i := range len(k2) {
		// First set the right chunk of the previous byte
		if keyLen%8 != 0 && keyLenBytes > 0 {
			newKey[keyLenBytes+i-1] |= k2[i] >> (keyLen % 8)
		}
		// ...and the next left chunk, if we haven't reached the end of newKey
		// yet.
		if keyLenBytes+i < len(newKey) {
			// another mod 8 to prevent bit shifting for 8 bits
			newKey[keyLenBytes+i] |= k2[i] << ((8 - keyLen%8) % 8)
		}
	}

	return newKey, nil
}

// AppendBit appends the given bit to the key.
//
// This function is immutable and returns a new instance of Key.
func (k Key) AppendBit(keyLen Depth, val bool) (Key, error) {
	if keyLen == MaxDepth {
		return nil, ErrDepthOverflow
	}
	newKey := make(Key, (keyLen + 1).ToBytes())
	copy(newKey[:len(k)], k[:])

	if val {
		newKey[keyLen/8] |= 0x80 >> (keyLen % 8)
	} else {
		newKey[keyLen/8] &^= 0x80 >> (keyLen % 8)
	}

	return newKey, nil
}

// CommonPrefixLen computes length of common prefix of k and k2.
//
// Additionally, keyBitLen and k2bitLen are key lengths in bits of k and k2
// respectively.
func (k Key) CommonPrefixLen(keyLen Depth, k2 Key, k2Len Depth) (Depth, error) {
	if keyLen.ToBytes() > len(k[:]) {
		return 0, ErrInvalidKeyLength
	}
	if k2Len.ToBytes() > len(k2[:]) {
		return 0, ErrInvalidKeyLength
	}

	minLen := min(len(k2), len(k))

	// Compute the common prefix byte-wise.
	i := Depth(0)
	for ; i < Depth(minLen) && k[i] == k2[i]; i++ { //nolint:gosec
	}

	// Prefixes match i bytes and maybe some more bits below.
	bitLength := i * 8

	if i != Depth(len(k)) && i != Depth(len(k2)) {
		// We got a mismatch somewhere along the way. We need to compute how
		// many additional bits in i-th byte match.
		bitLength += Depth(bits.LeadingZeros8(k[i] ^ k2[i])) //nolint:gosec
	}

	// In any case, bitLength should never exceed length of the shorter key.
	if bitLength > keyLen {
		bitLength = keyLen
	}
	if bitLength > k2Len {
		bitLength = k2Len
	}

	return bitLength, nil
}

// HasPrefixAt returns true iff the bits of k starting at the given offset begin with prefix.
//
// Additionally, keyLen and prefixLen are key lengths in bits of k and prefix respectively. Unlike
// splitting the key and computing the common prefix length, this does not allocate.
func (k Key) HasPrefixAt(keyLen, offset Depth, prefix Key, prefixLen Depth) (bool, error) {
	prefixBytes := prefixLen.ToBytes()
	if keyLen.ToBytes() > len(k[:]) {
		return false, ErrInvalidKeyLength
	}
	if prefixBytes > len(prefix[:]) {
		return false, ErrInvalidKeyLength
	}
	if keyLen < offset || keyLen-offset < prefixLen {
		return false, nil
	}

	// Compare the prefix with the key bits starting at the offset, one prefix byte at a time.
	start, shift := int(offset/8), offset%8
	for i := 0; i < prefixBytes; i++ {
		b := k[start+i] << shift
		if shift != 0 && start+i+1 < len(k) {
			b |= k[start+i+1] >> (8 - shift)
		}
		diff := b ^ prefix[i]
		if remaining := prefixLen - Depth(8*i); remaining < 8 {
			// Ignore the bits after the end of the prefix.
			diff &= 0xff << (8 - remaining)
		}
		if diff != 0 {
			return false, nil
		}
	}
	return true, nil
}
