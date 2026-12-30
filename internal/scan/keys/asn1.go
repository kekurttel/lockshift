package keys

import (
	"errors"
	"fmt"
	"math/big"
)

// Structural ASN.1/DER constants.
const (
	MaxASN1Depth = 32
	MaxASN1Bytes = 1 << 20 // 1 MiB hard cap per 06 §8.2

	tagBoolean      = 0x01
	tagInteger      = 0x02
	tagBitString    = 0x03
	tagOctetString  = 0x04
	tagNull         = 0x05
	tagOID          = 0x06
	tagUTF8String   = 0x0c
	tagSequence     = 0x10
	tagSet          = 0x11
	tagPrintableStr = 0x13
	tagIA5String    = 0x16
	tagUTCTime      = 0x17
	tagGenTime      = 0x18
)

// Fail-closed errors that NEVER quote raw input bytes (AT-10).
var (
	ErrASN1Truncated    = errors.New("asn1: truncated input")
	ErrASN1Depth        = errors.New("asn1: nesting depth exceeds limit")
	ErrASN1Length       = errors.New("asn1: invalid length encoding")
	ErrASN1Indefinite   = errors.New("asn1: indefinite length not supported")
	ErrASN1BadTag       = errors.New("asn1: unexpected tag")
	ErrASN1BadOID       = errors.New("asn1: invalid object identifier")
	ErrASN1TooLarge     = errors.New("asn1: input exceeds 1 MiB limit")
	ErrASN1TrailingData = errors.New("asn1: unexpected trailing data")
)

// asn1Elem represents a slice view of a single DER TLV element.
// Content offsets refer to the backing buffer without copying private bytes.
type asn1Elem struct {
	class       byte // 0=universal, 1=application, 2=context-specific, 3=private
	constructed bool
	tag         int
	headerLen   int
	contentOff  int
	contentLen  int
	end         int
}

// readASN1Elem parses one DER TLV header at offset off within data[off:limit].
// It validates all bounds before returning and never allocates or copies content.
func readASN1Elem(data []byte, off, limit int) (asn1Elem, error) {
	if off < 0 || limit > len(data) || off >= limit {
		return asn1Elem{}, ErrASN1Truncated
	}
	b := data[off]
	elem := asn1Elem{
		class:       b >> 6,
		constructed: (b & 0x20) != 0,
		tag:         int(b & 0x1f),
	}
	pos := off + 1
	if elem.tag == 0x1f {
		// High-tag-number form.
		tag := 0
		for i := 0; i < 4; i++ {
			if pos >= limit {
				return asn1Elem{}, ErrASN1Truncated
			}
			tb := data[pos]
			pos++
			tag = (tag << 7) | int(tb&0x7f)
			if tb&0x80 == 0 {
				elem.tag = tag
				goto parseLen
			}
		}
		return asn1Elem{}, ErrASN1BadTag
	}
parseLen:
	if pos >= limit {
		return asn1Elem{}, ErrASN1Truncated
	}
	lb := data[pos]
	pos++
	var length int
	if lb&0x80 == 0 {
		length = int(lb)
	} else {
		numOctets := int(lb & 0x7f)
		if numOctets == 0 {
			return asn1Elem{}, ErrASN1Indefinite
		}
		if numOctets > 4 {
			return asn1Elem{}, ErrASN1Length
		}
		if pos+numOctets > limit {
			return asn1Elem{}, ErrASN1Truncated
		}
		for i := 0; i < numOctets; i++ {
			length = (length << 8) | int(data[pos+i])
			if length < 0 {
				return asn1Elem{}, ErrASN1Length
			}
		}
		pos += numOctets
	}
	if length < 0 || length > limit-pos {
		return asn1Elem{}, ErrASN1Length
	}
	elem.headerLen = pos - off
	elem.contentOff = pos
	elem.contentLen = length
	elem.end = pos + length
	return elem, nil
}

// isTag checks whether elem is a universal tag matching want.
func (e asn1Elem) isUniversal(want int) bool {
	return e.class == 0 && e.tag == want
}

func (e asn1Elem) isContext(want int) bool {
	return e.class == 2 && e.tag == want
}

// decodeOID decodes a DER OID value (content bytes only) to dotted decimal form.
// OIDs are strictly public algorithm identifiers.
func decodeOID(b []byte) (string, error) {
	if len(b) == 0 {
		return "", ErrASN1BadOID
	}
	if len(b) > 64 {
		return "", ErrASN1BadOID
	}
	// First subidentifier encodes 40*X + Y.
	first := uint64(b[0])
	var x, y uint64
	if first < 40 {
		x, y = 0, first
	} else if first < 80 {
		x, y = 1, first-40
	} else {
		x, y = 2, first-80
	}
	out := make([]byte, 0, 48)
	out = appendUint(out, x)
	out = append(out, '.')
	out = appendUint(out, y)

	pos := 1
	for pos < len(b) {
		var val uint64
		for i := 0; i < 10; i++ {
			if pos >= len(b) {
				return "", ErrASN1BadOID
			}
			cb := b[pos]
			pos++
			if val > (^uint64(0))>>7 {
				return "", ErrASN1BadOID
			}
			val = (val << 7) | uint64(cb&0x7f)
			if cb&0x80 == 0 {
				out = append(out, '.')
				out = appendUint(out, val)
				break
			}
			if i == 9 {
				return "", ErrASN1BadOID
			}
		}
	}
	return string(out), nil
}

func appendUint(dst []byte, v uint64) []byte {
	return fmt.Appendf(dst, "%d", v)
}

// integerBitLength computes the bit length of a positive DER INTEGER from its
// content bytes WITHOUT converting it to a big.Int or copying the bytes.
func integerBitLength(b []byte) int {
	// Skip leading 0x00 sign-padding byte if present.
	i := 0
	for i < len(b) && b[i] == 0 {
		i++
	}
	if i >= len(b) {
		return 0
	}
	first := b[i]
	topBits := 0
	for first > 0 {
		topBits++
		first >>= 1
	}
	return topBits + (len(b)-i-1)*8
}

// smallUint64 reads a small non-negative DER INTEGER (<= 8 bytes) such as version.
func smallUint64(b []byte) (uint64, bool) {
	if len(b) == 0 || len(b) > 9 {
		return 0, false
	}
	if len(b) == 9 && b[0] != 0 {
		return 0, false
	}
	var v uint64
	for _, cb := range b {
		v = (v << 8) | uint64(cb)
	}
	return v, true
}

// readAlgorithmIdentifier reads (oid, paramsElem, hasParams) from a DER AlgorithmIdentifier SEQUENCE.
func readAlgorithmIdentifier(data []byte, seq asn1Elem, depth int) (oid string, paramElem asn1Elem, hasParam bool, err error) {
	if depth >= MaxASN1Depth {
		return "", asn1Elem{}, false, ErrASN1Depth
	}
	if !seq.isUniversal(tagSequence) || !seq.constructed {
		return "", asn1Elem{}, false, ErrASN1BadTag
	}
	pos := seq.contentOff
	oidElem, err := readASN1Elem(data, pos, seq.end)
	if err != nil {
		return "", asn1Elem{}, false, err
	}
	if !oidElem.isUniversal(tagOID) || oidElem.constructed {
		return "", asn1Elem{}, false, ErrASN1BadTag
	}
	oid, err = decodeOID(data[oidElem.contentOff:oidElem.end])
	if err != nil {
		return "", asn1Elem{}, false, err
	}
	pos = oidElem.end
	if pos < seq.end {
		pe, err := readASN1Elem(data, pos, seq.end)
		if err != nil {
			return "", asn1Elem{}, false, err
		}
		return oid, pe, true, nil
	}
	return oid, asn1Elem{}, false, nil
}

// Ensure big is only referenced for non-private public helpers if ever needed; avoid unused import.
var _ = big.NewInt
