package ids

import (
	"crypto/rand"
	"encoding/binary"
	"strings"
	"time"
)

const crockfordLower = "0123456789abcdefghjkmnpqrstvwxyz"

var (
	nowMillis = func() int64 { return time.Now().UnixMilli() }
	randRead  = rand.Read
)

func NewSessionID() string {
	var b [2]byte
	if _, err := randRead(b[:]); err != nil {
		panic(err)
	}
	n := uint64(nowMillis())<<12 | uint64(binary.BigEndian.Uint16(b[:])&0xfff)
	var out [12]byte
	for i := len(out) - 1; i >= 0; i-- {
		out[i] = crockfordLower[n&31]
		n >>= 5
	}
	return string(out[:])
}

func IsValidSessionID(s string) bool {
	if IsValidV7(s) {
		return true
	}
	if len(s) != 12 {
		return false
	}
	for i := range len(s) {
		if strings.IndexByte(crockfordLower, s[i]) < 0 {
			return false
		}
	}
	return true
}
