package httpcache

import (
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
)

func ComputeETag(body []byte) string {
	sum := md5.Sum(body)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func CacheShardKey(path string) string {
	h := sha1.Sum([]byte(path))
	return hex.EncodeToString(h[:8])
}
