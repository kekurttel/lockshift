import hashlib


def cache_digest(url: str) -> str:
    return hashlib.md5(url.encode("utf-8")).hexdigest()


def dedup_fingerprint(chunk: bytes) -> str:
    return hashlib.sha1(chunk).hexdigest()
