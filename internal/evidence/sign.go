package evidence

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kekurttel/lockshift/internal/model"
)

// IsInsideLockshiftDir reports whether path lies inside any `.lockshift` directory segment.
// A symlinked parent directory is followed, so a link cannot hide the real location.
// Used to refuse storing private keys inside a repository's `.lockshift/` directory and to
// flag unpinned public keys read from inside `.lockshift/` (CR-06, AU-08, AU-20).
func IsInsideLockshiftDir(path string) bool {
	if path == "" {
		return false
	}
	return hasLockshiftSegment(path) || hasLockshiftSegment(ResolvePath(path))
}

func hasLockshiftSegment(path string) bool {
	return slices.Contains(strings.Split(filepath.ToSlash(filepath.Clean(path)), "/"), ".lockshift")
}

// ResolvePath makes path absolute, follows symlinks in the part that exists and keeps the rest.
func ResolvePath(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return path
	}
	rest := ""
	for dir := abs; ; dir = filepath.Dir(dir) {
		if real, err := filepath.EvalSymlinks(dir); err == nil {
			return filepath.Join(real, rest)
		}
		if dir == filepath.Dir(dir) {
			return abs
		}
		rest = filepath.Join(filepath.Base(dir), rest)
	}
}

// ComputeKeyID returns the combined SPKI-style SHA-256 key ID binding both Ed25519 and ML-DSA-65 public keys.
func ComputeKeyID(edPub ed25519.PublicKey, mlPub *mldsa.PublicKey) string {
	sum := sha256.New()
	sum.Write([]byte(SignatureDomain))
	sum.Write([]byte{0})
	sum.Write(edPub)
	sum.Write([]byte{0})
	sum.Write(mlPub.Bytes())
	return KeyIDPrefix + hex.EncodeToString(sum.Sum(nil))
}

func computeSingleKeyID(alg string, pub []byte) string {
	sum := sha256.New()
	sum.Write([]byte(alg))
	sum.Write([]byte{0})
	sum.Write(pub)
	return KeyIDPrefix + hex.EncodeToString(sum.Sum(nil))
}

// Keygen generates a fresh Ed25519 + ML-DSA-65 dual keypair and writes:
//   - <outDir>/key.json  (private key, mode 0600, O_NOFOLLOW | O_CREATE | O_EXCL)
//   - <outDir>/pub.json  (public pin file, mode 0644)
//
// Refuses any outDir inside `.lockshift/` so private keys are never stored inside the repository.
func Keygen(outDir string, clock model.Clock) (*PrivateKeyFile, *PublicKeyPin, string, string, error) {
	if clock == nil {
		return nil, nil, "", "", ErrMissingClock
	}
	if strings.TrimSpace(outDir) == "" {
		return nil, nil, "", "", errors.New("evidence: empty keygen outDir")
	}
	absOut, err := filepath.Abs(outDir)
	if err != nil {
		return nil, nil, "", "", fmt.Errorf("evidence: resolve outDir: %w", err)
	}
	if IsInsideLockshiftDir(absOut) {
		return nil, nil, "", "", fmt.Errorf("%w: %s", ErrKeyInsideLockshift, absOut)
	}

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, "", "", fmt.Errorf("evidence: generate ed25519 key: %w", err)
	}
	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, "", "", fmt.Errorf("evidence: generate mldsa65 key: %w", err)
	}
	mlPub := mlPriv.PublicKey()

	edKeyID := computeSingleKeyID("ed25519", edPub)
	mlKeyID := computeSingleKeyID("mldsa65", mlPub.Bytes())
	combinedID := ComputeKeyID(edPub, mlPub)

	priv := &PrivateKeyFile{
		SchemaVersion: SchemaVersion,
		Domain:        SignatureDomain,
		KeyID:         combinedID,
		Ed25519KeyID:  edKeyID,
		MLDSA65KeyID:  mlKeyID,
		Ed25519Priv:   base64.StdEncoding.EncodeToString(edPriv),
		MLDSA65Seed:   base64.StdEncoding.EncodeToString(mlPriv.Bytes()),
		Ed25519Pub:    base64.StdEncoding.EncodeToString(edPub),
		MLDSA65Pub:    base64.StdEncoding.EncodeToString(mlPub.Bytes()),
		CreatedAt:     clock().UTC().Format(time.RFC3339),
	}
	pub := &PublicKeyPin{
		SchemaVersion: SchemaVersion,
		Domain:        SignatureDomain,
		KeyID:         combinedID,
		Ed25519KeyID:  edKeyID,
		MLDSA65KeyID:  mlKeyID,
		Ed25519Pub:    priv.Ed25519Pub,
		MLDSA65Pub:    priv.MLDSA65Pub,
	}

	if err := os.MkdirAll(absOut, 0o700); err != nil {
		return nil, nil, "", "", fmt.Errorf("evidence: mkdir %s: %w", absOut, err)
	}

	privPath := filepath.Join(absOut, "key.json")
	pubPath := filepath.Join(absOut, "pub.json")

	if err := SavePrivateKey(privPath, priv); err != nil {
		return nil, nil, "", "", err
	}
	if err := SavePublicKeyPin(pubPath, pub); err != nil {
		return nil, nil, "", "", err
	}
	return priv, pub, privPath, pubPath, nil
}

// SavePrivateKey writes priv strictly outside `.lockshift/` with mode 0600 and O_NOFOLLOW|O_CREATE|O_EXCL.
func SavePrivateKey(path string, priv *PrivateKeyFile) error {
	if priv == nil {
		return errors.New("evidence: nil private key")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("evidence: resolve private key path: %w", err)
	}
	if IsInsideLockshiftDir(absPath) {
		return fmt.Errorf("%w: %s", ErrKeyInsideLockshift, absPath)
	}
	data, err := json.MarshalIndent(priv, "", "  ")
	if err != nil {
		return fmt.Errorf("evidence: marshal private key: %w", err)
	}
	data = append(data, '\n')

	f, err := os.OpenFile(absPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("evidence: create private key %s: %w", absPath, err)
	}
	// Ensure exact 0600 regardless of process umask.
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(absPath)
		return fmt.Errorf("evidence: chmod 0600 %s: %w", absPath, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(absPath)
		return fmt.Errorf("evidence: write private key %s: %w", absPath, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(absPath)
		return fmt.Errorf("evidence: fsync private key %s: %w", absPath, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("evidence: close private key %s: %w", absPath, err)
	}
	return syncDir(filepath.Dir(absPath))
}

// LoadPrivateKey reads a PrivateKeyFile with O_NOFOLLOW and validates its key material and permissions.
func LoadPrivateKey(path string) (*PrivateKeyFile, error) {
	if IsInsideLockshiftDir(path) {
		return nil, fmt.Errorf("%w: %s", ErrKeyInsideLockshift, path)
	}
	raw, mode, err := readRegularNoFollow(path)
	if err != nil {
		return nil, err
	}
	if mode.Perm()&0o077 != 0 {
		return nil, fmt.Errorf("evidence: private key %s has mode %04o, so other accounts can read or change it; run `chmod 600` on it, and rotate the key if it was shared", path, mode.Perm())
	}
	var priv PrivateKeyFile
	if err := json.Unmarshal(raw, &priv); err != nil {
		return nil, fmt.Errorf("evidence: parse private key %s: %w", path, err)
	}
	if _, _, err := parsePrivateKeys(&priv); err != nil {
		return nil, fmt.Errorf("evidence: invalid private key %s: %w", path, err)
	}
	return &priv, nil
}

// SavePublicKeyPin writes pub.json atomically with mode 0644.
func SavePublicKeyPin(path string, pub *PublicKeyPin) error {
	if pub == nil {
		return errors.New("evidence: nil public key pin")
	}
	if _, _, err := parsePublicKeys(pub); err != nil {
		return err
	}
	data, err := json.MarshalIndent(pub, "", "  ")
	if err != nil {
		return fmt.Errorf("evidence: marshal public key pin: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomic(path, data, 0o644)
}

// LoadPublicKeyPin reads and validates a pinned public key file (`pub.json`) with O_NOFOLLOW.
func LoadPublicKeyPin(path string) (*PublicKeyPin, error) {
	raw, _, err := readRegularNoFollow(path)
	if err != nil {
		return nil, err
	}
	var pub PublicKeyPin
	if err := json.Unmarshal(raw, &pub); err != nil {
		return nil, fmt.Errorf("evidence: parse public key pin %s: %w", path, err)
	}
	if _, _, err := parsePublicKeys(&pub); err != nil {
		return nil, fmt.Errorf("evidence: invalid public key pin %s: %w", path, err)
	}
	return &pub, nil
}

// PublicPin extracts the PublicKeyPin matching priv.
func (priv *PrivateKeyFile) PublicPin() *PublicKeyPin {
	if priv == nil {
		return nil
	}
	return &PublicKeyPin{
		SchemaVersion: SchemaVersion,
		Domain:        SignatureDomain,
		KeyID:         priv.KeyID,
		Ed25519KeyID:  priv.Ed25519KeyID,
		MLDSA65KeyID:  priv.MLDSA65KeyID,
		Ed25519Pub:    priv.Ed25519Pub,
		MLDSA65Pub:    priv.MLDSA65Pub,
	}
}

// SignHead verifies logPath, dual-signs its current head with Ed25519 + ML-DSA-65,
// writes the detached envelope to opts.SigPath (defaulting to DefaultSigPath(logPath)),
// and returns the SignatureEnvelope.
func SignHead(logPath string, priv *PrivateKeyFile, opts SignOptions) (*SignatureEnvelope, error) {
	if opts.Clock == nil {
		return nil, ErrMissingClock
	}
	if priv == nil {
		return nil, errors.New("evidence: nil signing key")
	}
	vr := Verify(logPath, VerifyOptions{DisableAutoSig: true})
	if !vr.Valid {
		return nil, fmt.Errorf("evidence: refusing to sign invalid log (line %d): %s", vr.FailedLine, vr.Error)
	}
	if vr.Count == 0 {
		return nil, errors.New("evidence: refusing to sign empty log")
	}

	ts := opts.Clock().UTC().Format(time.RFC3339)
	env, err := signPayload(priv, vr.WorkspaceID, vr.HeadSeq, vr.HeadHash, ts)
	if err != nil {
		return nil, err
	}

	sigPath := opts.SigPath
	if sigPath == "" {
		sigPath = DefaultSigPath(logPath)
	}
	if err := SaveSignatureEnvelope(sigPath, env); err != nil {
		return nil, err
	}
	return env, nil
}

// SaveSignatureEnvelope writes a detached SignatureEnvelope JSON file atomically.
func SaveSignatureEnvelope(path string, env *SignatureEnvelope) error {
	if env == nil {
		return errors.New("evidence: nil signature envelope")
	}
	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return fmt.Errorf("evidence: marshal signature envelope: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomic(path, data, 0o644)
}

// LoadSignatureEnvelope reads a detached SignatureEnvelope JSON file with O_NOFOLLOW.
func LoadSignatureEnvelope(path string) (*SignatureEnvelope, error) {
	raw, _, err := readRegularNoFollow(path)
	if err != nil {
		return nil, err
	}
	if err := checkNoDuplicateJSONKeys(raw); err != nil {
		return nil, fmt.Errorf("evidence: signature envelope %s: %w", path, err)
	}
	var env SignatureEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("evidence: parse signature envelope %s: %w", path, err)
	}
	return &env, nil
}

// RotateKeys appends a `key-rotation` event cross-signed by BOTH oldPriv and newPriv (AT-11).
// Verify checks both dual signatures before trusting newPriv for subsequent entries.
func RotateKeys(logPath, workspaceID, actor string, actorKind model.ActorKind, oldPriv, newPriv *PrivateKeyFile, reason string, clock model.Clock) (Record, string, error) {
	if clock == nil {
		return Record{}, "", ErrMissingClock
	}
	if oldPriv == nil || newPriv == nil {
		return Record{}, "", errors.New("evidence: both old and new keys are required for key-rotation")
	}
	if !ValidActorKind(actorKind) {
		return Record{}, "", fmt.Errorf("%w: %q", ErrInvalidActorKind, actorKind)
	}
	if strings.TrimSpace(actor) == "" {
		return Record{}, "", errors.New("evidence: empty actor")
	}
	if strings.TrimSpace(workspaceID) == "" {
		return Record{}, "", errors.New("evidence: empty workspace_id")
	}

	ts := clock().UTC().Format(time.RFC3339)
	newPin := newPriv.PublicPin()
	return appendLocked(logPath, workspaceID, func(seq int64, prevHash string) (Record, error) {
		// Step 1: Build core facts with empty cross-signature placeholders for deterministic binding.
		baseFacts := map[string]any{
			"old_key_id":     oldPriv.KeyID,
			"new_key_id":     newPin.KeyID,
			"new_public_key": newPin,
			"reason":         redactString(reason),
		}
		baseRec := Record{
			SchemaVersion: SchemaVersion,
			WorkspaceID:   workspaceID,
			Seq:           seq,
			PrevHash:      prevHash,
			Time:          ts,
			Actor:         actor,
			ActorKind:     actorKind,
			Type:          model.EvidenceKeyRotation,
			Subject:       newPin.KeyID,
			Facts:         baseFacts,
		}
		rotationHash, err := hashUnsignedRecord(baseRec)
		if err != nil {
			return Record{}, err
		}

		oldEnv, err := signPayload(oldPriv, workspaceID, seq, rotationHash, ts)
		if err != nil {
			return Record{}, fmt.Errorf("evidence: old key sign rotation: %w", err)
		}
		newEnv, err := signPayload(newPriv, workspaceID, seq, rotationHash, ts)
		if err != nil {
			return Record{}, fmt.Errorf("evidence: new key sign rotation: %w", err)
		}

		rec := baseRec
		rec.Facts = map[string]any{
			"old_key_id":     oldPriv.KeyID,
			"new_key_id":     newPin.KeyID,
			"new_public_key": newPin,
			"reason":         redactString(reason),
			"old_signature":  oldEnv,
			"new_signature":  newEnv,
		}
		unsignedHash, err := hashUnsignedRecord(rec)
		if err != nil {
			return Record{}, err
		}
		topEnv, err := signPayload(newPriv, workspaceID, seq, unsignedHash, ts)
		if err != nil {
			return Record{}, fmt.Errorf("evidence: top-level sign rotation: %w", err)
		}
		rec.Signature = topEnv

		return rec, nil
	})
}

// canonicalSignPayload produces the exact domain-separated bytes signed by BOTH Ed25519 and ML-DSA-65.
func canonicalSignPayload(workspaceID string, seq int64, headHash, keyID, ts string) []byte {
	var b strings.Builder
	b.Grow(len(SignatureDomain) + len(workspaceID) + len(headHash) + len(keyID) + len(ts) + 32)
	b.WriteString(SignatureDomain)
	b.WriteByte(0)
	b.WriteString(workspaceID)
	b.WriteByte(0)
	b.WriteString(strconv.FormatInt(seq, 10))
	b.WriteByte(0)
	b.WriteString(headHash)
	b.WriteByte(0)
	b.WriteString(keyID)
	b.WriteByte(0)
	b.WriteString(ts)
	return []byte(b.String())
}

func signPayload(priv *PrivateKeyFile, workspaceID string, seq int64, headHash, ts string) (*SignatureEnvelope, error) {
	edPriv, mlPriv, err := parsePrivateKeys(priv)
	if err != nil {
		return nil, err
	}
	edPub := edPriv.Public().(ed25519.PublicKey)
	mlPub := mlPriv.PublicKey()
	combinedID := ComputeKeyID(edPub, mlPub)
	edKeyID := computeSingleKeyID("ed25519", edPub)
	mlKeyID := computeSingleKeyID("mldsa65", mlPub.Bytes())

	normHead, err := NormalizeHash(headHash)
	if err != nil {
		return nil, err
	}
	payload := canonicalSignPayload(workspaceID, seq, normHead, combinedID, ts)

	edSig := ed25519.Sign(edPriv, payload)
	mlSig, err := mlPriv.SignDeterministic(payload, &mldsa.Options{Context: SignatureDomain})
	if err != nil {
		return nil, fmt.Errorf("evidence: mldsa65 sign: %w", err)
	}

	return &SignatureEnvelope{
		Domain:       SignatureDomain,
		WorkspaceID:  workspaceID,
		Seq:          seq,
		HeadHash:     normHead,
		Time:         ts,
		KeyID:        combinedID,
		Ed25519KeyID: edKeyID,
		MLDSA65KeyID: mlKeyID,
		Ed25519Sig:   base64.StdEncoding.EncodeToString(edSig),
		MLDSA65Sig:   base64.StdEncoding.EncodeToString(mlSig),
	}, nil
}

// VerifyEnvelope verifies BOTH Ed25519 AND ML-DSA-65 signatures (AND-combined) against pin
// and confirms the envelope binds (expectedWorkspaceID, expectedSeq, expectedHash).
func VerifyEnvelope(env *SignatureEnvelope, pin *PublicKeyPin, expectedWorkspaceID string, expectedSeq int64, expectedHash string) error {
	if env == nil {
		return errors.New("evidence: missing signature envelope")
	}
	if pin == nil {
		return errors.New("evidence: missing pinned public key")
	}
	if env.Domain != SignatureDomain {
		return fmt.Errorf("evidence: signature domain mismatch (got %q, want %q)", env.Domain, SignatureDomain)
	}
	if env.WorkspaceID != expectedWorkspaceID {
		return fmt.Errorf("evidence: signature workspace_id mismatch (got %q, want %q)", env.WorkspaceID, expectedWorkspaceID)
	}
	if env.Seq != expectedSeq {
		return fmt.Errorf("evidence: signature seq mismatch (got %d, want %d)", env.Seq, expectedSeq)
	}
	normExpected, err := NormalizeHash(expectedHash)
	if err != nil {
		return err
	}
	normGot, err := NormalizeHash(env.HeadHash)
	if err != nil {
		return fmt.Errorf("evidence: signature head_hash invalid: %w", err)
	}
	if normGot != normExpected {
		return fmt.Errorf("evidence: signature head_hash mismatch (got %s, want %s)", normGot, normExpected)
	}

	edPub, mlPub, err := parsePublicKeys(pin)
	if err != nil {
		return err
	}
	expectedKeyID := ComputeKeyID(edPub, mlPub)
	expectedEdKeyID := computeSingleKeyID("ed25519", edPub)
	expectedMLKeyID := computeSingleKeyID("mldsa65", mlPub.Bytes())

	if env.KeyID != expectedKeyID {
		return fmt.Errorf("evidence: signature key_id mismatch (got %s, want pinned %s)", env.KeyID, expectedKeyID)
	}
	if env.Ed25519KeyID != expectedEdKeyID {
		return fmt.Errorf("evidence: ed25519_key_id mismatch (got %s, want %s)", env.Ed25519KeyID, expectedEdKeyID)
	}
	if env.MLDSA65KeyID != expectedMLKeyID {
		return fmt.Errorf("evidence: mldsa65_key_id mismatch (got %s, want %s)", env.MLDSA65KeyID, expectedMLKeyID)
	}

	// Both signatures MUST be present and valid (AND-combined).
	if env.Ed25519Sig == "" {
		return errors.New("evidence: missing Ed25519 signature (both Ed25519 and ML-DSA-65 required)")
	}
	if env.MLDSA65Sig == "" {
		return errors.New("evidence: missing ML-DSA-65 signature (both Ed25519 and ML-DSA-65 required)")
	}

	edSig, err := base64.StdEncoding.DecodeString(env.Ed25519Sig)
	if err != nil || len(edSig) != ed25519.SignatureSize {
		return errors.New("evidence: invalid Ed25519 signature encoding or length")
	}
	mlSig, err := base64.StdEncoding.DecodeString(env.MLDSA65Sig)
	if err != nil {
		return errors.New("evidence: invalid ML-DSA-65 signature encoding")
	}

	payload := canonicalSignPayload(env.WorkspaceID, env.Seq, normGot, expectedKeyID, env.Time)

	if !ed25519.Verify(edPub, payload, edSig) {
		return errors.New("evidence: Ed25519 signature verification failed")
	}
	if err := mldsa.Verify(mlPub, payload, mlSig, &mldsa.Options{Context: SignatureDomain}); err != nil {
		return fmt.Errorf("evidence: ML-DSA-65 signature verification failed: %w", err)
	}
	return nil
}

func parsePrivateKeys(priv *PrivateKeyFile) (ed25519.PrivateKey, *mldsa.PrivateKey, error) {
	if priv.Domain != SignatureDomain {
		return nil, nil, fmt.Errorf("private key domain mismatch: got %q", priv.Domain)
	}
	edBytes, err := base64.StdEncoding.DecodeString(priv.Ed25519Priv)
	if err != nil || len(edBytes) != ed25519.PrivateKeySize {
		return nil, nil, errors.New("invalid Ed25519 private key bytes")
	}
	mlSeed, err := base64.StdEncoding.DecodeString(priv.MLDSA65Seed)
	if err != nil || len(mlSeed) != mldsa.PrivateKeySize {
		return nil, nil, errors.New("invalid ML-DSA-65 private key seed bytes")
	}
	mlPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mlSeed)
	if err != nil {
		return nil, nil, fmt.Errorf("load ML-DSA-65 private key: %w", err)
	}
	edPriv := ed25519.PrivateKey(edBytes)
	edPub := edPriv.Public().(ed25519.PublicKey)
	mlPub := mlPriv.PublicKey()
	if ComputeKeyID(edPub, mlPub) != priv.KeyID {
		return nil, nil, errors.New("private key key_id does not match public key material")
	}
	return edPriv, mlPriv, nil
}

func parsePublicKeys(pin *PublicKeyPin) (ed25519.PublicKey, *mldsa.PublicKey, error) {
	if pin.Domain != SignatureDomain {
		return nil, nil, fmt.Errorf("public key domain mismatch: got %q", pin.Domain)
	}
	edBytes, err := base64.StdEncoding.DecodeString(pin.Ed25519Pub)
	if err != nil || len(edBytes) != ed25519.PublicKeySize {
		return nil, nil, errors.New("invalid Ed25519 public key bytes")
	}
	mlBytes, err := base64.StdEncoding.DecodeString(pin.MLDSA65Pub)
	if err != nil {
		return nil, nil, errors.New("invalid ML-DSA-65 public key encoding")
	}
	mlPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), mlBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("load ML-DSA-65 public key: %w", err)
	}
	edPub := ed25519.PublicKey(edBytes)
	computed := ComputeKeyID(edPub, mlPub)
	if pin.KeyID != computed {
		return nil, nil, fmt.Errorf("public key_id mismatch (got %s, computed %s)", pin.KeyID, computed)
	}
	return edPub, mlPub, nil
}

func readRegularNoFollow(path string) ([]byte, os.FileMode, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, 0, fmt.Errorf("evidence: open %s: %w", path, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, 0, fmt.Errorf("evidence: stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("evidence: %s is not a regular file", path)
	}
	raw, err := io.ReadAll(f)
	return raw, info.Mode(), err
}
