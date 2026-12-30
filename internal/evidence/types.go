package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kekurttel/lockshift/internal/model"
)

const (
	// SchemaVersion is the canonical schema version for Lockshift evidence records and envelopes.
	SchemaVersion = model.SchemaVersion

	// GenesisDomain domain-separates the genesis prev_hash (spec/11-organisation.md §4.1).
	GenesisDomain = "lockshift-evidence-v1"

	// SignatureDomain domain-separates Ed25519 + ML-DSA-65 dual signatures (spec/11-organisation.md §4.2).
	SignatureDomain = "lockshift-evidence-head-v1"

	// KeyIDPrefix identifies SPKI-derived SHA-256 key IDs.
	KeyIDPrefix = "spki-sha256:"

	// HashPrefix identifies SHA-256 hex digests.
	HashPrefix = "sha256:"

	// MaxJSONDepth bounds nested JSON parsing inside evidence.jsonl lines.
	MaxJSONDepth = 64

	// MaxLineBytes bounds a single JSONL record size (16 MiB) to guard against DoS inputs.
	MaxLineBytes = 16 << 20

	// ForwardClockSkew is the tolerance before emitting a forward-clock sanity warning (spec/11 §4.1).
	ForwardClockSkew = 5 * time.Minute
)

var (
	// ErrMissingClock is returned when an operation requires an injected model.Clock.
	ErrMissingClock = errors.New("evidence: injected model.Clock is required; package never calls time.Now()")

	// ErrInvalidEventType is returned when an evidence event type is outside the canonical enum.
	ErrInvalidEventType = errors.New("evidence: invalid event type")

	// ErrInvalidActorKind is returned when an actor_kind is outside the canonical enum.
	ErrInvalidActorKind = errors.New("evidence: invalid actor_kind")

	// ErrDuplicateKey is returned when any JSON object in a line contains duplicate keys (AT-11).
	ErrDuplicateKey = errors.New("evidence: duplicate JSON key")

	// ErrKeyInsideLockshift is returned when a private key path points inside a .lockshift directory.
	ErrKeyInsideLockshift = errors.New("evidence: private key must live outside .lockshift/")
)

var validEventTypes = map[model.EvidenceType]bool{
	model.EvidenceScan:              true,
	model.EvidenceProbe:             true,
	model.EvidenceRehearsal:         true,
	model.EvidenceRehearsalOverride: true,
	model.EvidenceApproval:          true,
	model.EvidenceOverride:          true,
	model.EvidencePatchCreated:      true,
	model.EvidenceApplied:           true,
	model.EvidenceApplyFailed:       true,
	model.EvidenceRecoveryRequired:  true,
	model.EvidenceRollbackStarted:   true,
	model.EvidenceRolledBack:        true,
	model.EvidenceProof:             true,
	model.EvidenceException:         true,
	model.EvidenceExceptionRevoked:  true,
	model.EvidenceSuppressionAdded:  true,
	model.EvidenceVendorAnswer:      true,
	model.EvidenceProfileChange:     true,
	model.EvidenceSchemaMigrate:     true,
	model.EvidenceKeyRotation:       true,
	model.EvidenceMerge:             true,
}

var validActorKinds = map[model.ActorKind]bool{
	model.ActorMachine:             true,
	model.ActorHuman:               true,
	model.ActorDashboardUnverified: true,
}

// ValidEventType reports whether t is a canonical evidence event type.
func ValidEventType(t model.EvidenceType) bool {
	return validEventTypes[t]
}

// ValidActorKind reports whether k is a canonical actor_kind value.
func ValidActorKind(k model.ActorKind) bool {
	return validActorKinds[k]
}

// GenesisPrevHash computes the domain-separated genesis prev_hash bound to workspaceID.
// Binding seq==1 to workspaceID defeats both oldest-prefix truncation and cross-workspace substitution.
func GenesisPrevHash(workspaceID string) string {
	sum := sha256.New()
	sum.Write([]byte(GenesisDomain))
	sum.Write([]byte{0})
	sum.Write([]byte(workspaceID))
	return HashPrefix + hex.EncodeToString(sum.Sum(nil))
}

// HashLine computes the canonical SHA-256 digest of a raw JSONL line without its trailing LF.
func HashLine(rawWithoutLF []byte) string {
	sum := sha256.Sum256(rawWithoutLF)
	return HashPrefix + hex.EncodeToString(sum[:])
}

// NormalizeHash normalizes a SHA-256 hash anchor string to lowercase "sha256:<64hex>".
func NormalizeHash(h string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(h))
	s = strings.TrimPrefix(s, HashPrefix)
	if len(s) != 64 {
		return "", fmt.Errorf("evidence: invalid sha256 hash length %d (want 64 hex chars)", len(s))
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", fmt.Errorf("evidence: invalid sha256 hash hex: %w", err)
	}
	return HashPrefix + s, nil
}

// LimitationNotice returns the required honest verification limitation statement
// mandated by spec/11-organisation.md §4.4 and spec/14-test-plan.md §9.
func LimitationNotice(headHash string) string {
	if headHash == "" {
		headHash = "<empty>"
	}
	return fmt.Sprintf(
		"This verifies integrity and order of recorded entries up to head %s; it does NOT prove unrecorded events did not occur or that the log was not truncated after %s — compare %s against your externally anchored report or signed git tag.",
		headHash, headHash, headHash,
	)
}

// Record is one append-only line in `.lockshift/evidence.jsonl`.
// It intentionally contains NO self-referential "hash" field; each subsequent line's
// prev_hash is the exact SHA-256 of the raw bytes of the preceding line without LF.
type Record struct {
	SchemaVersion string             `json:"schema_version"`
	WorkspaceID   string             `json:"workspace_id"`
	Seq           int64              `json:"seq"`
	PrevHash      string             `json:"prev_hash"`
	Time          string             `json:"time"`
	Actor         string             `json:"actor"`
	ActorKind     model.ActorKind    `json:"actor_kind"`
	Type          model.EvidenceType `json:"type"`
	Subject       string             `json:"subject"`
	Facts         map[string]any     `json:"facts"`
	Signature     *SignatureEnvelope `json:"signature,omitempty"`
}

// unsignedRecord is the exact field layout hashed and signed for inline record signatures.
type unsignedRecord struct {
	SchemaVersion string             `json:"schema_version"`
	WorkspaceID   string             `json:"workspace_id"`
	Seq           int64              `json:"seq"`
	PrevHash      string             `json:"prev_hash"`
	Time          string             `json:"time"`
	Actor         string             `json:"actor"`
	ActorKind     model.ActorKind    `json:"actor_kind"`
	Type          model.EvidenceType `json:"type"`
	Subject       string             `json:"subject"`
	Facts         map[string]any     `json:"facts"`
}

// SignatureEnvelope holds an AND-combined Ed25519 + ML-DSA-65 signature over a head or record.
// Both signature algorithms MUST verify for the envelope to be valid.
type SignatureEnvelope struct {
	Domain       string `json:"domain"`
	WorkspaceID  string `json:"workspace_id"`
	Seq          int64  `json:"seq"`
	HeadHash     string `json:"head_hash"`
	Time         string `json:"time"`
	KeyID        string `json:"key_id"`
	Ed25519KeyID string `json:"ed25519_key_id"`
	MLDSA65KeyID string `json:"mldsa65_key_id"`
	Ed25519Sig   string `json:"ed25519_sig_b64"`
	MLDSA65Sig   string `json:"mldsa65_sig_b64"`
}

// PrivateKeyFile holds dual private keys stored strictly outside the repository (mode 0600).
type PrivateKeyFile struct {
	SchemaVersion string `json:"schema_version"`
	Domain        string `json:"domain"`
	KeyID         string `json:"key_id"`
	Ed25519KeyID  string `json:"ed25519_key_id"`
	MLDSA65KeyID  string `json:"mldsa65_key_id"`
	Ed25519Priv   string `json:"ed25519_priv_b64"`
	MLDSA65Seed   string `json:"mldsa65_seed_b64"`
	Ed25519Pub    string `json:"ed25519_pub_b64"`
	MLDSA65Pub    string `json:"mldsa65_pub_b64"`
	CreatedAt     string `json:"created_at"`
}

// PublicKeyPin holds the externally pinned dual public keys (`pub.json`).
type PublicKeyPin struct {
	SchemaVersion string `json:"schema_version"`
	Domain        string `json:"domain"`
	KeyID         string `json:"key_id"`
	Ed25519KeyID  string `json:"ed25519_key_id"`
	MLDSA65KeyID  string `json:"mldsa65_key_id"`
	Ed25519Pub    string `json:"ed25519_pub_b64"`
	MLDSA65Pub    string `json:"mldsa65_pub_b64"`
}

// AppendInput specifies the caller-supplied fields for appending a new record.
type AppendInput struct {
	WorkspaceID string
	Actor       string
	ActorKind   model.ActorKind
	Type        model.EvidenceType
	Subject     string
	Facts       map[string]any
}

// KeygenOptions configures dual keypair generation.
type KeygenOptions struct {
	Clock model.Clock
}

// SignOptions configures detached head signing.
type SignOptions struct {
	Clock   model.Clock
	SigPath string // defaults to DefaultSigPath(logPath)
}

// VerifyOptions configures evidence chain verification.
type VerifyOptions struct {
	WorkspaceID    string        // optional expected workspace_id
	PinnedKey      *PublicKeyPin // externally pinned public key
	PinnedKeyPath  string        // path where PinnedKey was loaded from (warn/reject if inside .lockshift/)
	SigPath        string        // optional detached signature path; auto-checked at DefaultSigPath when empty
	DisableAutoSig bool          // set true to ignore default detached signature file
	RequireSigned  bool          // reject unsigned head or stripped signatures (downgrade protection)
	ExpectedHead   string        // optional external anchor head hash (with or without sha256: prefix)
	MinSeq         int64         // optional external anchor minimum seq
	Clock          model.Clock   // optional clock for forward-dated timestamp warning (never calls time.Now())
}

// VerifyResult reports the full outcome of Verify, including honest limitations and notes.
type VerifyResult struct {
	Valid             bool                       `json:"valid"`
	WorkspaceID       string                     `json:"workspace_id,omitempty"`
	Count             int64                      `json:"count"`
	HeadSeq           int64                      `json:"head_seq"`
	HeadHash          string                     `json:"head_hash,omitempty"`
	Signed            bool                       `json:"signed"`
	SignedSeq         int64                      `json:"signed_seq,omitempty"`
	SignatureSource   string                     `json:"signature_source,omitempty"` // "detached" | "inline" | "none"
	ActiveKeyID       string                     `json:"active_key_id,omitempty"`
	KeyRotations      int                        `json:"key_rotations,omitempty"`
	ForkDetected      bool                       `json:"fork_detected,omitempty"`
	FailedLine        int64                      `json:"failed_line,omitempty"`
	Error             string                     `json:"error,omitempty"`
	Notes             []string                   `json:"notes,omitempty"`
	Warnings          []string                   `json:"warnings,omitempty"`
	Limitation        string                     `json:"limitation"`
	EventCounts       map[model.EvidenceType]int `json:"event_counts,omitempty"`
	HasMachineEntries bool                       `json:"has_machine_entries,omitempty"`

	// SignatureUnchecked is set when the hash chain is intact but a signature is present that
	// could not be checked, because no pinned public key was given. Valid is false then.
	SignatureUnchecked bool `json:"signature_unchecked,omitempty"`
}

// GovernanceConflict flags divergent governance events on the same subject across forked branches.
type GovernanceConflict struct {
	Subject     string             `json:"subject"`
	OursSeq     int64              `json:"ours_seq"`
	OursType    model.EvidenceType `json:"ours_type"`
	OursActor   string             `json:"ours_actor"`
	TheirsSeq   int64              `json:"theirs_seq"`
	TheirsType  model.EvidenceType `json:"theirs_type"`
	TheirsActor string             `json:"theirs_actor"`
}

// ForkReport summarizes divergence between two evidence logs.
type ForkReport struct {
	WorkspaceID     string               `json:"workspace_id"`
	Forked          bool                 `json:"forked"`
	FastForward     bool                 `json:"fast_forward"`
	FastForwardSide string               `json:"fast_forward_side,omitempty"` // "ours" | "theirs"
	CommonSeq       int64                `json:"common_seq"`
	CommonHash      string               `json:"common_hash,omitempty"`
	OursHeadSeq     int64                `json:"ours_head_seq"`
	OursHeadHash    string               `json:"ours_head_hash,omitempty"`
	OursTailCount   int                  `json:"ours_tail_count"`
	TheirsHeadSeq   int64                `json:"theirs_head_seq"`
	TheirsHeadHash  string               `json:"theirs_head_hash,omitempty"`
	TheirsTailCount int                  `json:"theirs_tail_count"`
	Conflicts       []GovernanceConflict `json:"conflicts,omitempty"`
}

// MergeOptions configures Merge of two diverged evidence logs.
type MergeOptions struct {
	Actor         string
	ActorKind     model.ActorKind
	Clock         model.Clock
	Signer        *PrivateKeyFile
	PinnedKey     *PublicKeyPin
	RequireSigned bool
	Subject       string
}

// MergeResult reports the outcome of Merge.
type MergeResult struct {
	Fork       ForkReport `json:"fork"`
	Merged     bool       `json:"merged"`
	OutPath    string     `json:"out_path"`
	HeadSeq    int64      `json:"head_seq"`
	HeadHash   string     `json:"head_hash"`
	MergeSeq   int64      `json:"merge_seq,omitempty"`
	Signed     bool       `json:"signed"`
	Limitation string     `json:"limitation"`
}
