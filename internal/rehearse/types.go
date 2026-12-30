package rehearse

import "github.com/kekurttel/lockshift/internal/model"

// IW10 constants per spec/09-rehearsal.md §1.4.
const (
	DefaultMSSBytes        = 1460
	IW10Segments           = 10
	IW10BasisComputed      = "computed, not measured"
	DefaultStage           = StageAllow
	DefaultSplitDelayMS    = 5
	DropLargeHelloCutoff   = 1400
	UnobservedClientCaveat = "Rehearsal cannot observe real client populations (old mobile OSes, corporate TLS-inspecting proxies, embedded IoT). Enable group-logging telemetry snippets (§6) plus TLS handshake error counters before disabling classical fallback."
)

// Stage represents the rollout stage evaluated by the verdict engine (spec/09 §4).
type Stage string

const (
	StageObserve Stage = "observe"
	StageAllow   Stage = "allow"
	StagePrefer  Stage = "prefer"
	StageDisable Stage = "disable"
)

// Valid reports whether s is a supported rehearsal rollout stage.
func (s Stage) Valid() bool {
	switch s {
	case StageObserve, StageAllow, StagePrefer, StageDisable:
		return true
	default:
		return false
	}
}

// Verdict represents the explicit go / go with conditions / stop gate decision.
type Verdict string

const (
	VerdictGo               Verdict = "go"
	VerdictGoWithConditions Verdict = "go with conditions"
	VerdictStop             Verdict = "stop"
)

// GroupMode specifies how the loopback server configures TLS key-exchange groups.
type GroupMode string

const (
	GroupModeHybridPreferred GroupMode = "hybrid-preferred" // Tiered '/': X25519MLKEM768 preferred via HRR over X25519
	GroupModeHybridSupported GroupMode = "hybrid-supported" // Flat ':': X25519MLKEM768 accepted, X25519 stays without HRR
	GroupModeHybridOnly      GroupMode = "hybrid-only"      // Only X25519MLKEM768 accepted
	GroupModeClassicalOnly   GroupMode = "classical-only"   // X25519 / P-256 / P-384 only
	GroupModeCNSAHybrid      GroupMode = "cnsa-hybrid"      // SecP384r1MLKEM1024 only (4589)
	GroupModeCNSAPure        GroupMode = "cnsa-pure"        // MLKEM1024 only (514)
)

// CertProfile identifies an ephemeral in-memory certificate type for loopback servers.
type CertProfile string

const (
	CertRSA2048     CertProfile = "rsa-2048"
	CertECDSAP256   CertProfile = "ecdsa-p256"
	CertECDSAP384   CertProfile = "ecdsa-p384"
	CertMLDSA44     CertProfile = "mldsa-44"
	CertMLDSA65     CertProfile = "mldsa-65"
	CertMLDSA87     CertProfile = "mldsa-87"
	CertP384MLDSA65 CertProfile = "p384-mldsa-65"
)

// ServerConfig describes one loopback TLS server posture (before/baseline or after/planned).
type ServerConfig struct {
	Label       string      `json:"label"`
	GroupMode   GroupMode   `json:"group_mode"`
	MinVersion  uint16      `json:"min_version"`
	MaxVersion  uint16      `json:"max_version"`
	AllowRSAKT  bool        `json:"allow_rsa_kt"`
	AllowTLS11  bool        `json:"allow_tls11"`
	AllowDHE    bool        `json:"allow_dhe,omitempty"`
	AcceptDraft bool        `json:"accept_draft_kyber,omitempty"`
	Accept512   bool        `json:"accept_mlkem512,omitempty"`
	CertProfile CertProfile `json:"cert_profile"`
	GroupSource string      `json:"group_source,omitempty"` // config directive the groups were read from; empty = assumed
	ChainLength int         `json:"chain_length"`           // 1 = self-signed leaf, 2 = CA+leaf, 3 = root+intermediate+leaf
}

// TLSAlert records a numeric TLS alert code and RFC 8446 name.
type TLSAlert struct {
	Code uint8  `json:"code"`
	Name string `json:"name"`
}

// ClientResult captures the outcome of one client profile run against a loopback server.
type ClientResult struct {
	Profile              string    `json:"profile"`
	Result               string    `json:"result"`             // ok | fail | unexpected-ok | skipped
	Expected             string    `json:"expected,omitempty"` // ok | reject | optional
	TLSAlert             *TLSAlert `json:"tls_alert"`
	NegotiatedVersion    string    `json:"negotiated_version,omitempty"`
	NegotiatedGroup      string    `json:"negotiated_group,omitempty"`
	NegotiatedGroupID    uint16    `json:"negotiated_group_id,omitempty"`
	HRRTriggered         bool      `json:"hrr_triggered"`
	ClientHelloBytes     int       `json:"client_hello_bytes"`
	ClientHello2Bytes    int       `json:"client_hello2_bytes,omitempty"`
	ServerFlightBytes    int       `json:"server_flight_bytes"`
	BytesSent            int       `json:"bytes_sent"`
	BytesReceived        int       `json:"bytes_received"`
	RoundTripsMeasured   int       `json:"round_trips_measured"`
	ExtraRTTIW10Computed int       `json:"extra_rtt_iw10_computed"`
	ExtraRTTIW10Basis    string    `json:"extra_rtt_iw10_basis"`
	Detail               string    `json:"detail,omitempty"`
}

// SplitCutResult records one ClientHello TCP segmentation test.
type SplitCutResult struct {
	CutBytes          int    `json:"cut_bytes"`
	Passed            bool   `json:"passed"`
	NegotiatedVersion string `json:"negotiated_version,omitempty"`
	NegotiatedGroup   string `json:"negotiated_group,omitempty"`
	NegotiatedGroupID uint16 `json:"negotiated_group_id,omitempty"`
	Detail            string `json:"detail,omitempty"`
}

// SplitHelloResult summarizes all fragmented ClientHello/CH2/server-flight tests.
type SplitHelloResult struct {
	CutsBytes          []int            `json:"cuts_bytes"`
	CH2AndServerFlight bool             `json:"ch2_and_server_flight"`
	AllPassed          bool             `json:"all_passed"`
	Results            []SplitCutResult `json:"results"`
}

// MiddleboxSelfTest verifies the probe classifies fault-injection proxies accurately.
// Evaluated separately from target verdict per spec/09 §4 / OP-16 so go remains reachable.
type MiddleboxSelfTest struct {
	DropLargeHelloClassifiedAs string `json:"drop_large_hello_classified_as"`
	DropLargeHelloPassed       bool   `json:"drop_large_hello_passed"`
	RSTLargeHelloClassifiedAs  string `json:"rst_large_hello_classified_as,omitempty"`
	RSTLargeHelloPassed        bool   `json:"rst_large_hello_passed,omitempty"`
	LBAlternatingClassifiedAs  string `json:"lb_alternating_classified_as,omitempty"`
	LBAlternatingPassed        bool   `json:"lb_alternating_passed,omitempty"`
	Passed                     bool   `json:"passed"`
	Detail                     string `json:"detail,omitempty"`
}

// BudgetStatus represents a size-budget evaluation outcome.
type BudgetStatus string

const (
	BudgetOK       BudgetStatus = "ok"
	BudgetWarn     BudgetStatus = "warn"
	BudgetFail     BudgetStatus = "fail"
	BudgetQuestion BudgetStatus = "question"
)

// SizeBudget records one checked byte limit against projected PQC artifact size.
type SizeBudget struct {
	Surface        string       `json:"surface"`
	Algorithm      string       `json:"algorithm,omitempty"`
	LimitBytes     int          `json:"limit_bytes"`
	LimitSource    string       `json:"limit_source"` // "config" | "default, not found in repo" | "n/a"
	ProjectedBytes int          `json:"projected_bytes"`
	Status         BudgetStatus `json:"status"`
	Note           string       `json:"note"`
}

// SQLColumnCheck specifies a database column width to test against PQC byte sizes.
type SQLColumnCheck struct {
	Table       string `json:"table,omitempty"`
	Column      string `json:"column"`
	Type        string `json:"type"` // e.g. BINARY(256), VARBINARY(1024), VARCHAR(512)
	WidthBytes  int    `json:"width_bytes"`
	IsText      bool   `json:"is_text"` // true = base64url encoded (ceil(raw*4/3))
	LimitSource string `json:"limit_source,omitempty"`
	Algorithm   string `json:"algorithm,omitempty"` // optional: defaults to ML-KEM-768 + ML-DSA-65
}

// HeaderLimitOverrides carries optional limits parsed from the user's own config files.
type HeaderLimitOverrides struct {
	CookieLimitBytes        int `json:"cookie_limit_bytes,omitempty"`
	NginxClientHeaderBytes  int `json:"nginx_client_header_bytes,omitempty"`
	NginxProxyBufferBytes   int `json:"nginx_proxy_buffer_bytes,omitempty"`
	ApacheFieldSizeBytes    int `json:"apache_field_size_bytes,omitempty"`
	NodeMaxHeaderBytes      int `json:"node_max_header_bytes,omitempty"`
	HAProxyBufSizeBytes     int `json:"haproxy_bufsize_bytes,omitempty"`
	EnvoyMaxHeaderBytes     int `json:"envoy_max_header_bytes,omitempty"`
	AWSALBSingleHeaderBytes int `json:"aws_alb_single_header_bytes,omitempty"`
}

// BudgetRequest drives CheckSizeBudgets.
type BudgetRequest struct {
	JWTAlgorithms     []string             `json:"jwt_algorithms,omitempty"`
	CookieName        string               `json:"cookie_name,omitempty"`
	CookieAttrs       string               `json:"cookie_attrs,omitempty"`
	JWTHeaderBytes    int                  `json:"jwt_header_bytes,omitempty"`
	JWTPayloadBytes   int                  `json:"jwt_payload_bytes,omitempty"`
	SQLColumns        []SQLColumnCheck     `json:"sql_columns,omitempty"`
	Overrides         HeaderLimitOverrides `json:"overrides,omitempty"`
	IncludeUDPMTU     bool                 `json:"include_udp_mtu,omitempty"`
	ClientHelloBytes  int                  `json:"client_hello_bytes,omitempty"`
	IncludeHardwareQs bool                 `json:"include_hardware_qs,omitempty"`
}

// MachineTuple records the exact execution environment for speed benchmarks.
type MachineTuple struct {
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	NumCPU    int    `json:"num_cpu"`
	GoVersion string `json:"go_version"`
	Timestamp string `json:"timestamp"`
}

// OpTiming captures measured median, p95, and throughput for a single crypto operation.
type OpTiming struct {
	Algorithm  string  `json:"algorithm"`
	Operation  string  `json:"operation"`
	Iterations int     `json:"iterations"`
	MedianUS   float64 `json:"median_us"`
	P95US      float64 `json:"p95_us"`
	OpsPerSec  float64 `json:"ops_per_sec"`
}

// HandshakeTiming captures measured loopback TLS 1.3 handshake performance.
type HandshakeTiming struct {
	Label      string  `json:"label"`
	Group      string  `json:"group"`
	Cert       string  `json:"cert"`
	Iterations int     `json:"iterations"`
	MedianMS   float64 `json:"median_ms"`
	P95MS      float64 `json:"p95_ms"`
	RPS        float64 `json:"rps"`
}

// SpeedReport holds the full output of RunSpeedBenchmark.
type SpeedReport struct {
	SchemaVersion string            `json:"schema_version"`
	Machine       MachineTuple      `json:"machine"`
	Ops           []OpTiming        `json:"ops"`
	Handshakes    []HandshakeTiming `json:"handshakes"`
}

// TelemetrySnippet holds one production-safe server telemetry snippet.
type TelemetrySnippet struct {
	Server      string `json:"server"`
	Title       string `json:"title"`
	Snippet     string `json:"snippet"`
	Notes       string `json:"notes"`
	AggregateSh string `json:"aggregate_cmd,omitempty"`
}

// BackPatchCheck is the caller's result of applying the drafted back.patch in memory.
type BackPatchCheck string

const (
	BackPatchNone     BackPatchCheck = ""         // no back.patch drafted, or not checked
	BackPatchRestores BackPatchCheck = "restores" // every file is byte-identical again
	BackPatchFails    BackPatchCheck = "fails"
)

// RehearsalRequest configures a full rehearsal run.
type RehearsalRequest struct {
	ID                string
	StepID            string
	Stage             Stage
	Baseline          ServerConfig
	Planned           ServerConfig
	Budget            BudgetRequest
	MSSBytes          int
	DisallowRSAKT     bool
	RequireCNSAHybrid bool
	RequireCNSAPure   bool
	CheckRollback     bool
	Recipe            string // recipe of the step, to say what a TLS lab cannot show for it
	BackPatch         BackPatchCheck
	UnpatchedGroups   string // where today's weaker group list is, when no patch for it is drafted yet
	SkipMiddlebox     bool
	SplitDelayMS      int
	Clock             model.Clock
	ToolVersion       string
}

// RehearsalReport matches spec/09-rehearsal.md §5 (`.lockshift/rehearsals/<id>.json`).
type RehearsalReport struct {
	SchemaVersion     string             `json:"schema_version"`
	ID                string             `json:"id"`
	StepID            string             `json:"step_id"`
	Stage             Stage              `json:"stage"`
	Timestamp         string             `json:"timestamp"`
	ToolVersion       string             `json:"tool_version"`
	GoVersion         string             `json:"go_version"`
	Verdict           Verdict            `json:"verdict"`
	StopReasons       []string           `json:"stop_reasons,omitempty"`
	Conditions        []string           `json:"conditions,omitempty"`
	BaselineVerdict   string             `json:"baseline_probe_verdict,omitempty"`
	PlannedVerdict    string             `json:"planned_probe_verdict,omitempty"`
	BaselineClients   []ClientResult     `json:"baseline_clients"`
	PlannedClients    []ClientResult     `json:"planned_clients"`
	CertChainDERBytes int                `json:"cert_chain_der_bytes,omitempty"`
	ExtraRTTIW10      int                `json:"extra_rtt_iw10_computed"`
	ExtraRTTIW10Basis string             `json:"extra_rtt_iw10_basis"`
	SplitHello        SplitHelloResult   `json:"split_hello"`
	MiddleboxSelfTest *MiddleboxSelfTest `json:"middlebox_self_test,omitempty"`
	SizeBudgets       []SizeBudget       `json:"size_budgets"`
	RollbackVerified  bool               `json:"rollback_verified"`
	RollbackBasis     string             `json:"rollback_basis"`
	PlannedGroupMode  GroupMode          `json:"planned_group_mode"`
	PlannedSource     string             `json:"planned_group_source"`
	TelemetrySnippets []TelemetrySnippet `json:"telemetry_snippets,omitempty"`
	UnobservedNotice  string             `json:"unobserved_notice"`
}
