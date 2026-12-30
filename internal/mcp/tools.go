package mcp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kekurttel/lockshift/internal/evidence"
	"github.com/kekurttel/lockshift/internal/fix"
	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/plan"
	"github.com/kekurttel/lockshift/internal/probe"
	"github.com/kekurttel/lockshift/internal/rehearse"
	"github.com/kekurttel/lockshift/internal/report"
	"github.com/kekurttel/lockshift/internal/risk"
	"github.com/kekurttel/lockshift/internal/scan"
)

type toolHandler func(ctx context.Context, args json.RawMessage) *ToolCallResult

type registeredTool struct {
	def     Tool
	handler toolHandler
}

var (
	reNginxCurveDir = regexp.MustCompile(`(?im)^\s*ssl_ecdh_curve\s+([^;]+);`)
	reGoModLine     = regexp.MustCompile(`(?m)^go\s+(\d+)\.(\d+)`)
	reGoDebugOff    = regexp.MustCompile(`tlsmlkem\s*=\s*0`)
	reGoTLS12Max    = regexp.MustCompile(`MaxVersion\s*:\s*tls\.VersionTLS12`)
	reGoCurvePrefs  = regexp.MustCompile(`CurvePreferences\s*:`)
	reGoMLKEMCurve  = regexp.MustCompile(`tls\.X25519MLKEM768`)
	reSSHKex        = regexp.MustCompile(`(?im)^\s*KexAlgorithms\s+(.+)$`)
	reALBPolicy     = regexp.MustCompile(`(?m)ssl_policy\s*=\s*"([^"]+)"`)
)

func (s *Server) registerTools() {
	list := []registeredTool{
		{
			def: Tool{
				Name: "lockshift_agent_contract",
				Description: "Return Lockshift's machine-readable agent capability contract, exit codes, enums, JSON shapes, and safety rules. " +
					"Read-only; no workspace mutation or network calls. Note: apply --yes, back --yes, --confirm-irreversible, and probe --confirm " +
					"are NEVER exposed via MCP and require explicit CLI/human confirmation.",
				InputSchema: objectSchema(map[string]any{
					"lang": map[string]any{"type": "string", "enum": []string{"en", "tr"}, "description": "Output language (en or tr)."},
				}, nil),
			},
			handler: s.toolAgentContract,
		},
		{
			def: Tool{
				Name: "lockshift_scan",
				Description: "Run a static local repository scan (no network calls, never executes scanned code) and write .lockshift/inventory.json. " +
					"Any optional path argument is strictly confined inside the workspace root. Always surface coverage.complete=false gaps to the user.",
				InputSchema: objectSchema(map[string]any{
					"path":     map[string]any{"type": "string", "description": "Optional relative path inside the workspace root to scan (default: workspace root)."},
					"repo_id":  map[string]any{"type": "string", "description": "Repository identifier (default: default)."},
					"system":   map[string]any{"type": "string", "description": "System identifier (default: default)."},
					"scope":    map[string]any{"type": "string", "enum": []string{"prod", "all"}, "description": "Scope filter (default: prod)."},
					"excludes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional glob patterns to exclude."},
				}, nil),
			},
			handler: s.toolScan,
		},
		{
			def: Tool{
				Name:        "lockshift_map",
				Description: "Read .lockshift/inventory.json and inspect discovered crypto assets, coverage gaps (not_covered=true), posture conflicts, filters, or group counts. Read-only.",
				InputSchema: objectSchema(map[string]any{
					"not_covered": map[string]any{"type": "boolean", "description": "Return coverage gaps instead of assets."},
					"filter":      map[string]any{"type": "string", "description": "Filter expression field=value (classical|quantum|kind|use|state|scope|posture|system|family)."},
					"group_by":    map[string]any{"type": "string", "description": "Group asset counts by system|kind|state|family|use|quantum|classical."},
					"conflicts":   map[string]any{"type": "boolean", "description": "Show posture conflicts only."},
					"system":      map[string]any{"type": "string", "description": "Comma-separated system filter."},
					"scope":       map[string]any{"type": "string", "enum": []string{"prod", "all"}, "description": "Scope filter (default: prod)."},
				}, nil),
			},
			handler: s.toolMap,
		},
		{
			def: Tool{
				Name:        "lockshift_risk",
				Description: "Evaluate and rank cryptographic inventory risks using separate Mosca clocks (read-later vs forge-later) and operational PKI deadlines. Read-only.",
				InputSchema: objectSchema(map[string]any{
					"scope":    map[string]any{"type": "string", "enum": []string{"prod", "all"}, "description": "Scope filter (default: prod)."},
					"profiles": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional profile IDs overriding workspace.yaml."},
					"as_of":    map[string]any{"type": "string", "description": "Optional evaluation date YYYY-MM-DD (UTC)."},
					"lang":     map[string]any{"type": "string", "enum": []string{"en", "tr"}, "description": "Output language."},
					"lane":     map[string]any{"type": "string", "description": "Optional lane filter."},
					"band":     map[string]any{"type": "string", "enum": []string{"now", "next", "later", "watch"}, "description": "Optional Mosca band filter."},
					"system":   map[string]any{"type": "string", "description": "Optional comma-separated system filter."},
				}, nil),
			},
			handler: s.toolRisk,
		},
		{
			def: Tool{
				Name:        "lockshift_plan",
				Description: "Build a dependency-ordered PQC migration plan with waves and step metadata from .lockshift/inventory.json, preserving hand-edited comments and fields in .lockshift/plan.yaml.",
				InputSchema: objectSchema(map[string]any{
					"scope":    map[string]any{"type": "string", "enum": []string{"prod", "all"}, "description": "Scope filter (default: prod)."},
					"profiles": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional profile IDs."},
					"as_of":    map[string]any{"type": "string", "description": "Optional evaluation date YYYY-MM-DD (UTC)."},
					"lang":     map[string]any{"type": "string", "enum": []string{"en", "tr"}, "description": "Output language."},
					"wave":     map[string]any{"type": "integer", "description": "Optional wave number filter for returned view."},
					"owner":    map[string]any{"type": "string", "description": "Optional owner filter for returned view."},
					"format":   map[string]any{"type": "string", "enum": []string{"json", "md", "md-issues", "text", "yaml"}, "description": "Output format (default: json)."},
					"save":     map[string]any{"type": "boolean", "description": "Persist full plan to .lockshift/plan.yaml (default: true)."},
				}, nil),
			},
			handler: s.toolPlan,
		},
		{
			def: Tool{
				Name:        "lockshift_explain",
				Description: "Explain a TLS group ID, algorithm name/OID, recipe ID, compliance profile ID, or PQC concept from Lockshift's embedded knowledge base. Read-only, no network.",
				InputSchema: objectSchema(map[string]any{
					"id":   map[string]any{"type": "string", "description": "Algorithm, numeric TLS group ID (e.g. 4588), recipe ID, profile ID, or concept term."},
					"lang": map[string]any{"type": "string", "enum": []string{"en", "tr"}, "description": "Output language."},
				}, []string{"id"}),
			},
			handler: s.toolExplain,
		},
		{
			def: Tool{
				Name:        "lockshift_rehearse",
				Description: "Run a loopback-only TLS rehearsal with client matrix, ClientHello fragmentation, and size-budget checks (or local speed benchmark when speed=true). Never contacts external hosts.",
				InputSchema: objectSchema(map[string]any{
					"step_id":      map[string]any{"type": "string", "description": "Optional plan step ID to rehearse."},
					"stage":        map[string]any{"type": "string", "enum": []string{"observe", "allow", "prefer", "disable"}, "description": "Rollout stage (default: prefer)."},
					"config_path":  map[string]any{"type": "string", "description": "Optional config file path strictly inside workspace root."},
					"mss":          map[string]any{"type": "integer", "description": "TCP MSS bytes for IW10 calculation (default: 1460)."},
					"no_middlebox": map[string]any{"type": "boolean", "description": "Skip fault-injection middlebox self-tests."},
					"speed":        map[string]any{"type": "boolean", "description": "Run local crypto + loopback TLS 1.3 speed benchmark when no step_id/config_path is given."},
				}, nil),
			},
			handler: s.toolRehearse,
		},
		{
			def: Tool{
				Name: "lockshift_fix",
				Description: "Draft forward.patch, back.patch, and README.md under .lockshift/patches/<step-id>/ ONLY (.patch draft only; never modifies target source/config files). " +
					"Patch application (lockshift apply --yes), rollback (lockshift back --yes), and irreversible actions (--confirm-irreversible) " +
					"are NEVER exposed via MCP and require explicit CLI/human confirmation.",
				InputSchema: objectSchema(map[string]any{
					"step_id": map[string]any{"type": "string", "description": "Plan step ID slug from .lockshift/plan.yaml."},
					"stage":   map[string]any{"type": "string", "enum": []string{"observe", "allow", "prefer", "disable"}, "description": "Rollout stage (default: prefer)."},
					"dry_run": map[string]any{"type": "boolean", "description": "Include sanitized forward.patch/back.patch previews in the response (draft bundle is written under .lockshift/patches/<step-id>/ only; target files are never modified)."},
				}, []string{"step_id"}),
			},
			handler: s.toolFix,
		},
		{
			def: Tool{
				Name:        "lockshift_prove",
				Description: "Re-scan the workspace statically and check target files (plus any locally confirmed workspace hosts only; 0 packets sent to unconfirmed hosts) to verify pre or post migration posture.",
				InputSchema: objectSchema(map[string]any{
					"step_id": map[string]any{"type": "string", "description": "Plan step ID slug from .lockshift/plan.yaml."},
					"expect":  map[string]any{"type": "string", "enum": []string{"pre", "post"}, "description": "Expected posture state (default: post)."},
					"scope":   map[string]any{"type": "string", "enum": []string{"prod", "all"}, "description": "Scope filter (default: prod)."},
					"system":  map[string]any{"type": "string", "description": "System identifier for re-scan (default: default)."},
				}, []string{"step_id"}),
			},
			handler: s.toolProve,
		},
		{
			def: Tool{
				Name:        "lockshift_evidence_verify",
				Description: "Verify the append-only SHA-256 hash chain in .lockshift/evidence.jsonl and optionally check an externally pinned dual signature (Ed25519 + ML-DSA-65). Read-only.",
				InputSchema: objectSchema(map[string]any{
					"pubkey_path":    map[string]any{"type": "string", "description": "Optional path to externally pinned pub.json (must reside OUTSIDE the workspace root)."},
					"sig_path":       map[string]any{"type": "string", "description": "Optional detached signature envelope path (confined inside workspace root)."},
					"expected_head":  map[string]any{"type": "string", "description": "Optional expected head hash anchor."},
					"min_seq":        map[string]any{"type": "integer", "description": "Optional minimum sequence anchor."},
					"require_signed": map[string]any{"type": "boolean", "description": "Fail verification if log is unsigned or downgraded."},
				}, nil),
			},
			handler: s.toolEvidenceVerify,
		},
		{
			def: Tool{
				Name:        "lockshift_report_cbom",
				Description: "Export CycloneDX 1.6 or 1.7 CBOM JSON from .lockshift/inventory.json (with optional strict mode companion coverage JSON). Read-only.",
				InputSchema: objectSchema(map[string]any{
					"version":    map[string]any{"type": "string", "enum": []string{"1.6", "1.7"}, "description": "CycloneDX version (default: 1.6)."},
					"extensions": map[string]any{"type": "boolean", "description": "Include lockshift:* properties (default: true)."},
					"strict":     map[string]any{"type": "boolean", "description": "Strict CycloneDX without lockshift:* properties; includes companion coverage JSON."},
				}, nil),
			},
			handler: s.toolReportCBOM,
		},
		{
			def: Tool{
				Name: "lockshift_probe",
				Description: "Probe a single target endpoint ONLY if it is already confirmed in the local user-bound confirmation store. " +
					"Unconfirmed hosts return a structured error with packets_sent=false (0 network packets sent). " +
					"Host confirmation (lockshift probe --confirm) is NEVER exposed via MCP and requires explicit CLI/human confirmation.",
				InputSchema: objectSchema(map[string]any{
					"host":             map[string]any{"type": "string", "description": "Target host:port (or hostname when port is provided separately)."},
					"port":             map[string]any{"type": "integer", "description": "Optional port (1-65535) if host omits :port."},
					"protocol":         map[string]any{"type": "string", "description": "Protocol: tls (default), ssh, or STARTTLS protocol (smtp|imap|pop3|ldap|postgresql|mysql|ftp|xmpp)."},
					"sni":              map[string]any{"type": "string", "description": "Optional SNI override."},
					"with_certs":       map[string]any{"type": "boolean", "description": "Capture TLS certificate chain (default: true)."},
					"verify_stability": map[string]any{"type": "boolean", "description": "Run 3x stability check."},
					"timeout_seconds":  map[string]any{"type": "integer", "description": "Per-host timeout in seconds (1-60, default: 15)."},
				}, []string{"host"}),
			},
			handler: s.toolProbe,
		},
	}

	sort.Slice(list, func(i, j int) bool { return list[i].def.Name < list[j].def.Name })
	s.tools = make([]Tool, 0, len(list))
	s.handlers = make(map[string]toolHandler, len(list))
	for _, rt := range list {
		s.tools = append(s.tools, rt.def)
		s.handlers[rt.def.Name] = rt.handler
	}
}

func objectSchema(props map[string]any, required []string) map[string]any {
	s := map[string]any{
		"type":                 "object",
		"properties":           props,
		"additionalProperties": false,
	}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func decodeArgs(raw json.RawMessage, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func (s *Server) toolAgentContract(_ context.Context, raw json.RawMessage) *ToolCallResult {
	var args struct {
		Lang string `json:"lang"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolErrorResult("invalid_arguments", err.Error(), nil)
	}
	lang := s.lang
	if args.Lang == "en" || args.Lang == "tr" {
		lang = args.Lang
	}
	if s.contractFn != nil {
		return toolJSONResult(s.contractFn(lang, s.root), false)
	}
	return toolJSONResult(map[string]any{
		"contract":                     "lockshift-agent-v1",
		"version":                      s.toolVersion,
		"workspace":                    s.root,
		"lang":                         lang,
		"scan_makes_no_network_calls":  true,
		"never_executes_scanned_code":  true,
		"mcp_write_scope":              "scan inventory, optional plan.yaml, patch draft bundles under .lockshift/patches/ only",
		"never_exposed_via_mcp":        []string{"apply --yes", "back --yes", "--confirm-irreversible", "probe --confirm"},
		"requires_human_confirmation":  "Applying patches, rolling back, irreversible actions, and confirming probe targets require explicit CLI/human confirmation.",
		"available_mcp_tools_category": "read/plan/patch-draft",
	}, false)
}

func (s *Server) toolScan(ctx context.Context, raw json.RawMessage) *ToolCallResult {
	var args struct {
		Path     string   `json:"path"`
		RepoID   string   `json:"repo_id"`
		System   string   `json:"system"`
		Scope    string   `json:"scope"`
		Excludes []string `json:"excludes"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolErrorResult("invalid_arguments", err.Error(), nil)
	}
	scanRoot := s.root
	if strings.TrimSpace(args.Path) != "" {
		abs, _, err := confinePath(s.root, args.Path)
		if err != nil {
			return toolErrorResult("path_confined", err.Error(), nil)
		}
		fi, err := os.Stat(abs)
		if err != nil || !fi.IsDir() {
			return toolErrorResult("invalid_path", fmt.Sprintf("%s is not a directory", args.Path), nil)
		}
		scanRoot = abs
	}
	scope := args.Scope
	if scope == "" {
		scope = "prod"
	}
	if scope != "prod" && scope != "all" {
		return toolErrorResult("invalid_arguments", "scope must be prod or all", nil)
	}
	repoID := args.RepoID
	if repoID == "" {
		repoID = "default"
	}
	sys := args.System
	if sys == "" {
		sys = "default"
	}
	wsID := workspaceIDFromRoot(s.root)

	inv, err := scan.New().Scan(ctx, scan.Options{
		Root:        scanRoot,
		WorkspaceID: wsID,
		RepoID:      repoID,
		System:      sys,
		ToolVersion: s.toolVersion,
		Excludes:    args.Excludes,
		Scope:       scope,
		OStores:     false,
		Timeout:     5 * time.Minute,
		Clock:       s.clock,
	})
	if err != nil {
		return toolErrorResult("scan_failed", err.Error(), nil)
	}
	if _, err := ensureLockshiftDir(s.root); err != nil {
		return toolErrorResult("workspace_error", err.Error(), nil)
	}
	kept := keepImportedAndProbed(s.root, inv)
	invBytes, err := model.MarshalInventory(inv)
	if err != nil {
		return toolErrorResult("marshal_error", err.Error(), nil)
	}
	if err := writeFileConfinedAtomic(s.root, ".lockshift/inventory.json", invBytes, 0o644); err != nil {
		return toolErrorResult("save_inventory_failed", err.Error(), nil)
	}
	return toolJSONResult(map[string]any{
		"inventory":             inv,
		"kept_imported_probed":  kept,
		"coverage_complete":     inv.Coverage.Complete,
		"network_calls_made":    0,
		"executed_scanned_code": false,
	}, false)
}

var mapFilterFields = map[string]bool{
	"classical": true, "quantum": true, "kind": true, "use": true,
	"state": true, "scope": true, "posture": true, "system": true, "family": true,
}

var mapGroupFields = map[string]bool{
	"system": true, "kind": true, "state": true, "family": true,
	"use": true, "quantum": true, "classical": true,
}

func (s *Server) toolMap(_ context.Context, raw json.RawMessage) *ToolCallResult {
	var args struct {
		NotCovered bool   `json:"not_covered"`
		Filter     string `json:"filter"`
		GroupBy    string `json:"group_by"`
		Conflicts  bool   `json:"conflicts"`
		System     string `json:"system"`
		Scope      string `json:"scope"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolErrorResult("invalid_arguments", err.Error(), nil)
	}
	scope := args.Scope
	if scope == "" {
		scope = "prod"
	}
	if scope != "prod" && scope != "all" {
		return toolErrorResult("invalid_arguments", "scope must be prod or all", nil)
	}
	if args.Filter != "" {
		k, _, ok := strings.Cut(args.Filter, "=")
		if !ok || !mapFilterFields[strings.ToLower(strings.TrimSpace(k))] {
			return toolErrorResult("invalid_arguments", fmt.Sprintf("invalid filter %q", args.Filter), nil)
		}
	}
	if args.GroupBy != "" && !mapGroupFields[strings.ToLower(strings.TrimSpace(args.GroupBy))] {
		return toolErrorResult("invalid_arguments", fmt.Sprintf("unsupported group_by %q", args.GroupBy), nil)
	}
	inv, err := loadInventoryConfined(s.root)
	if err != nil {
		return toolErrorResult("inventory_unavailable", fmt.Sprintf("load inventory: %v (run lockshift_scan first)", err), nil)
	}
	if args.NotCovered {
		return toolJSONResult(inv.Coverage, false)
	}
	sysFilter := splitCSVSet(args.System)
	filtered := make([]model.Asset, 0, len(inv.Assets))
	for _, a := range inv.Assets {
		if scope != "all" && a.Scope != "" && a.Scope != model.ScopeProd {
			continue
		}
		if len(sysFilter) > 0 && !sysFilter[a.System] {
			continue
		}
		if args.Conflicts && (a.Conflict == nil || *a.Conflict == "") {
			continue
		}
		if args.Filter != "" && !matchesMapFilter(a, args.Filter) {
			continue
		}
		filtered = append(filtered, a)
	}
	if args.GroupBy != "" {
		counts := make(map[string]int)
		gf := strings.ToLower(strings.TrimSpace(args.GroupBy))
		for _, a := range filtered {
			counts[mapGroupKey(a, gf)]++
		}
		return toolJSONResult(map[string]any{
			"group_by":          gf,
			"counts":            counts,
			"total_assets":      len(filtered),
			"coverage_complete": inv.Coverage.Complete,
		}, false)
	}
	return toolJSONResult(map[string]any{
		"assets":            filtered,
		"total_assets":      len(filtered),
		"coverage_complete": inv.Coverage.Complete,
	}, false)
}

func matchesMapFilter(a model.Asset, expr string) bool {
	k, v, ok := strings.Cut(expr, "=")
	if !ok {
		return true
	}
	k, v = strings.ToLower(strings.TrimSpace(k)), strings.ToLower(strings.TrimSpace(v))
	switch k {
	case "classical":
		return strings.ToLower(string(a.Classical)) == v
	case "quantum":
		return strings.ToLower(string(a.Quantum)) == v
	case "kind":
		return strings.ToLower(string(a.Kind)) == v
	case "use":
		return strings.ToLower(string(a.Use)) == v
	case "state":
		return strings.ToLower(string(a.State)) == v
	case "scope":
		return strings.ToLower(string(a.Scope)) == v
	case "posture":
		return strings.ToLower(string(a.Posture)) == v
	case "system":
		return strings.ToLower(a.System) == v
	case "family":
		return strings.ToLower(a.Algorithm.Family) == v
	default:
		return true
	}
}

func mapGroupKey(a model.Asset, field string) string {
	switch field {
	case "system":
		return a.System
	case "kind":
		return string(a.Kind)
	case "state":
		return string(a.State)
	case "family":
		return a.Algorithm.Family
	case "use":
		return string(a.Use)
	case "quantum":
		return string(a.Quantum)
	case "classical":
		return string(a.Classical)
	default:
		return a.System
	}
}

func (s *Server) toolRisk(_ context.Context, raw json.RawMessage) *ToolCallResult {
	var args struct {
		Scope    string   `json:"scope"`
		Profiles []string `json:"profiles"`
		AsOf     string   `json:"as_of"`
		Lang     string   `json:"lang"`
		Lane     string   `json:"lane"`
		Band     string   `json:"band"`
		System   string   `json:"system"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolErrorResult("invalid_arguments", err.Error(), nil)
	}
	scope := args.Scope
	if scope == "" {
		scope = "prod"
	}
	if scope != "prod" && scope != "all" {
		return toolErrorResult("invalid_arguments", "scope must be prod or all", nil)
	}
	if args.AsOf != "" {
		if _, err := time.Parse("2006-01-02", args.AsOf); err != nil {
			return toolErrorResult("invalid_arguments", "as_of must be YYYY-MM-DD", nil)
		}
	}
	lang := s.lang
	if args.Lang == "en" || args.Lang == "tr" {
		lang = args.Lang
	}
	inv, err := loadInventoryConfined(s.root)
	if err != nil {
		return toolErrorResult("inventory_unavailable", fmt.Sprintf("load inventory: %v (run lockshift_scan first)", err), nil)
	}
	ws, _, err := loadWorkspaceIfExists(s.root)
	if err != nil {
		return toolErrorResult("workspace_error", err.Error(), nil)
	}
	db, err := kb.Default()
	if err != nil {
		return toolErrorResult("kb_error", err.Error(), nil)
	}
	rep, err := risk.Evaluate(inv, ws, db, risk.Options{
		Clock:           s.clock,
		AsOf:            args.AsOf,
		Profiles:        args.Profiles,
		Lang:            lang,
		IncludeAllScope: scope == "all",
	})
	if err != nil {
		return toolErrorResult("risk_failed", err.Error(), nil)
	}
	if args.System != "" || args.Lane != "" || args.Band != "" {
		sysFilter := splitCSVSet(args.System)
		lf := strings.ToLower(strings.TrimSpace(args.Lane))
		bf := strings.ToLower(strings.TrimSpace(args.Band))
		filtered := make([]risk.Item, 0, len(rep.Items))
		counts := make(map[risk.Lane]int)
		for _, it := range rep.Items {
			if len(sysFilter) > 0 && !sysFilter[it.System] {
				continue
			}
			if lf != "" && strings.ToLower(string(it.Lane)) != lf {
				continue
			}
			if bf != "" && strings.ToLower(string(it.Band)) != bf {
				continue
			}
			filtered = append(filtered, it)
			counts[it.Lane]++
		}
		rep.Items = filtered
		rep.LaneCounts = counts
	}
	return toolJSONResult(rep, false)
}

func (s *Server) toolPlan(_ context.Context, raw json.RawMessage) *ToolCallResult {
	var args struct {
		Scope    string   `json:"scope"`
		Profiles []string `json:"profiles"`
		AsOf     string   `json:"as_of"`
		Lang     string   `json:"lang"`
		Wave     int      `json:"wave"`
		Owner    string   `json:"owner"`
		Format   string   `json:"format"`
		Save     *bool    `json:"save"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolErrorResult("invalid_arguments", err.Error(), nil)
	}
	scope := args.Scope
	if scope == "" {
		scope = "prod"
	}
	if scope != "prod" && scope != "all" {
		return toolErrorResult("invalid_arguments", "scope must be prod or all", nil)
	}
	if args.AsOf != "" {
		if _, err := time.Parse("2006-01-02", args.AsOf); err != nil {
			return toolErrorResult("invalid_arguments", "as_of must be YYYY-MM-DD", nil)
		}
	}
	outFmt := strings.ToLower(args.Format)
	if outFmt == "" {
		outFmt = "json"
	}
	switch outFmt {
	case "json", "md", "md-issues", "text", "yaml":
	default:
		return toolErrorResult("invalid_arguments", fmt.Sprintf("unsupported format %q", args.Format), nil)
	}
	lang := s.lang
	if args.Lang == "en" || args.Lang == "tr" {
		lang = args.Lang
	}
	inv, err := loadInventoryConfined(s.root)
	if err != nil {
		return toolErrorResult("inventory_unavailable", fmt.Sprintf("load inventory: %v (run lockshift_scan first)", err), nil)
	}
	ws, _, err := loadWorkspaceIfExists(s.root)
	if err != nil {
		return toolErrorResult("workspace_error", err.Error(), nil)
	}
	exc, err := loadExceptionsIfExists(s.root)
	if err != nil {
		return toolErrorResult("exceptions_error", err.Error(), nil)
	}
	db, err := kb.Default()
	if err != nil {
		return toolErrorResult("kb_error", err.Error(), nil)
	}
	var existingYAML []byte
	if b, rerr := readFileConfined(s.root, ".lockshift/plan.yaml", maxWorkspaceFileBytes); rerr == nil {
		existingYAML = b
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return toolErrorResult("plan_read_failed", rerr.Error(), nil)
	}
	rep, err := risk.Evaluate(inv, ws, db, risk.Options{
		Clock:           s.clock,
		AsOf:            args.AsOf,
		Profiles:        args.Profiles,
		Lang:            lang,
		IncludeAllScope: scope == "all",
	})
	if err != nil {
		return toolErrorResult("risk_failed", err.Error(), nil)
	}
	res, err := plan.Build(rep, ws, exc, db, plan.Options{
		Clock:        s.clock,
		AsOf:         args.AsOf,
		ExistingPlan: existingYAML,
		Lang:         lang,
	})
	if err != nil {
		return toolErrorResult("plan_failed", err.Error(), nil)
	}
	shouldSave := args.Save == nil || *args.Save
	if shouldSave {
		if _, err := ensureLockshiftDir(s.root); err != nil {
			return toolErrorResult("workspace_error", err.Error(), nil)
		}
		merged, err := plan.MergeYAMLPreserving(existingYAML, &res.Plan)
		if err != nil {
			return toolErrorResult("plan_save_failed", err.Error(), nil)
		}
		if err := writeFileConfinedAtomic(s.root, ".lockshift/plan.yaml", merged, 0o644); err != nil {
			return toolErrorResult("plan_save_failed", err.Error(), nil)
		}
		existingYAML = merged
	}

	display := res
	if args.Wave > 0 || args.Owner != "" {
		cp := *res
		cp.Plan = res.Plan
		cp.Plan.Steps = nil
		own := strings.ToLower(strings.TrimSpace(args.Owner))
		for _, st := range res.Plan.Steps {
			if args.Wave > 0 && st.Wave != args.Wave {
				continue
			}
			if own != "" && strings.ToLower(st.Owner) != own {
				continue
			}
			cp.Plan.Steps = append(cp.Plan.Steps, st)
		}
		display = &cp
	}

	switch outFmt {
	case "json":
		return toolJSONResult(display, false)
	case "md":
		return toolJSONResult(map[string]any{"format": "md", "saved": shouldSave, "content": plan.FormatMarkdown(display, lang)}, false)
	case "md-issues":
		return toolJSONResult(map[string]any{"format": "md-issues", "saved": shouldSave, "content": plan.FormatIssuesMarkdown(display, lang)}, false)
	case "yaml":
		rendered, err := plan.MergeYAMLPreserving(existingYAML, &display.Plan)
		if err != nil {
			return toolErrorResult("plan_render_failed", err.Error(), nil)
		}
		return toolJSONResult(map[string]any{"format": "yaml", "saved": shouldSave, "content": string(rendered)}, false)
	default:
		return toolJSONResult(map[string]any{"format": "text", "saved": shouldSave, "content": plan.FormatText(display, lang)}, false)
	}
}

type explainTermInfo struct {
	Title   string
	Summary string
	URL     string
	Prov    string
}

var mcpExplainTerms = map[string]explainTermInfo{
	"two-clocks": {
		Title:   "Two Clocks (read-later vs forge-later)",
		Summary: "Confidentiality (HNDL / read-later) depends on data retention S plus migration time M: Q - today - M - S. Authenticity (forge-later) depends on verification horizon V plus M: Q - today - M - V. Lockshift never collapses them into one score.",
		URL:     "https://csrc.nist.gov/pubs/ir/8547/ipd",
		Prov:    "official",
	},
	"hndl": {
		Title:   "Harvest Now, Decrypt Later (read-later)",
		Summary: "Encrypted traffic or archives captured today can be decrypted once a cryptographically relevant quantum computer exists. Prioritize internet-facing key exchange and long-retention encrypted data.",
		URL:     "https://csrc.nist.gov/pubs/ir/8547/ipd",
		Prov:    "official",
	},
	"mosca": {
		Title:   "Mosca Inequality (X + Y > Z)",
		Summary: "Migration is urgent when data shelf life (S or V) plus migration duration (M) exceeds time until quantum threat (Q - today). Lockshift reports slack_years = Q - today - M - horizon.",
		URL:     "https://csrc.nist.gov/pubs/ir/8547/ipd",
		Prov:    "official",
	},
	"hrr": {
		Title:   "TLS 1.3 HelloRetryRequest",
		Summary: "When a client's key_share does not match a server's preferred hybrid group (e.g. X25519MLKEM768), the server sends HelloRetryRequest, adding one extra round trip.",
		URL:     "https://www.rfc-editor.org/rfc/rfc8446",
		Prov:    "official",
	},
}

func (s *Server) toolExplain(_ context.Context, raw json.RawMessage) *ToolCallResult {
	var args struct {
		ID   string `json:"id"`
		Lang string `json:"lang"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolErrorResult("invalid_arguments", err.Error(), nil)
	}
	query := strings.TrimSpace(args.ID)
	if query == "" {
		return toolErrorResult("invalid_arguments", "id is required", nil)
	}
	db, err := kb.Default()
	if err != nil {
		return toolErrorResult("kb_error", err.Error(), nil)
	}
	checked := db.CheckedDate().Format("2006-01-02")

	if n, err := strconv.Atoi(query); err == nil {
		if alg, ok := db.AlgorithmByTLSGroup(n); ok {
			return toolJSONResult(map[string]any{"kind": "algorithm", "checked": checked, "entry": alg}, false)
		}
	}
	if alg, ok := db.Algorithm(query); ok {
		return toolJSONResult(map[string]any{"kind": "algorithm", "checked": checked, "entry": alg}, false)
	}
	if rec, ok := db.Recipe(query); ok {
		return toolJSONResult(map[string]any{"kind": "recipe", "checked": checked, "entry": rec}, false)
	}
	if prof, ok := db.Profile(query); ok {
		return toolJSONResult(map[string]any{"kind": "profile", "checked": checked, "entry": prof}, false)
	}
	if ti, ok := mcpExplainTerms[strings.ToLower(query)]; ok {
		return toolJSONResult(map[string]any{
			"kind":       "concept",
			"id":         query,
			"title":      ti.Title,
			"summary":    ti.Summary,
			"checked":    checked,
			"provenance": ti.Prov,
			"sources":    []kb.SourceRef{{URL: ti.URL, Checked: checked, Confidence: kb.Confidence(ti.Prov)}},
		}, false)
	}
	return toolErrorResult("not_found", fmt.Sprintf("no KB entry found for %q", query), map[string]any{
		"hint": "try a numeric TLS group ID (e.g. 4588), algorithm name (e.g. X25519MLKEM768), recipe ID, profile ID (e.g. baseline-nist), or concept (two-clocks, hndl, mosca, hrr)",
	})
}

func (s *Server) toolRehearse(ctx context.Context, raw json.RawMessage) *ToolCallResult {
	var args struct {
		StepID      string `json:"step_id"`
		Stage       string `json:"stage"`
		ConfigPath  string `json:"config_path"`
		MSS         int    `json:"mss"`
		NoMiddlebox bool   `json:"no_middlebox"`
		Speed       bool   `json:"speed"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolErrorResult("invalid_arguments", err.Error(), nil)
	}
	stage := rehearse.Stage(strings.ToLower(strings.TrimSpace(args.Stage)))
	if stage == "" {
		stage = rehearse.DefaultStage
	}
	if !stage.Valid() {
		return toolErrorResult("invalid_arguments", fmt.Sprintf("invalid stage %q", args.Stage), nil)
	}
	mss := args.MSS
	if mss <= 0 {
		mss = rehearse.DefaultMSSBytes
	}

	if args.Speed && args.StepID == "" && args.ConfigPath == "" {
		sp, err := rehearse.RunSpeedBenchmark(rehearse.SpeedOptions{
			WarmupOps:  3,
			Iterations: 20,
			Clock:      s.clock,
		})
		if err != nil {
			return toolErrorResult("speed_failed", err.Error(), nil)
		}
		return toolJSONResult(sp, false)
	}

	stepID := strings.TrimSpace(args.StepID)
	if stepID != "" {
		if err := fix.ValidateSlug(stepID); err != nil {
			return toolErrorResult("invalid_step_id", err.Error(), nil)
		}
		if p, _, err := findPlanStep(s.root, stepID); err != nil && p != nil && args.ConfigPath == "" {
			return toolErrorResult("step_not_found", err.Error(), nil)
		}
	} else {
		stepID = "default"
	}

	baseline := rehearse.ServerConfig{
		Label:       "baseline",
		GroupMode:   rehearse.GroupModeClassicalOnly,
		MinVersion:  tls.VersionTLS12,
		MaxVersion:  tls.VersionTLS13,
		CertProfile: rehearse.CertECDSAP384,
		ChainLength: 2,
	}
	planned := rehearse.ServerConfig{
		Label:       "planned",
		GroupMode:   rehearse.GroupModeHybridPreferred,
		MinVersion:  tls.VersionTLS12,
		MaxVersion:  tls.VersionTLS13,
		CertProfile: rehearse.CertECDSAP384,
		ChainLength: 2,
	}
	if stage == rehearse.StageDisable {
		planned.GroupMode = rehearse.GroupModeHybridOnly
	}
	recipe := ""
	if strings.TrimSpace(args.ConfigPath) != "" {
		rawCfg, err := readFileConfined(s.root, args.ConfigPath, maxConfigFileBytes)
		if err != nil {
			return toolErrorResult("config_read_failed", err.Error(), nil)
		}
		rehearse.ApplyGroupConfig(&planned, string(rawCfg), args.ConfigPath)
	} else if stepID != "default" {
		if _, st, err := findPlanStep(s.root, stepID); err == nil && st != nil {
			recipe = st.Recipe
			if inv, ierr := loadInventoryConfined(s.root); ierr == nil {
				for _, rel := range stepRepoFilesFromInventory(s.root, st, inv) {
					if data, rerr := readFileConfined(s.root, rel, maxConfigFileBytes); rerr == nil {
						rehearse.ApplyGroupConfig(&baseline, string(data), rel)
						rehearse.ApplyGroupConfig(&planned, string(data), rel)
						break
					}
				}
			}
		}
	}

	rCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	rep, err := rehearse.RunRehearsal(rCtx, rehearse.RehearsalRequest{
		StepID:        stepID,
		Stage:         stage,
		Baseline:      baseline,
		Planned:       planned,
		MSSBytes:      mss,
		Recipe:        recipe,
		SkipMiddlebox: args.NoMiddlebox,
		Clock:         s.clock,
		ToolVersion:   s.toolVersion,
	})
	if err != nil {
		return toolErrorResult("rehearse_failed", err.Error(), nil)
	}
	return toolJSONResult(rep, false)
}

func (s *Server) toolFix(_ context.Context, raw json.RawMessage) *ToolCallResult {
	var args struct {
		StepID string `json:"step_id"`
		Stage  string `json:"stage"`
		DryRun bool   `json:"dry_run"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolErrorResult("invalid_arguments", err.Error(), nil)
	}
	stepID := strings.TrimSpace(args.StepID)
	if err := fix.ValidateSlug(stepID); err != nil {
		return toolErrorResult("invalid_step_id", err.Error(), nil)
	}
	stage := strings.ToLower(strings.TrimSpace(args.Stage))
	if stage == "" {
		stage = fix.StagePrefer
	}
	if err := fix.ValidateStage(stage); err != nil {
		return toolErrorResult("invalid_stage", err.Error(), nil)
	}
	_, step, err := findPlanStep(s.root, stepID)
	if err != nil {
		return toolErrorResult("step_not_found", fmt.Sprintf("%v (run lockshift_plan first)", err), nil)
	}
	inv, err := loadInventoryConfined(s.root)
	if err != nil {
		return toolErrorResult("inventory_unavailable", fmt.Sprintf("load inventory: %v (run lockshift_scan first)", err), nil)
	}
	files := stepRepoFilesFromInventory(s.root, step, inv)

	// Writes draft patch bundle ONLY under .lockshift/patches/<step-id>/.
	// Never modifies target source/config files, plan.yaml, or evidence.jsonl.
	res, err := fix.Generate(fix.GenerateOptions{
		RepoRoot: s.root,
		StepID:   stepID,
		RecipeID: step.Recipe,
		Stage:    stage,
		Files:    files,
		Notes:    step.Notes,
		Clock:    s.clock,
		Check:    scan.NewServerCheck(s.root),
	})
	if err != nil {
		return toolErrorResult("fix_failed", err.Error(), nil)
	}
	payload := map[string]any{
		"bundle":                     res,
		"patch_draft_only":           true,
		"target_files_modified":      false,
		"apply_requires_human_cli":   true,
		"human_confirmation_message": "Patch bundle drafted only (.patch). Applying patches (lockshift apply --yes), rolling back (lockshift back --yes), and irreversible actions (--confirm-irreversible) require explicit CLI/human confirmation and are never executed via MCP.",
	}
	if args.DryRun {
		payload["forward_patch_preview"] = fix.SanitizeTerminalMultiline(string(res.ForwardPatch))
		payload["back_patch_preview"] = fix.SanitizeTerminalMultiline(string(res.BackPatch))
	}
	return toolJSONResult(payload, false)
}

type proofCheck struct {
	Target string `json:"target"`
	Kind   string `json:"kind"`
	Expect string `json:"expect"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

func (s *Server) toolProve(ctx context.Context, raw json.RawMessage) *ToolCallResult {
	var args struct {
		StepID string `json:"step_id"`
		Expect string `json:"expect"`
		Scope  string `json:"scope"`
		System string `json:"system"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolErrorResult("invalid_arguments", err.Error(), nil)
	}
	stepID := strings.TrimSpace(args.StepID)
	if err := fix.ValidateSlug(stepID); err != nil {
		return toolErrorResult("invalid_step_id", err.Error(), nil)
	}
	expect := strings.ToLower(strings.TrimSpace(args.Expect))
	if expect == "" {
		expect = "post"
	}
	if expect != "pre" && expect != "post" {
		return toolErrorResult("invalid_arguments", "expect must be pre or post", nil)
	}
	scope := args.Scope
	if scope == "" {
		scope = "prod"
	}
	if scope != "prod" && scope != "all" {
		return toolErrorResult("invalid_arguments", "scope must be prod or all", nil)
	}
	sys := args.System
	if sys == "" {
		sys = "default"
	}

	_, step, err := findPlanStep(s.root, stepID)
	if err != nil {
		return toolErrorResult("step_not_found", fmt.Sprintf("%v (run lockshift_plan first)", err), nil)
	}
	prevInv, err := loadInventoryConfined(s.root)
	if err != nil {
		return toolErrorResult("inventory_unavailable", fmt.Sprintf("load inventory: %v (run lockshift_scan first)", err), nil)
	}
	ws, _, err := loadWorkspaceIfExists(s.root)
	if err != nil {
		return toolErrorResult("workspace_error", err.Error(), nil)
	}

	targetFiles := stepRepoFilesFromInventory(s.root, step, prevInv)
	patchRel := ".lockshift/patches/" + stepID + "/forward.patch"
	if fwdBytes, rerr := readFileConfined(s.root, patchRel, maxWorkspaceFileBytes); rerr == nil && len(bytes.TrimSpace(fwdBytes)) > 0 {
		if pfs, perr := fix.ParseUnifiedDiff(fwdBytes); perr == nil {
			seen := make(map[string]bool, len(targetFiles))
			for _, f := range targetFiles {
				seen[f] = true
			}
			for _, pf := range pfs {
				if !seen[pf.RelPath] {
					seen[pf.RelPath] = true
					targetFiles = append(targetFiles, pf.RelPath)
				}
			}
			sort.Strings(targetFiles)
		}
	}

	wsID := workspaceIDFromRoot(s.root)
	newInv, err := scan.New().Scan(ctx, scan.Options{
		Root:        s.root,
		WorkspaceID: wsID,
		RepoID:      "default",
		System:      sys,
		ToolVersion: s.toolVersion,
		Scope:       scope,
		OStores:     false,
		Timeout:     5 * time.Minute,
		Clock:       s.clock,
	})
	if err != nil {
		return toolErrorResult("prove_scan_failed", err.Error(), nil)
	}

	var checks []proofCheck
	allPassed := true
	incomplete := !newInv.Coverage.Complete
	judged := 0
	for _, rel := range targetFiles {
		data, rerr := readFileConfined(s.root, rel, 8<<20)
		if rerr != nil {
			checks = append(checks, proofCheck{Target: rel, Kind: "file", Expect: expect, Passed: false, Detail: rerr.Error()})
			allPassed = false
			continue
		}
		ok, post, detail := evaluateFilePostureForProof(rel, data, expect)
		if post != "unclassified" {
			judged++
		}
		checks = append(checks, proofCheck{Target: rel, Kind: "file", Expect: expect, Passed: ok, Detail: detail})
		if !ok {
			allPassed = false
		}
	}

	// Only re-probe locally confirmed hosts; NEVER send packets to unconfirmed hosts.
	liveProbed := 0
	if ws != nil && len(ws.Hosts) > 0 {
		store, stErr := s.openConfirmationStore()
		if stErr == nil {
			wsKey := store.WorkspaceKey(wsID, s.root)
			db, _ := kb.Default()
			prober := probe.NewProber(store)
			for _, h := range ws.Hosts {
				hp := h.Protocol
				if hp == "" {
					hp = "tls"
				}
				if _, confirmed := store.IsConfirmed(wsKey, h.Address, h.Port, hp, h.SNI); !confirmed {
					continue
				}
				r, perr := prober.ProbeHost(ctx, h, probe.ProbeOptions{
					WorkspaceKey: wsKey,
					WorkspaceID:  wsID,
					Clock:        s.clock,
					HostTimeout:  probe.DefaultHostTimeout,
					WithCerts:    true,
					KB:           db,
				})
				targetName := net.JoinHostPort(h.Address, strconv.Itoa(h.Port))
				if perr != nil {
					incomplete = true
					allPassed = false
					checks = append(checks, proofCheck{Target: targetName, Kind: "host", Expect: expect, Passed: false, Detail: perr.Error()})
					continue
				}
				liveProbed++
				if r.TLS != nil {
					p := model.Posture(r.TLS.Verdict)
					isHybrid := p == model.PostureHybridPreferred || p == model.PostureHybridOnly || p == model.PostureCNSAHybridOnly || p == model.PostureCNSAPureOnly
					ok := (expect == "post" && isHybrid) || (expect == "pre" && !isHybrid)
					checks = append(checks, proofCheck{Target: targetName, Kind: "host", Expect: expect, Passed: ok, Detail: r.TLS.FormatTLSSummary()})
					if !ok {
						allPassed = false
					}
				}
			}
		}
	}
	if judged+liveProbed == 0 {
		allPassed = false
	}
	return toolJSONResult(map[string]any{
		"step_id":           stepID,
		"expect":            expect,
		"passed":            allPassed,
		"coverage_complete": !incomplete,
		"live_probed":       liveProbed,
		"checks":            checks,
	}, false)
}

func evaluateFilePostureForProof(relPath string, data []byte, expect string) (passed bool, posture string, detail string) {
	text := string(data)
	base := strings.ToLower(filepath.Base(relPath))
	ext := strings.ToLower(filepath.Ext(relPath))

	if ext != ".go" && base != "go.mod" && !reNginxCurveDir.MatchString(text) {
		var cfg rehearse.ServerConfig
		rehearse.ApplyGroupConfig(&cfg, text, relPath)
		if cfg.GroupSource != "" {
			on := cfg.GroupMode != rehearse.GroupModeClassicalOnly && cfg.GroupMode != rehearse.GroupModeHybridSupported
			detail = fmt.Sprintf("%s: %s", cfg.GroupSource, cfg.GroupMode)
			if expect == "post" {
				return on, string(cfg.GroupMode), detail
			}
			return cfg.GroupMode == rehearse.GroupModeClassicalOnly, string(cfg.GroupMode), detail
		}
	}
	if m := reSSHKex.FindStringSubmatch(text); m != nil && (strings.Contains(base, "sshd_config") || strings.Contains(base, "ssh_config")) {
		on := strings.Contains(m[1], "mlkem768") || strings.Contains(m[1], "mlkem1024") || strings.Contains(m[1], "sntrup761")
		return on == (expect == "post"), fmt.Sprintf("ssh-hybrid=%v", on), "KexAlgorithms " + strings.TrimSpace(m[1])
	}
	if m := reALBPolicy.FindAllStringSubmatch(text, -1); m != nil && ext == ".tf" {
		on := true
		for _, p := range m {
			on = on && strings.Contains(p[1], "-PQ-")
		}
		return on == (expect == "post"), fmt.Sprintf("alb-pq-policy=%v", on), "ssl_policy " + m[0][1]
	}
	switch {
	case base == "go.mod":
		m := reGoModLine.FindStringSubmatch(text)
		hasOff := reGoDebugOff.MatchString(text)
		if m != nil {
			maj, min := 0, 0
			_, _ = fmt.Sscanf(m[1], "%d", &maj)
			_, _ = fmt.Sscanf(m[2], "%d", &min)
			isHybridGo := (maj > 1 || (maj == 1 && min >= 24)) && !hasOff
			post := fmt.Sprintf("go-%d.%d-pre-hybrid", maj, min)
			if isHybridGo {
				post = "go-hybrid-enabled"
			}
			return isHybridGo == (expect == "post"), post, fmt.Sprintf("go %d.%d (tlsmlkem=0=%v)", maj, min, hasOff)
		}
		return false, "unknown", "no go version directive found in go.mod"
	case ext == ".go":
		hasMax12 := reGoTLS12Max.MatchString(text)
		hasDebugOff := reGoDebugOff.MatchString(text)
		hasCurvePrefs := reGoCurvePrefs.MatchString(text)
		hasMLKEM := reGoMLKEMCurve.MatchString(text)
		isPost := !hasMax12 && !hasDebugOff && (!hasCurvePrefs || hasMLKEM)
		post := "go-tls-classical-pinned"
		if isPost {
			post = "go-tls-hybrid-capable"
		}
		return isPost == (expect == "post"), post, fmt.Sprintf("max_tls12=%v, tlsmlkem_off=%v, curve_prefs=%v, has_mlkem768=%v", hasMax12, hasDebugOff, hasCurvePrefs, hasMLKEM)
	case strings.Contains(base, "nginx") || ext == ".conf":
		if m := reNginxCurveDir.FindStringSubmatch(text); m != nil {
			val := strings.Trim(strings.TrimSpace(m[1]), `"'`)
			upper := strings.ToUpper(val)
			hasHybrid := strings.Contains(upper, "X25519MLKEM768") || strings.Contains(upper, "4588")
			isTiered := hasHybrid && (strings.Contains(val, "/") || !strings.Contains(val, ":"))
			switch {
			case isTiered && strings.Contains(val, "/"):
				posture = string(model.PostureHybridPreferred)
			case isTiered:
				posture = string(model.PostureHybridOnly)
			case hasHybrid:
				posture = string(model.PostureHybridSupported)
			default:
				posture = string(model.PostureClassicalOnly)
			}
			detail = "ssl_ecdh_curve " + val
			if expect == "post" {
				return isTiered, posture, detail
			}
			return !hasHybrid, posture, detail
		}
		return false, "unclassified", "no recognized ssl_ecdh_curve directive"
	default:
		return true, "unclassified", "not evaluated automatically"
	}
}

func (s *Server) toolEvidenceVerify(_ context.Context, raw json.RawMessage) *ToolCallResult {
	var args struct {
		PubkeyPath    string `json:"pubkey_path"`
		SigPath       string `json:"sig_path"`
		ExpectedHead  string `json:"expected_head"`
		MinSeq        int64  `json:"min_seq"`
		RequireSigned bool   `json:"require_signed"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolErrorResult("invalid_arguments", err.Error(), nil)
	}
	logPath, _, err := confinePath(s.root, ".lockshift/evidence.jsonl")
	if err != nil {
		return toolErrorResult("path_confined", err.Error(), nil)
	}
	opts := evidence.VerifyOptions{
		ExpectedHead:  strings.TrimSpace(args.ExpectedHead),
		MinSeq:        args.MinSeq,
		RequireSigned: args.RequireSigned,
		Clock:         s.clock,
	}
	if strings.TrimSpace(args.PubkeyPath) != "" {
		pinPath := strings.TrimSpace(args.PubkeyPath)
		if insideDir(s.root, pinPath) {
			return toolErrorResult("pubkey_inside_workspace",
				"refusing to trust a pinned public key inside the workspace; keep pub.json outside the repository", nil)
		}
		pin, err := evidence.LoadPublicKeyPin(pinPath)
		if err != nil {
			return toolErrorResult("pubkey_load_failed", err.Error(), nil)
		}
		opts.PinnedKey = pin
		opts.PinnedKeyPath = pinPath
	}
	if strings.TrimSpace(args.SigPath) != "" {
		sigAbs, _, err := confinePath(s.root, args.SigPath)
		if err != nil {
			return toolErrorResult("path_confined", err.Error(), nil)
		}
		opts.SigPath = sigAbs
	}
	vr := evidence.Verify(logPath, opts)
	return toolJSONResult(vr, !vr.Valid)
}

func (s *Server) toolReportCBOM(_ context.Context, raw json.RawMessage) *ToolCallResult {
	var args struct {
		Version    string `json:"version"`
		Extensions *bool  `json:"extensions"`
		Strict     bool   `json:"strict"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolErrorResult("invalid_arguments", err.Error(), nil)
	}
	ver := report.CBOMVersion(args.Version)
	if ver == "" {
		ver = report.CBOMVersion16
	}
	if ver != report.CBOMVersion16 && ver != report.CBOMVersion17 {
		return toolErrorResult("invalid_arguments", "version must be 1.6 or 1.7", nil)
	}
	ext := true
	if args.Extensions != nil {
		ext = *args.Extensions
	}
	inv, err := loadInventoryConfined(s.root)
	if err != nil {
		return toolErrorResult("inventory_unavailable", fmt.Sprintf("load inventory: %v (run lockshift_scan first)", err), nil)
	}
	res, err := report.ExportCBOM(inv, report.CBOMOptions{
		Version:     ver,
		Extensions:  ext && !args.Strict,
		Strict:      args.Strict,
		ToolVersion: s.toolVersion,
	})
	if err != nil {
		return toolErrorResult("cbom_export_failed", err.Error(), nil)
	}
	var cbomDoc any
	if err := json.Unmarshal(res.CBOMJSON, &cbomDoc); err != nil {
		return toolErrorResult("cbom_parse_failed", err.Error(), nil)
	}
	payload := map[string]any{
		"cbom":              cbomDoc,
		"strict":            args.Strict,
		"unmappable_fields": res.UnmappableFields,
	}
	if len(res.CompanionCoverage) > 0 {
		var compDoc any
		if err := json.Unmarshal(res.CompanionCoverage, &compDoc); err == nil {
			payload["companion_coverage"] = compDoc
		}
	}
	return toolJSONResult(payload, false)
}

func (s *Server) openConfirmationStore() (*model.ConfirmationStore, error) {
	if s.confirmCfg != nil {
		cfg := *s.confirmCfg
		if cfg.Clock == nil {
			cfg.Clock = s.clock
		}
		if len(cfg.ForbiddenRoots) == 0 {
			cfg.ForbiddenRoots = []string{s.root}
		}
		return model.OpenConfirmationStore(cfg)
	}
	return model.OpenConfirmationStore(model.ConfirmationConfig{
		IgnoreXDG:      s.ignoreXDG,
		ForbiddenRoots: []string{s.root},
		Clock:          s.clock,
	})
}

func (s *Server) toolProbe(ctx context.Context, raw json.RawMessage) *ToolCallResult {
	var args struct {
		Host            string `json:"host"`
		Port            int    `json:"port"`
		Protocol        string `json:"protocol"`
		SNI             string `json:"sni"`
		WithCerts       *bool  `json:"with_certs"`
		VerifyStability bool   `json:"verify_stability"`
		TimeoutSeconds  int    `json:"timeout_seconds"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolErrorResult("invalid_arguments", err.Error(), nil)
	}
	rawHost := strings.TrimSpace(args.Host)
	if rawHost == "" {
		return toolErrorResult("invalid_arguments", "host is required", nil)
	}
	host := rawHost
	port := args.Port
	if h, pStr, err := net.SplitHostPort(rawHost); err == nil {
		p, perr := strconv.Atoi(pStr)
		if perr != nil || p < 1 || p > 65535 {
			return toolErrorResult("invalid_arguments", fmt.Sprintf("invalid port in host %q", rawHost), nil)
		}
		host, port = h, p
	}
	if port < 1 || port > 65535 {
		return toolErrorResult("invalid_arguments", "valid port (1-65535) is required in host:port or port", nil)
	}
	if err := probe.ValidateHostOrSNI(host); err != nil {
		return toolErrorResult("invalid_host", err.Error(), map[string]any{"packets_sent": false})
	}
	sni := strings.TrimSpace(args.SNI)
	if sni != "" {
		if err := probe.ValidateHostOrSNI(sni); err != nil {
			return toolErrorResult("invalid_sni", err.Error(), map[string]any{"packets_sent": false})
		}
	}
	proto := strings.ToLower(strings.TrimSpace(args.Protocol))
	if proto == "" {
		proto = "tls"
	}

	store, err := s.openConfirmationStore()
	if err != nil {
		return toolErrorResult("confirmation_store_error", err.Error(), map[string]any{"packets_sent": false})
	}
	wsID := workspaceIDFromRoot(s.root)
	wsKey := store.WorkspaceKey(wsID, s.root)

	// Hard safety invariant: check local confirmation BEFORE DNS resolution or any socket call.
	if _, confirmed := store.IsConfirmed(wsKey, host, port, proto, sni); !confirmed {
		target := net.JoinHostPort(host, strconv.Itoa(port))
		confirmCmd := fmt.Sprintf("lockshift --workspace %s probe --host %s --confirm", s.root, target)
		if proto != "tls" {
			if probe.IsSTARTTLSProtocol(proto) {
				confirmCmd += " --starttls " + proto
			} else {
				confirmCmd += " --protocol " + proto
			}
		}
		if sni != "" {
			confirmCmd += " --sni " + sni
		}
		return toolErrorResult("unconfirmed_host",
			fmt.Sprintf("host %s (%s) is not confirmed by local user (uid %d) for this workspace; 0 packets sent", target, proto, os.Getuid()),
			map[string]any{
				"confirmed":       false,
				"packets_sent":    false,
				"skip_reason":     model.SkipUnconfirmed,
				"host":            host,
				"port":            port,
				"protocol":        proto,
				"sni":             sni,
				"confirm_command": confirmCmd,
			})
	}

	timeout := probe.DefaultHostTimeout
	if args.TimeoutSeconds > 0 {
		if args.TimeoutSeconds > 60 {
			args.TimeoutSeconds = 60
		}
		timeout = time.Duration(args.TimeoutSeconds) * time.Second
	}
	withCerts := true
	if args.WithCerts != nil {
		withCerts = *args.WithCerts
	}

	db, _ := kb.Default()
	prober := probe.NewProber(store)
	targetHost := model.Host{
		Address:  host,
		Port:     port,
		Protocol: proto,
		SNI:      sni,
		System:   "default",
	}
	res, perr := prober.ProbeHost(ctx, targetHost, probe.ProbeOptions{
		WorkspaceKey: wsKey,
		WorkspaceID:  wsID,
		Clock:        s.clock,
		HostTimeout:  timeout,
		WithCerts:    withCerts,
		VerifyStability: args.VerifyStability,
		KB:           db,
	})
	if perr != nil {
		code := "probe_failed"
		if errors.Is(perr, probe.ErrUnconfirmedHost) {
			code = "unconfirmed_host"
		} else if errors.Is(perr, probe.ErrBlockedIP) {
			code = "blocked_ip"
		}
		packetsSent := false
		if res != nil {
			packetsSent = res.PacketsSent
		}
		return toolErrorResult(code, perr.Error(), map[string]any{
			"packets_sent": packetsSent,
			"result":       res,
		})
	}
	return toolJSONResult(res, false)
}

func splitCSVSet(s string) map[string]bool {
	out := make(map[string]bool)
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out[p] = true
		}
	}
	return out
}
