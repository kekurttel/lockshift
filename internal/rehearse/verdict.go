package rehearse

import (
	"context"
	"fmt"
	"runtime"
	"time"

	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/probe"
)

// RunRehearsal executes a complete loopback rehearsal: baseline vs planned matrices,
// ClientHello fragmentation tests, optional middlebox self-tests, size-budget checks,
// rollback check, and stage-aware verdict computation.
func RunRehearsal(ctx context.Context, req RehearsalRequest) (*RehearsalReport, error) {
	stage := req.Stage
	if stage == "" {
		stage = DefaultStage
	}
	if !stage.Valid() {
		return nil, fmt.Errorf("invalid rehearsal stage %q (want observe|allow|prefer|disable)", stage)
	}

	mss := req.MSSBytes
	if mss <= 0 {
		mss = DefaultMSSBytes
	}
	clock := req.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	toolVer := req.ToolVersion
	if toolVer == "" {
		toolVer = "0.1.0"
	}
	id := req.ID
	if id == "" {
		id = fmt.Sprintf("reh-%s", clock().UTC().Format("20060102-150405"))
	}

	// Start baseline (before) server and run matrix.
	baseSrv, err := StartLoopbackServer(req.Baseline)
	if err != nil {
		return nil, fmt.Errorf("start baseline server: %w", err)
	}
	baseClients, baseVerdict, err := RunClientMatrix(ctx, baseSrv, mss)
	baseSrv.Close()
	if err != nil {
		return nil, fmt.Errorf("baseline matrix: %w", err)
	}

	// Start planned (after) server and run matrix + split ClientHello tests.
	planSrv, err := StartLoopbackServer(req.Planned)
	if err != nil {
		return nil, fmt.Errorf("start planned server: %w", err)
	}
	planClients, planVerdict, err := RunClientMatrix(ctx, planSrv, mss)
	if err != nil {
		planSrv.Close()
		return nil, fmt.Errorf("planned matrix: %w", err)
	}
	chainDERBytes := planSrv.Chain.TotalDERBytes

	splitDelay := time.Duration(req.SplitDelayMS) * time.Millisecond
	if req.SplitDelayMS <= 0 {
		splitDelay = DefaultSplitDelayMS * time.Millisecond
	}
	splitRes := RunSplitClientHelloTests(ctx, planSrv, DefaultSplitCuts(), splitDelay)
	planSrv.Close()

	// Size budgets (inject measured ClientHello bytes if available).
	budgetReq := req.Budget
	if budgetReq.ClientHelloBytes == 0 {
		for _, c := range planClients {
			if c.Profile == "modern-hybrid" && c.ClientHelloBytes > 0 {
				budgetReq.ClientHelloBytes = c.ClientHelloBytes
				break
			}
		}
	}
	budgets := CheckSizeBudgets(budgetReq)

	// Optional middlebox fault-injector self-tests (evaluated separately per 09 §4 / OP-16).
	var mbSelf *MiddleboxSelfTest
	if !req.SkipMiddlebox {
		mbSelf, err = RunMiddleboxSelfTests(ctx)
		if err != nil {
			return nil, fmt.Errorf("middlebox self-tests: %w", err)
		}
	}

	// Rollback verification: confirm re-running baseline server restores baseline verdict.
	rollbackVerified := true
	if req.CheckRollback {
		rbSrv, rerr := StartLoopbackServer(req.Baseline)
		if rerr != nil {
			rollbackVerified = false
		} else {
			_, rbVerdict, rerr := RunClientMatrix(ctx, rbSrv, mss)
			rbSrv.Close()
			rollbackVerified = rerr == nil && rbVerdict == baseVerdict
		}
	}

	rollbackBasis := "today's server settings run again in the lab; no back.patch was drafted, so none was tested"
	switch req.BackPatch {
	case BackPatchRestores:
		rollbackBasis = "back.patch gives back every file byte for byte"
	case BackPatchFails:
		rollbackVerified = false
		rollbackBasis = "back.patch does not give back the original files"
	}
	groupSource := req.Planned.GroupSource
	if groupSource == "" {
		groupSource = "assumed target, no group list found"
	}

	extraRTT := ComputeIW10ExtraRTT(chainDERBytes, mss)
	verdict, stopReasons, conditions := EvaluateVerdict(req, planClients, planVerdict, splitRes, budgets, rollbackVerified, extraRTT)

	return &RehearsalReport{
		SchemaVersion:     model.SchemaVersion,
		ID:                id,
		StepID:            req.StepID,
		Stage:             stage,
		Timestamp:         clock().UTC().Format(time.RFC3339),
		ToolVersion:       toolVer,
		GoVersion:         runtime.Version(),
		Verdict:           verdict,
		StopReasons:       stopReasons,
		Conditions:        conditions,
		BaselineVerdict:   baseVerdict,
		PlannedVerdict:    planVerdict,
		BaselineClients:   baseClients,
		PlannedClients:    planClients,
		CertChainDERBytes: chainDERBytes,
		ExtraRTTIW10:      extraRTT,
		ExtraRTTIW10Basis: IW10BasisComputed,
		SplitHello:        splitRes,
		MiddleboxSelfTest: mbSelf,
		SizeBudgets:       budgets,
		RollbackVerified:  rollbackVerified,
		RollbackBasis:     rollbackBasis,
		PlannedGroupMode:  planSrv.Config.GroupMode,
		PlannedSource:     groupSource,
		TelemetrySnippets: TelemetrySnippets(),
		UnobservedNotice:  UnobservedClientCaveat,
	}, nil
}

// EvaluateVerdict applies the stage-aware decision table from spec/09-rehearsal.md §4.
func EvaluateVerdict(
	req RehearsalRequest,
	clients []ClientResult,
	probeVerdict string,
	split SplitHelloResult,
	budgets []SizeBudget,
	rollbackVerified bool,
	extraRTTIW10 int,
) (Verdict, []string, []string) {
	stage := req.Stage
	if stage == "" {
		stage = DefaultStage
	}
	byProfile := make(map[string]ClientResult, len(clients))
	for _, c := range clients {
		byProfile[c.Profile] = c
	}

	var stops []string
	var conds []string

	// (a) modern-hybrid must pass handshake unless intentionally CNSA-only.
	if mh, ok := byProfile["modern-hybrid"]; ok && mh.Result != "ok" {
		if req.Planned.GroupMode != GroupModeCNSAHybrid && req.Planned.GroupMode != GroupModeCNSAPure {
			stops = append(stops, "modern-hybrid handshake failed: "+mh.Detail)
		}
	}

	// (a2) A handshake that works is not enough: from stage allow on, a hybrid-capable client
	// must end up on the hybrid group, or the change does nothing.
	gap := tlsLabGap(req.Recipe)
	classicalOnly := false
	if mh, ok := byProfile["modern-hybrid"]; ok && mh.Result == "ok" && mh.NegotiatedGroupID != probe.GroupX25519MLKEM768 {
		classicalOnly = true
		if stage != StageObserve && gap == "" {
			from := "the planned configuration"
			if req.Planned.GroupSource != "" {
				from = req.Planned.GroupSource
			}
			stops = append(stops, fmt.Sprintf("hybrid is not on: a hybrid-capable client still gets %s (%s); draft the patch with lockshift fix, then rehearse again", mh.NegotiatedGroup, from))
		}
	}
	if gap != "" {
		conds = append(conds, gap)
	} else if req.UnpatchedGroups != "" {
		conds = append(conds, fmt.Sprintf("no patch is drafted for %s yet: the lab ran the target settings; run lockshift fix, then rehearse the patch itself", req.UnpatchedGroups))
	} else if req.Recipe != "" && req.Planned.GroupSource == "" {
		conds = append(conds, "no key-exchange group list was found in the files of this step: the lab ran Lockshift's target settings, not yours")
	}

	// (b) HRR / flat ':' list trap check.
	if hrr, ok := byProfile["hrr"]; ok && hrr.Result == "ok" && !classicalOnly {
		isFlat := !hrr.HRRTriggered && hrr.NegotiatedGroupID == 29
		if isFlat || probeVerdict == "hybrid-supported" {
			if stage == StagePrefer || stage == StageDisable {
				stops = append(stops, "flat ':' group list leaves hrr-x25519-only on X25519 without HRR; use tiered '/' syntax for stage "+string(stage))
			} else if stage == StageAllow {
				conds = append(conds, "flat ':' group list stays X25519 on hrr-x25519-only (hybrid-supported); switch to tiered '/' syntax before --stage prefer")
			}
		}
	}

	// (c) hybrid-only cutting off classical clients at allow/prefer stage.
	if mc, ok := byProfile["modern-classical"]; ok && mc.Result != "ok" {
		if stage == StageAllow || stage == StagePrefer || stage == StageObserve {
			stops = append(stops, "hybrid-only configuration cuts off modern-classical clients before --stage disable")
		}
	}

	// (d) Negative checks: MLKEM512, legacy-tls11, draft-kyber-neg must be rejected.
	if p512, ok := byProfile["mlkem512-neg"]; ok && p512.Result == "unexpected-ok" {
		stops = append(stops, "server accepted disallowed MLKEM512 group by default")
	}
	if tls11, ok := byProfile["legacy-tls11"]; ok && tls11.Result == "unexpected-ok" {
		stops = append(stops, "server accepted legacy TLS 1.1 (NET-TLS-OLD-WEAK)")
	}
	if draft, ok := byProfile["draft-kyber-neg"]; ok && draft.Result == "unexpected-ok" {
		stops = append(stops, "server accepted obsolete draft group X25519Kyber768Draft00 (25497)")
	}

	// (e) TLS 1.2 RSA key transport check.
	if rsaKT, ok := byProfile["tls12-rsa"]; ok && rsaKT.Result == "unexpected-ok" {
		if req.DisallowRSAKT || stage == StageDisable {
			stops = append(stops, "server accepted disallowed TLS 1.2 RSA key transport (NET-TLS-RSAKT)")
		} else {
			conds = append(conds, "TLS 1.2 RSA key transport (NET-TLS-RSAKT) is still accepted; disable static RSA cipher suites")
		}
	}

	// (f) tls12-ecdhe fails when stage < disable and TLS 1.2 is expected.
	if t12, ok := byProfile["tls12-ecdhe"]; ok && t12.Result != "ok" {
		if stage != StageDisable && req.Planned.MinVersion <= 0x0303 {
			stops = append(stops, "tls12-ecdhe handshake failed before --stage disable")
		}
	}

	// (g) CNSA profiles (conditional unless required).
	if ch, ok := byProfile["cnsa-hybrid"]; ok && ch.Result != "ok" {
		if req.RequireCNSAHybrid {
			stops = append(stops, "required cnsa-hybrid (4589) handshake failed")
		}
	}
	if cp, ok := byProfile["cnsa-pure"]; ok && cp.Result != "ok" {
		if req.RequireCNSAPure {
			stops = append(stops, "required cnsa-pure (514) handshake failed")
		}
	}

	// (h) Split ClientHello framing failure.
	if !split.AllPassed {
		stops = append(stops, "split ClientHello framing test failed")
	}

	// (i) Size budgets: fail -> stop, warn/question -> condition.
	for _, b := range budgets {
		switch b.Status {
		case BudgetFail:
			stops = append(stops, fmt.Sprintf("size budget overflow on %s: %s", b.Surface, b.Note))
		case BudgetWarn:
			conds = append(conds, fmt.Sprintf("size budget warning on %s: %s", b.Surface, b.Note))
		case BudgetQuestion:
			conds = append(conds, fmt.Sprintf("open hardware/size question on %s: %s", b.Surface, b.Note))
		}
	}

	// (j) IW10 extra RTT (always labelled computed, not measured).
	if extraRTTIW10 >= 1 {
		conds = append(conds, fmt.Sprintf("certificate chain triggers +%d extra RTT under IW10 (%s)", extraRTTIW10, IW10BasisComputed))
	}

	// (k) Rollback failure.
	if req.CheckRollback && !rollbackVerified {
		stops = append(stops, "rollback verification failed to restore baseline verdict")
	}

	if len(stops) > 0 {
		return VerdictStop, stops, conds
	}
	if len(conds) > 0 {
		return VerdictGoWithConditions, nil, conds
	}
	return VerdictGo, nil, nil
}
