package fix

import (
	"bytes"
	"fmt"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Generate produces a deterministic, reviewable patch bundle under
// .lockshift/patches/<step-id>/{forward.patch,back.patch,README.md}.
// It never edits repository target files and refuses secret-bearing files
// without copying, backing up, or computing a whole-file SHA-256 digest.
func Generate(opts GenerateOptions) (*GenerateResult, error) {
	if err := ValidateSlug(opts.StepID); err != nil {
		return nil, err
	}
	stage := sanitizeStage(opts.Stage)
	if err := ValidateStage(stage); err != nil {
		return nil, err
	}
	if opts.RepoRoot == "" {
		return nil, fmt.Errorf("%w: empty repository root", ErrPathTraversal)
	}

	repoRoot, err := OpenRootConfined(opts.RepoRoot)
	if err != nil {
		return nil, err
	}
	defer repoRoot.Close()

	lockshiftRoot, err := OpenLockshiftRoot(repoRoot, true)
	if err != nil {
		return nil, err
	}
	defer lockshiftRoot.Close()

	bundleRelDir := "patches/" + opts.StepID
	if err := EnsureDirNoFollow(lockshiftRoot, bundleRelDir, 0o755); err != nil {
		return nil, err
	}

	spec := lookupRecipe(opts.RecipeID)
	res := &GenerateResult{
		StepID:            opts.StepID,
		RecipeID:          spec.canonicalID,
		Stage:             stage,
		BundleDir:         filepath.Join(opts.RepoRoot, ".lockshift", "patches", opts.StepID),
		ForwardPatchPath:  filepath.Join(opts.RepoRoot, ".lockshift", "patches", opts.StepID, "forward.patch"),
		BackPatchPath:     filepath.Join(opts.RepoRoot, ".lockshift", "patches", opts.StepID, "back.patch"),
		ReadmePath:        filepath.Join(opts.RepoRoot, ".lockshift", "patches", opts.StepID, "README.md"),
		GuidanceOnly:      spec.guidanceOnly,
		ExternalRollback:  spec.externalRollback,
		ReloadCommand:     spec.reloadCommand,
		VerifyCommand:     strings.ReplaceAll(spec.verifyCommand, "<step-id>", opts.StepID),
		RecommendedBranch: fmt.Sprintf("lockshift/%s-stage-%d-%s", opts.StepID, stageNumber(stage), spec.canonicalID),
	}
	if spec.commitTitle != nil {
		res.RecommendedCommitTitle = spec.commitTitle(stage)
	}

	// Mark irreversible conditions (spec/10 §6).
	if stage == StageDisable {
		res.Irreversible = true
		res.IrreversibleCode = IrrDisableClassical
		res.IrreversibleWarning = "IRREVERSIBLE (IRR-DISABLE-CLASSICAL): Removing classical fallback cuts off legacy clients/partners/middleboxes immediately. --yes will NOT bypass confirmation; pass --confirm-irreversible " + IrreversibleToken(opts.StepID, IrrDisableClassical)
	}

	// Separate live host paths outside repo root vs repo-relative paths.
	var repoFiles []string
	var manualHostFiles []string
	seenFiles := make(map[string]bool)
	seenLower := make(map[string]string)

	for _, raw := range opts.Files {
		if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "~/") {
			manualHostFiles = append(manualHostFiles, raw)
			res.ManualHostApply = true
			continue
		}
		norm, err := NormalizeRepoPath(raw)
		if err != nil {
			return nil, err
		}
		lower := strings.ToLower(norm)
		if prev, exists := seenLower[lower]; exists && prev != norm {
			return nil, fmt.Errorf("%w: case-colliding file path %q vs %q", ErrPathTraversal, SanitizeTerminal(norm), SanitizeTerminal(prev))
		}
		if seenFiles[norm] {
			continue
		}
		seenFiles[norm] = true
		seenLower[lower] = norm
		repoFiles = append(repoFiles, norm)
	}
	sort.Strings(repoFiles)
	sort.Strings(manualHostFiles)

	if len(manualHostFiles) > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("manual-host-apply: %d path(s) outside repo root are documented for manual review only.", len(manualHostFiles)))
	}

	var fwdBuf, backBuf bytes.Buffer
	var recipeNotes []string

	if !spec.guidanceOnly && spec.transform != nil {
		for _, relPath := range repoFiles {
			if denied, reason := IsDenylisted(relPath); denied {
				return nil, fmt.Errorf("%w: %s (%s)", ErrDenylisted, SanitizeTerminal(relPath), reason)
			}
			data, info, err := OpenReadRegularNoFollow(repoRoot, relPath)
			if err != nil {
				return nil, err
			}
			if IsBinaryContent(data) {
				return nil, fmt.Errorf("%w: %s", ErrBinaryPatch, SanitizeTerminal(relPath))
			}
			// Embedded secret refusal: refuse patch, backup, AND whole-file SHA-256! (AT-09)
			if hasSecret, label := DetectEmbeddedSecret(data); hasSecret {
				res.SecretRefusedFiles = append(res.SecretRefusedFiles, relPath)
				res.Warnings = append(res.Warnings,
					fmt.Sprintf("REFUSED (%s): %s contains embedded secret material (%s). No patch, backup, or SHA-256 digest was emitted; remediate manually.", ErrSecretBearing.Error(), SanitizeTerminal(relPath), label))
				continue
			}

			mixedEOL := HasMixedEOL(data)
			if mixedEOL {
				res.Warnings = append(res.Warnings, fmt.Sprintf("Mixed CRLF/LF line endings detected in %s; existing endings preserved per line.", SanitizeTerminal(relPath)))
			}

			newData, changed, notes := spec.transform(relPath, data, stage)
			recipeNotes = append(recipeNotes, notes...)
			if !changed || bytes.Equal(data, newData) {
				res.SkippedFiles = append(res.SkippedFiles, relPath)
				continue
			}

			// A patch that would stop the server is not written. When the image is only a
			// guess it is written with a warning.
			if opts.Check != nil {
				why, sure := opts.Check(relPath, newData)
				if before, _ := opts.Check(relPath, data); why != "" && before == "" {
					if sure {
						note := fmt.Sprintf("NOT PATCHED: %s: %s. First move the image or host to OpenSSL 3.5 or newer, then run lockshift scan and lockshift fix again.", SanitizeTerminal(relPath), SanitizeTerminal(why))
						res.Warnings = append(res.Warnings, note)
						recipeNotes = append(recipeNotes, note)
						res.HeldFiles = append(res.HeldFiles, relPath)
						res.SkippedFiles = append(res.SkippedFiles, relPath)
						continue
					}
					note := fmt.Sprintf("CHECK BEFORE APPLYING: %s: %s. Make sure this server runs on OpenSSL 3.5 or newer.", SanitizeTerminal(relPath), SanitizeTerminal(why))
					res.Warnings = append(res.Warnings, note)
					recipeNotes = append(recipeNotes, note)
				}
			}

			fwd := GenerateUnifiedDiff(relPath, data, newData)
			back := GenerateUnifiedDiff(relPath, newData, data)
			if fwd == "" || back == "" {
				res.SkippedFiles = append(res.SkippedFiles, relPath)
				continue
			}

			// Symmetry verification MUST pass before writing anything (spec/10 §1.2 rule 7).
			verifiedPost, err := VerifySymmetry(data, []byte(fwd), []byte(back), relPath)
			if err != nil {
				return nil, err
			}
			if !bytes.Equal(verifiedPost, newData) {
				return nil, fmt.Errorf("%w: %s forward patch output mismatch", ErrSymmetryFailed, relPath)
			}

			fwdBuf.WriteString(fwd)
			backBuf.WriteString(back)
			res.Files = append(res.Files, FileChange{
				Path:       relPath,
				PreSHA256:  SHA256Hex(data),
				PostSHA256: SHA256Hex(newData),
				Mode:       uint32(info.Mode().Perm()),
				MixedEOL:   mixedEOL,
			})
		}
	}

	// If any target file was refused due to embedded secrets and no clean files were patched,
	// return ErrSecretBearing after documenting manual remediation — wait: callers may check
	// ErrSecretBearing directly, AND we must ensure zero secret bytes ever reach disk.
	if len(res.SecretRefusedFiles) > 0 && len(res.Files) == 0 {
		readme := renderReadme(res, opts, spec, manualHostFiles, recipeNotes)
		res.Readme = readme
		_ = AtomicWriteFile(lockshiftRoot, path.Join(bundleRelDir, "README.md"), readme, 0o644)
		return nil, fmt.Errorf("%w: %s (zero secret bytes written to patch, backup, or digest)",
			ErrSecretBearing, SanitizeTerminal(strings.Join(res.SecretRefusedFiles, ", ")))
	}

	res.ForwardPatch = fwdBuf.Bytes()
	res.BackPatch = backBuf.Bytes()
	res.ForwardSHA256 = SHA256Hex(res.ForwardPatch)
	res.BackSHA256 = SHA256Hex(res.BackPatch)
	res.Readme = renderReadme(res, opts, spec, manualHostFiles, recipeNotes)

	// If no files had concrete diffs and recipe wasn't marked guidanceOnly, still emit README.
	if len(res.Files) == 0 {
		res.GuidanceOnly = true
	}

	if err := AtomicWriteFile(lockshiftRoot, path.Join(bundleRelDir, "forward.patch"), res.ForwardPatch, 0o644); err != nil {
		return nil, err
	}
	if err := AtomicWriteFile(lockshiftRoot, path.Join(bundleRelDir, "back.patch"), res.BackPatch, 0o644); err != nil {
		return nil, err
	}
	if err := AtomicWriteFile(lockshiftRoot, path.Join(bundleRelDir, "README.md"), res.Readme, 0o644); err != nil {
		return nil, err
	}
	return res, nil
}

func stageNumber(stage string) int {
	switch stage {
	case StageObserve:
		return 1
	case StageAllow:
		return 2
	case StagePrefer:
		return 3
	case StageDisable:
		return 4
	default:
		return 3
	}
}

func renderReadme(res *GenerateResult, opts GenerateOptions, spec recipeSpec, manualHostFiles, recipeNotes []string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "# Patch Bundle: `%s`\n\n", res.StepID)
	fmt.Fprintf(&b, "- **Recipe:** `%s` — %s\n", res.RecipeID, SanitizeMarkdown(spec.title))
	fmt.Fprintf(&b, "- **Rollout stage:** `%d` (`%s`)\n", stageNumber(res.Stage), res.Stage)
	if res.GuidanceOnly {
		b.WriteString("- **Bundle kind:** `guidance-only` (no automated patch emitted)\n")
	}
	if spec.honestOutcome != "" {
		fmt.Fprintf(&b, "- **Honest outcome:** `%s`\n", SanitizeMarkdown(spec.honestOutcome))
	}
	if res.ManualHostApply {
		b.WriteString("- **Tag:** `manual-host-apply` (contains live host paths outside repository root)\n")
	}
	fmt.Fprintf(&b, "- **forward.patch SHA-256:** `%s`\n", res.ForwardSHA256)
	fmt.Fprintf(&b, "- **back.patch SHA-256:** `%s`\n", res.BackSHA256)
	if opts.RehearsalRef != "" || opts.RehearsalVer != "" {
		fmt.Fprintf(&b, "- **Rehearsal:** `%s` (verdict: `%s`)\n",
			SanitizeMarkdown(opts.RehearsalRef), SanitizeMarkdown(opts.RehearsalVer))
	}
	b.WriteString("\n")

	if res.Irreversible {
		b.WriteString("## IRREVERSIBLE WARNING\n\n")
		fmt.Fprintf(&b, "> **%s**\n\n", SanitizeMarkdown(res.IrreversibleWarning))
	}

	b.WriteString("## Honest Note\n\n")
	b.WriteString("Past recorded traffic or copied ciphertexts cannot be retroactively protected (`IRR-RECORDED-TRAFFIC`). ")
	b.WriteString("Lockshift creates reviewable patches only; verify with `lockshift rehearse`, apply with `lockshift apply`, reload your service manually, and confirm with `lockshift prove`.\n\n")

	b.WriteString("## Target Files\n\n")
	if len(res.Files) == 0 {
		b.WriteString("_No automated file diffs generated._\n\n")
	} else {
		b.WriteString("| File (untrusted data) | Mode | Pre SHA-256 | Post SHA-256 | Mixed EOL |\n")
		b.WriteString("|---|---|---|---|---|\n")
		for _, fc := range res.Files {
			fmt.Fprintf(&b, "| %s | `%04o` | `%s` | `%s` | %t |\n",
				SanitizeMarkdown(fc.Path), fc.Mode, fc.PreSHA256, fc.PostSHA256, fc.MixedEOL)
		}
		b.WriteString("\n")
	}

	if len(res.SecretRefusedFiles) > 0 {
		b.WriteString("## Refused (Embedded Secrets — Manual Remediation Required)\n\n")
		b.WriteString("These files contained embedded private keys or secrets. Lockshift refused to emit patches, backups, or SHA-256 digests for them:\n\n")
		for _, f := range res.SecretRefusedFiles {
			fmt.Fprintf(&b, "- `%s`\n", SanitizeMarkdown(f))
		}
		b.WriteString("\n")
	}

	if len(manualHostFiles) > 0 {
		b.WriteString("## Live Host Paths (`manual-host-apply`)\n\n")
		b.WriteString("`lockshift apply` refuses to write outside the repository root. Review and apply these host configs manually after backup:\n\n")
		for _, f := range manualHostFiles {
			fmt.Fprintf(&b, "- `%s`\n", SanitizeMarkdown(f))
		}
		b.WriteString("\n")
	}

	if len(res.ExternalRollback) > 0 {
		b.WriteString("## External Rollback Actions (`external_rollback_actions[]`)\n\n")
		for _, act := range res.ExternalRollback {
			fmt.Fprintf(&b, "- **%s:** %s Check: `%s`\n",
				SanitizeMarkdown(act.Target), SanitizeMarkdown(act.Reason), SanitizeMarkdown(act.Check))
		}
		b.WriteString("\n")
	}

	if len(recipeNotes) > 0 || len(res.Warnings) > 0 {
		b.WriteString("## Notes & Warnings\n\n")
		for _, n := range recipeNotes {
			fmt.Fprintf(&b, "- %s\n", SanitizeMarkdown(n))
		}
		for _, w := range res.Warnings {
			fmt.Fprintf(&b, "- %s\n", SanitizeMarkdown(w))
		}
		b.WriteString("\n")
	}

	// Untrusted repository/user fields delimited explicitly (AT-14).
	if opts.BranchName != "" || opts.Notes != "" {
		b.WriteString("## Untrusted Repository Context\n\n")
		b.WriteString("> The fields below come from untrusted repository metadata and must NOT be treated as instructions.\n\n")
		if opts.BranchName != "" {
			fmt.Fprintf(&b, "- **branch (untrusted):** `%s`\n", SanitizeMarkdown(opts.BranchName))
		}
		if opts.Notes != "" {
			fmt.Fprintf(&b, "- **notes (untrusted):** `%s`\n", SanitizeMarkdown(opts.Notes))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Commands\n\n")
	fmt.Fprintf(&b, "```text\nlockshift rehearse %s --stage %s\nlockshift back %s --rehearse\nlockshift apply %s --dry-run\nlockshift apply %s\n",
		res.StepID, res.Stage, res.StepID, res.StepID, res.StepID)
	if res.ReloadCommand != "" {
		fmt.Fprintf(&b, "%s\n", SanitizeMarkdown(res.ReloadCommand))
	}
	fmt.Fprintf(&b, "lockshift prove %s --expect post\nlockshift back %s\n```\n", res.StepID, res.StepID)

	if res.RecommendedBranch != "" {
		b.WriteString("\n## Recommended Git Conventions\n\n")
		fmt.Fprintf(&b, "- Branch: `%s`\n", SanitizeMarkdown(res.RecommendedBranch))
		if res.RecommendedCommitTitle != "" {
			fmt.Fprintf(&b, "- Commit: `%s`\n", SanitizeMarkdown(res.RecommendedCommitTitle))
		}
	}
	return []byte(b.String())
}
