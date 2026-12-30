# Held-Out Evaluation Runs

Per `spec/14-test-plan.md §6.3`:
- The held-out set (`bench/held-out.sha256`, stored outside the repository) is
  scored at **milestones only** (beta, 1.0, each minor release), in a single
  run by someone who does not then tune rules on it.
- Only per-language/category **aggregates** are shared with rule authors, never
  individual failing cases.
- Every run is recorded below whether the result is better or worse.
- After **3 runs**, a held-out set is **burnt**: published, moved to `dev/`,
  and replaced with a freshly written set.

| Run # | Date | Lockshift Version / Commit | Scorer SHA | Held-Out Manifest SHA-256 | Macro P | Macro R | Macro F1 | False Certainty | Hard-Neg Rate | Notes |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 2026-12-26 | `v0.5.0` / `8d796a3` | `1df4a20cfe2a40fc` | `64fef75e976d480b` | 71.7% | 58.3% | 64.3% | 20.4% | 0.0% | First milestone run (1 of 3 used); `code-macro` (30 cases, 16 TP / 5 FP / 11 FN); weakest lang: `python` (0/2); `config` F1 33.3% (HN 0.0%); `sql` F1 66.7% (HN 33.3%); `import` F1 0.0% (0/3); `canary_hits: 0`. Full aggregates in `bench/results/v0.5.0-held-out.json`. No rules tuned after this run. |
