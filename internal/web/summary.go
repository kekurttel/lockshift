package web

import (
	"sort"
	"strings"

	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/plan"
	"github.com/kekurttel/lockshift/internal/risk"
)

// This file derives read-only aggregates for the dashboard pictures (map squares,
// progress dial, clock drawings), so the browser never has to download every asset.

const maxFolderGroups = 24

// assetGroup says in one word what a place does; the map draws one block per group.
func assetGroup(a model.Asset) string {
	switch a.Use {
	case model.UseTransportKEX:
		return "connections"
	case model.UseDataEncryption:
		return "data"
	case model.UseToken:
		return "tokens"
	}
	switch a.Kind {
	case model.KindKeyExchange, model.KindProtocolConfig:
		return "connections"
	case model.KindPublicKeyEncryption:
		return "data"
	case model.KindSignature:
		return "signatures"
	case model.KindCertificate:
		return "certificates"
	case model.KindPrivateKey:
		return "keys"
	case model.KindToken:
		return "tokens"
	}
	return "other"
}

// assetStatus is the single colour of a place, worst news first, except that finished work wins
// over the older inventory entry it replaced.
func assetStatus(a model.Asset, step model.StepState) string {
	switch {
	case step == model.StepProved:
		return "proved"
	case a.Classical == model.ClassicalBroken:
		return "broken"
	case a.Quantum == model.QuantumPQC, a.Posture == model.PostureOn, a.Posture == model.PostureHybridPreferred,
		a.Posture == model.PostureHybridOnly, a.Posture == model.PostureCNSAHybridOnly, a.Posture == model.PostureCNSAPureOnly:
		return "hybrid"
	case step == model.StepApplied, step == model.StepPatched, step == model.StepRehearsed:
		return "moving"
	case a.Use == model.UseUnknown:
		return "unknown"
	case a.Classical == model.ClassicalWarned:
		return "warned"
	case a.Quantum == model.QuantumBroken, a.Quantum == model.QuantumWeakened, strings.HasPrefix(string(a.Posture), "off-"),
		a.Posture == model.PostureOnNotPreferred, a.Posture == model.PostureHybridSupported:
		return "classical"
	}
	return "info"
}

// assetFolder is the first folder of the file, "." for files at the root, "" for network places.
func assetFolder(a model.Asset) string {
	if a.Locator.File == "" {
		return ""
	}
	if i := strings.IndexByte(a.Locator.File, '/'); i > 0 {
		return a.Locator.File[:i]
	}
	return "."
}

func stepStateByAsset(p *plan.Result) map[string]model.StepState {
	rank := map[model.StepState]int{
		model.StepTodo: 1, model.StepBlocked: 1, model.StepExcepted: 1,
		model.StepRehearsed: 2, model.StepPatched: 3, model.StepApplied: 4, model.StepProved: 5,
	}
	out := make(map[string]model.StepState)
	for _, st := range p.Plan.Steps {
		for _, id := range st.Assets {
			cur, ok := out[id]
			// A place shared by several steps is only as finished as its least finished step.
			if !ok || rank[st.State] < rank[cur] {
				out[id] = st.State
			}
		}
	}
	return out
}

type mapGroup struct {
	System string `json:"system"`
	Folder string `json:"folder"`
	Group  string `json:"group"`
	Status string `json:"status"`
	Count  int    `json:"count"`
}

func mapGroups(assets []model.Asset, states map[string]model.StepState) []mapGroup {
	folderTotal := make(map[string]int)
	for _, a := range assets {
		folderTotal[assetFolder(a)]++
	}
	counts := make(map[mapGroup]int)
	for _, a := range assets {
		sys := a.System
		if sys == "" {
			sys = "unassigned"
		}
		counts[mapGroup{System: sys, Folder: assetFolder(a), Group: assetGroup(a), Status: assetStatus(a, states[a.ID])}]++
	}
	// Keep the payload small on huge repositories: only the largest folders keep their name.
	if len(folderTotal) > maxFolderGroups {
		names := make([]string, 0, len(folderTotal))
		for n := range folderTotal {
			names = append(names, n)
		}
		sort.Slice(names, func(i, j int) bool {
			if folderTotal[names[i]] != folderTotal[names[j]] {
				return folderTotal[names[i]] > folderTotal[names[j]]
			}
			return names[i] < names[j]
		})
		keep := make(map[string]bool, maxFolderGroups)
		for _, n := range names[:maxFolderGroups] {
			keep[n] = true
		}
		merged := make(map[mapGroup]int, len(counts))
		for g, n := range counts {
			if !keep[g.Folder] {
				g.Folder = "*"
			}
			merged[g] += n
		}
		counts = merged
	}
	out := make([]mapGroup, 0, len(counts))
	for g, n := range counts {
		g.Count = n
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.System != b.System {
			return a.System < b.System
		}
		if a.Folder != b.Folder {
			return a.Folder < b.Folder
		}
		if a.Group != b.Group {
			return a.Group < b.Group
		}
		return a.Status < b.Status
	})
	return out
}

type stepProgress struct {
	Total  int            `json:"total"`
	States map[string]int `json:"states"`
}

func progressOf(steps []model.Step) stepProgress {
	p := stepProgress{Total: len(steps), States: map[string]int{}}
	for _, st := range steps {
		p.States[string(st.State)]++
	}
	return p
}

// clockDetail is the place with the least room on one clock, with the numbers behind it.
type clockDetail struct {
	Open           int      `json:"open"`     // places on this clock that need work now and are not yet changed
	Finished       int      `json:"finished"` // places whose step is applied or proved
	SlackYears     *float64 `json:"slack_years,omitempty"`
	RetentionYears *float64 `json:"retention_years,omitempty"`
	MigrationYears *float64 `json:"migration_years,omitempty"`
	RemainingYears *float64 `json:"remaining_years,omitempty"`
	PlanningDate   string   `json:"planning_date,omitempty"`
	Profile        string   `json:"profile,omitempty"`
	Assumed        bool     `json:"assumed"`
}

func clockDetails(items []risk.Item, states map[string]model.StepState) map[string]clockDetail {
	out := map[string]clockDetail{}
	for key, kind := range map[string]risk.ClockKind{"read_later": risk.ClockReadLater, "forge_later": risk.ClockForgeLater} {
		var d clockDetail
		for _, it := range items {
			if it.Scope != model.ScopeProd || it.Clock != kind {
				continue
			}
			st := states[it.AssetID]
			if st == model.StepApplied || st == model.StepProved {
				d.Finished++
				continue
			}
			if it.Band == risk.BandNow {
				d.Open++
			}
			if it.SlackYears != nil && (d.SlackYears == nil || *it.SlackYears < *d.SlackYears) {
				d.SlackYears, d.RetentionYears, d.MigrationYears = it.SlackYears, it.RetentionYears, it.MigrationYears
				d.RemainingYears, d.PlanningDate, d.Profile, d.Assumed = it.RemainingYears, it.DrivingQDate, it.DrivingProfile, it.Assumed
			}
		}
		out[key] = d
	}
	return out
}
