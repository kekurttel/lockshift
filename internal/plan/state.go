package plan

import (
	"slices"
	"sort"
	"strings"

	"github.com/kekurttel/lockshift/internal/model"
)

const (
	flagExpiredReopened  = "exception-expired-reopened"
	flagSelfApproved     = "self-approved"
	flagPartlyExcepted   = "exception-covers-part-of-step"
	flagNewAssetReopened = "new-finding-reopened"
	flagNoOpenFinding    = "no-open-finding"
)

// assetException sums up every exception written for one asset: a renewal stands
// next to the expired entry it replaces, in any order.
type assetException struct {
	active, expired, selfApproved bool
}

func (a assetException) with(al ExceptionAlert) assetException {
	switch {
	case al.Reopened:
		a.expired = true
	case al.Status == model.ExceptionActive || al.Status == model.ExceptionExpiringSoon:
		a.active = true
	}
	a.selfApproved = a.selfApproved || al.SelfApproved
	return a
}

// settleState decides the state of a step from its previous state, its assets and their
// exceptions. A step may only be called excepted when an exception covers all of it, and
// finished work does not cover a finding that turned up later.
func settleState(st *model.Step, meta *StepMeta, existing map[string]model.Step, exc map[string]assetException) {
	covered := 0
	for _, id := range st.Assets {
		ea := exc[id]
		if ea.active {
			covered++
		} else if ea.expired {
			meta.ReopenedFromExc = true
			meta.Flags = appendUnique(meta.Flags, flagExpiredReopened)
		}
		if ea.selfApproved {
			meta.SelfApproved = true
			meta.Flags = appendUnique(meta.Flags, flagSelfApproved)
		}
	}
	if covered == len(st.Assets) {
		st.State = model.StepExcepted
		return
	}
	if covered > 0 {
		meta.Flags = appendUnique(meta.Flags, flagPartlyExcepted)
	}

	prev, ok := existing[st.ID]
	if !ok || prev.State == "" || prev.State == model.StepExcepted {
		return // todo
	}
	st.State = prev.State
	if startedState(prev.State) {
		for _, id := range st.Assets {
			if !exc[id].active && !slices.Contains(prev.Assets, id) {
				st.State = model.StepTodo
				meta.Flags = appendUnique(meta.Flags, flagNewAssetReopened)
				return
			}
		}
	}
}

func startedState(s model.StepState) bool {
	switch s {
	case model.StepRehearsed, model.StepPatched, model.StepApplied, model.StepProved:
		return true
	}
	return false
}

// keepFinishedSteps returns the steps of the previous plan that no finding needs any more
// but that must not vanish: patched, applied or proved work (lockshift prove and lockshift back
// look the step up here) and steps a person wrote in.
func keepFinishedSteps(doc *model.YAMLDoc, existing map[string]model.Step, current []model.Step, systems map[string]model.System) []model.Step {
	inPlan := make(map[string]bool, len(current))
	for _, st := range current {
		inPlan[st.ID] = true
	}
	defaultOwner := make(map[string]bool, len(systems))
	for _, sys := range systems {
		defaultOwner[sys.Owner] = true
	}
	written := doc.StepsWithUserContent()
	var out []model.Step
	for id, st := range existing {
		if inPlan[id] {
			continue
		}
		// Lockshift's own step IDs always contain the recipe, so any other step was added by hand.
		addedByHand := !strings.Contains(id, slugify(st.Recipe))
		byHand := addedByHand || written[id] || (st.Owner != "" && !defaultOwner[st.Owner])
		done := st.State == model.StepPatched || st.State == model.StepApplied || st.State == model.StepProved
		if !done && !byHand {
			continue
		}
		if !done && !addedByHand {
			st.Assets = []string{} // nothing left to do here; the owner decides whether to delete it
		}
		st.DependsOn = nil
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// nextVersion counts up only when Lockshift's own fields changed, so that a re-plan
// without news neither touches plan.yaml nor makes an open dashboard edit conflict.
func nextVersion(existing map[string]model.Step, st model.Step) int {
	prev, ok := existing[st.ID]
	if !ok {
		return 1
	}
	if prev.Version <= 0 {
		return 1
	}
	same := prev.Title == st.Title && prev.Recipe == st.Recipe && prev.Wave == st.Wave &&
		prev.Band == st.Band && prev.Effort == st.Effort && prev.Gate == st.Gate && prev.State == st.State &&
		slices.Equal(prev.Assets, st.Assets) && slices.Equal(prev.DependsOn, st.DependsOn) &&
		(prev.Slack == nil) == (st.Slack == nil) && (prev.Slack == nil || *prev.Slack == *st.Slack)
	if same {
		return prev.Version
	}
	return prev.Version + 1
}
