package web

import (
	"encoding/json"

	"github.com/kekurttel/lockshift/internal/model"
)

// Workspace, vendor, exception and use-answer records carry no version of their own on disk,
// and the CLI or an editor may change them at any time. The server therefore remembers what
// each record looked like when it last read it and raises the version when that changed, so a
// tab that still shows the old record gets a 409 instead of overwriting the new one.

func fingerprint(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func settingsFingerprint(ws *model.Workspace) string {
	return fingerprint([]any{ws.Workspace, ws.DataClasses})
}

func exceptionsFingerprint(ef *model.ExceptionsFile) string {
	if len(ef.Exceptions) == 0 {
		return ""
	}
	return fingerprint(ef.Exceptions)
}

func useFingerprint(a *model.Asset, answers map[string]model.UseAnswer) string {
	ans := answers[a.ID]
	return string(a.Use) + "\x00" + a.UseReason + "\x00" + string(ans.Use) + "\x00" + ans.Reason
}

func useAnswersByID(ws *model.Workspace) map[string]model.UseAnswer {
	out := make(map[string]model.UseAnswer, len(ws.UseAnswers))
	for _, ua := range ws.UseAnswers {
		out[ua.AssetID] = ua
	}
	return out
}

// observe raises the version behind *ver when the record changed since it was last read.
func (s *Server) observe(key, fp string, ver *int) {
	if was, known := s.seen[key]; known && was != fp {
		*ver++
	}
	s.seen[key] = fp
}

// syncVersions compares the records just read from disk with the last ones seen and returns
// a private copy of the current versions. Nil arguments are skipped.
func (s *Server) syncVersions(ws *model.Workspace, inv *model.Inventory, exc *model.ExceptionsFile) versionState {
	disk := s.loadVersions()
	s.verMu.Lock()
	defer s.verMu.Unlock()
	cur := &s.versions
	// Another `lockshift serve` on the same workspace may be ahead.
	cur.Workspace = max(cur.Workspace, disk.Workspace)
	cur.Exceptions = max(cur.Exceptions, disk.Exceptions)
	for id, v := range disk.Vendors {
		cur.Vendors[id] = max(cur.Vendors[id], v)
	}
	for id, v := range disk.Assets {
		cur.Assets[id] = max(cur.Assets[id], v)
	}

	if ws != nil {
		s.observe("settings", settingsFingerprint(ws), &cur.Workspace)
		for _, v := range ws.Vendors {
			ver := cur.Vendors[v.ID]
			s.observe("vendor:"+v.ID, fingerprint(v), &ver)
			cur.Vendors[v.ID] = ver
		}
	}
	if exc != nil {
		s.observe("exceptions", exceptionsFingerprint(exc), &cur.Exceptions)
	}
	if ws != nil && inv != nil {
		answers := useAnswersByID(ws)
		for i := range inv.Assets {
			a := &inv.Assets[i]
			ver := cur.Assets[a.ID]
			s.observe("asset:"+a.ID, useFingerprint(a, answers), &ver)
			if ver > 0 {
				cur.Assets[a.ID] = ver
			}
		}
	}
	return cur.clone()
}

// commitVersion records a dashboard write of one record: raise increments its version and
// returns the new one, fp is the record as it now stands on disk.
func (s *Server) commitVersion(key, fp string, raise func(*versionState) int) int {
	s.verMu.Lock()
	defer s.verMu.Unlock()
	v := raise(&s.versions)
	s.seen[key] = fp
	// Stored versions only matter to a second server on the same workspace, so a failure to
	// store them does not undo the user's edit.
	_ = s.saveVersions(s.versions)
	return v
}

func (v versionState) clone() versionState {
	out := newVersionState()
	out.Workspace, out.Exceptions = v.Workspace, v.Exceptions
	for k, n := range v.Vendors {
		out.Vendors[k] = n
	}
	for k, n := range v.Assets {
		out.Assets[k] = n
	}
	return out
}
