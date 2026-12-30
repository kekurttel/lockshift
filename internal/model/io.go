package model

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"
)

const (
	// MaxYAMLBytes caps raw YAML input size.
	MaxYAMLBytes = 16 << 20 // 16 MiB
	// MaxYAMLNesting caps YAML AST nesting depth (AT-13).
	MaxYAMLNesting = 64
	// MaxYAMLExpansionBytes caps YAML alias expansion bytes (AT-13).
	MaxYAMLExpansionBytes = 64 << 20 // 64 MiB
)

// ErrConflict is returned when optimistic version checks fail on SavePlanAtomic (HTTP 409).
var ErrConflict = errors.New("version conflict")

// MarshalInventory returns deterministic, sorted, indented JSON bytes for inventory.json.
func MarshalInventory(inv *Inventory) ([]byte, error) {
	if inv == nil {
		return nil, errors.New("nil inventory")
	}
	cp := *inv
	if cp.SchemaVersion == "" {
		cp.SchemaVersion = SchemaVersion
	}
	cp.Assets = make([]Asset, len(inv.Assets))
	copy(cp.Assets, inv.Assets)
	for i := range cp.Assets {
		if len(cp.Assets[i].Flags) > 1 {
			fl := append([]string(nil), cp.Assets[i].Flags...)
			sort.Strings(fl)
			cp.Assets[i].Flags = fl
		}
		if len(cp.Assets[i].PreviousIDs) > 1 {
			prev := append([]string(nil), cp.Assets[i].PreviousIDs...)
			sort.Strings(prev)
			cp.Assets[i].PreviousIDs = prev
		}
		if len(cp.Assets[i].SuggestedMatch) > 1 {
			sm := append([]string(nil), cp.Assets[i].SuggestedMatch...)
			sort.Strings(sm)
			cp.Assets[i].SuggestedMatch = sm
		}
	}
	sort.Slice(cp.Assets, func(i, j int) bool {
		if cp.Assets[i].ID != cp.Assets[j].ID {
			return cp.Assets[i].ID < cp.Assets[j].ID
		}
		return cp.Assets[i].Locator.Canonical < cp.Assets[j].Locator.Canonical
	})
	if cp.Coverage.Areas == nil {
		cp.Coverage.Areas = []AreaCoverage{}
	} else {
		areas := make([]AreaCoverage, len(inv.Coverage.Areas))
		copy(areas, inv.Coverage.Areas)
		sort.Slice(areas, func(i, j int) bool { return areas[i].Area < areas[j].Area })
		cp.Coverage.Areas = areas
	}
	if cp.Coverage.Skipped == nil {
		cp.Coverage.Skipped = []SkippedFile{}
	} else {
		skipped := make([]SkippedFile, len(inv.Coverage.Skipped))
		copy(skipped, inv.Coverage.Skipped)
		sort.Slice(skipped, func(i, j int) bool {
			if skipped[i].Path != skipped[j].Path {
				return skipped[i].Path < skipped[j].Path
			}
			return skipped[i].Why < skipped[j].Why
		})
		cp.Coverage.Skipped = skipped
	}
	if cp.Coverage.NotLookedAt == nil {
		cp.Coverage.NotLookedAt = []string{}
	}

	b, err := json.MarshalIndent(&cp, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// LoadInventory reads and parses inventory.json strictly with schema-major validation.
func LoadInventory(path string) (*Inventory, error) {
	data, err := readRegularNoFollow(path, 64<<20)
	if err != nil {
		return nil, err
	}
	return UnmarshalInventory(data)
}

// UnmarshalInventory decodes inventory JSON and rejects unsupported future major versions.
func UnmarshalInventory(data []byte) (*Inventory, error) {
	var inv Inventory
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&inv); err != nil {
		return nil, fmt.Errorf("decode inventory: %w", err)
	}
	if err := checkSchemaMajor(inv.SchemaVersion); err != nil {
		return nil, err
	}
	return &inv, nil
}

// SaveInventory writes inventory.json deterministically and atomically (no symlinks).
func SaveInventory(path string, inv *Inventory) error {
	data, err := MarshalInventory(inv)
	if err != nil {
		return err
	}
	return writeAtomicNoFollow(path, data, 0o644)
}

// YAMLDoc preserves comments, key order, and unknown fields across round-trips using yaml.Node.
type YAMLDoc struct {
	Root     *yaml.Node
	Warnings []string
}

// ParseYAMLNode parses YAML into a comment-preserving AST with nesting and alias-expansion guards (AT-13).
func ParseYAMLNode(data []byte) (*yaml.Node, error) {
	if len(data) > MaxYAMLBytes {
		return nil, fmt.Errorf("yaml input exceeds %d bytes", MaxYAMLBytes)
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}
	if root.Kind == 0 {
		root.Kind = yaml.DocumentNode
		root.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	if err := guardYAMLNode(&root, len(data)); err != nil {
		return nil, err
	}
	return &root, nil
}

// MarshalYAMLNode serializes a yaml.Node preserving comments and key order.
func MarshalYAMLNode(root *yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		_ = enc.Close()
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func guardYAMLNode(root *yaml.Node, rawLen int) error {
	maxExpanded := int64(rawLen) * 10
	if maxExpanded < 64<<10 {
		maxExpanded = 64 << 10
	}
	if maxExpanded > MaxYAMLExpansionBytes {
		maxExpanded = MaxYAMLExpansionBytes
	}
	var expanded int64
	var walk func(n *yaml.Node, depth int, active map[*yaml.Node]bool) error
	walk = func(n *yaml.Node, depth int, active map[*yaml.Node]bool) error {
		if n == nil {
			return nil
		}
		if depth > MaxYAMLNesting {
			return fmt.Errorf("yaml nesting exceeds limit %d", MaxYAMLNesting)
		}
		if n.Kind == yaml.AliasNode && n.Alias != nil {
			if active[n.Alias] {
				return errors.New("yaml cyclic alias detected")
			}
			active[n.Alias] = true
			err := walk(n.Alias, depth+1, active)
			delete(active, n.Alias)
			return err
		}
		expanded += int64(len(n.Value)) + 8
		if expanded > maxExpanded {
			return fmt.Errorf("yaml alias expansion exceeds limit %d bytes", maxExpanded)
		}
		for _, ch := range n.Content {
			if err := walk(ch, depth+1, active); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(root, 0, make(map[*yaml.Node]bool))
}

// LoadWorkspaceDoc loads workspace.yaml preserving its YAML AST and detecting legacy
// repo-controlled `confirmed` / `allow_private` fields on hosts[] (AT-03).
func LoadWorkspaceDoc(path string) (*Workspace, *YAMLDoc, error) {
	data, err := readRegularNoFollow(path, MaxYAMLBytes)
	if err != nil {
		return nil, nil, err
	}
	return ParseWorkspaceBytes(data)
}

// ParseWorkspaceBytes parses workspace.yaml bytes, returning struct, AST, and warnings.
func ParseWorkspaceBytes(data []byte) (*Workspace, *YAMLDoc, error) {
	root, err := ParseYAMLNode(data)
	if err != nil {
		return nil, nil, err
	}
	doc := &YAMLDoc{Root: root}
	// Inspect hosts[] for forbidden authoritative confirmed/allow_private keys BEFORE decode.
	if m := mappingRoot(root); m != nil {
		if hosts := mapGet(m, "hosts"); hosts != nil && hosts.Kind == yaml.SequenceNode {
			for i, h := range hosts.Content {
				if h.Kind != yaml.MappingNode {
					continue
				}
				if v := mapGet(h, "confirmed"); v != nil {
					doc.Warnings = append(doc.Warnings,
						fmt.Sprintf("hosts[%d].confirmed ignored: confirmations must be stored locally per user; run lockshift probe --confirm", i))
				}
				if v := mapGet(h, "allow_private"); v != nil {
					doc.Warnings = append(doc.Warnings,
						fmt.Sprintf("hosts[%d].allow_private ignored: allow_private is authoritative only in local confirmations.json", i))
				}
			}
		}
	}

	var ws Workspace
	if err := root.Decode(&ws); err != nil {
		return nil, nil, fmt.Errorf("decode workspace: %w", err)
	}
	if err := checkSchemaMajor(ws.SchemaVersion); err != nil {
		return nil, nil, err
	}
	if err := validateWorkspaceSlugs(&ws); err != nil {
		return nil, nil, err
	}
	return &ws, doc, nil
}

// SaveWorkspaceDoc updates workspace.yaml via its preserved AST, retaining comments and unknown fields.
func SaveWorkspaceDoc(path string, ws *Workspace, doc *YAMLDoc) error {
	if doc == nil || doc.Root == nil {
		doc = &YAMLDoc{Root: &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}}
	}
	if err := validateWorkspaceSlugs(ws); err != nil {
		return err
	}
	if err := mergeStructIntoMapping(mappingRoot(doc.Root), ws); err != nil {
		return err
	}
	out, err := MarshalYAMLNode(doc.Root)
	if err != nil {
		return err
	}
	return writeAtomicNoFollow(path, out, 0o644)
}

// LoadPlanDoc loads plan.yaml while preserving comments and unknown fields.
func LoadPlanDoc(path string) (*Plan, *YAMLDoc, error) {
	data, err := readRegularNoFollow(path, MaxYAMLBytes)
	if err != nil {
		return nil, nil, err
	}
	return ParsePlanBytes(data)
}

// ParsePlanBytes parses plan.yaml bytes into struct + AST.
func ParsePlanBytes(data []byte) (*Plan, *YAMLDoc, error) {
	root, err := ParseYAMLNode(data)
	if err != nil {
		return nil, nil, err
	}
	var p Plan
	if err := root.Decode(&p); err != nil {
		return nil, nil, fmt.Errorf("decode plan: %w", err)
	}
	if err := checkSchemaMajor(p.SchemaVersion); err != nil {
		return nil, nil, err
	}
	seen := make(map[string]bool, len(p.Steps))
	for i, s := range p.Steps {
		if err := ValidateSlug(fmt.Sprintf("steps[%d].id", i), s.ID); err != nil {
			return nil, nil, err
		}
		if seen[s.ID] {
			return nil, nil, fmt.Errorf("plan.yaml has two steps with id %q (often after a git merge); keep one so no owner or note is lost", s.ID)
		}
		seen[s.ID] = true
		if s.Recipe != "" {
			if err := ValidateSlug(fmt.Sprintf("steps[%d].recipe", i), s.Recipe); err != nil {
				return nil, nil, err
			}
		}
	}
	return &p, &YAMLDoc{Root: root}, nil
}

// UpdatePlanDoc updates Lockshift-owned fields in plan.yaml AST while preserving user-editable
// fields (owner, due, notes), comments, key order, and unknown fields.
func UpdatePlanDoc(doc *YAMLDoc, p *Plan) ([]byte, error) {
	return updatePlanDoc(doc, p, false)
}

// UpdatePlanDocEdited is UpdatePlanDoc for a caller that edits owner, due and notes on
// the user's behalf: those fields are taken from p (an empty one is removed), while
// comments, key order, and unknown fields still survive.
func UpdatePlanDocEdited(doc *YAMLDoc, p *Plan) ([]byte, error) {
	return updatePlanDoc(doc, p, true)
}

func updatePlanDoc(doc *YAMLDoc, p *Plan, userEdits bool) ([]byte, error) {
	if doc == nil || doc.Root == nil {
		doc = &YAMLDoc{Root: &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}}
	}
	m := mappingRoot(doc.Root)
	if p.SchemaVersion == "" {
		p.SchemaVersion = SchemaVersion
	}
	setScalarField(m, "schema_version", p.SchemaVersion, "!!str")
	stepsNode := mapGet(m, "steps")
	if stepsNode == nil {
		stepsNode = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		mapSet(m, "steps", stepsNode)
	}
	if stepsNode.Kind != yaml.SequenceNode { // `steps:` with nothing after it is a null scalar
		if stepsNode.Tag != "!!null" {
			return nil, errors.New("plan.yaml: steps is not a list")
		}
		stepsNode.Kind, stepsNode.Tag, stepsNode.Value = yaml.SequenceNode, "!!seq", ""
	}
	if len(stepsNode.Content) == 0 {
		stepsNode.Style &^= yaml.FlowStyle // `steps: []` must not turn the whole plan into one line
	}
	existing := make(map[string]*yaml.Node, len(stepsNode.Content))
	for _, n := range stepsNode.Content {
		if n.Kind == yaml.MappingNode {
			if idNode := mapGet(n, "id"); idNode != nil {
				existing[idNode.Value] = n
			}
		}
	}
	newContent := make([]*yaml.Node, 0, len(p.Steps))
	for _, s := range p.Steps {
		if err := ValidateSlug("step.id", s.ID); err != nil {
			return nil, err
		}
		node, ok := existing[s.ID]
		if !ok {
			node = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			if err := node.Encode(s); err != nil {
				return nil, err
			}
			newContent = append(newContent, node)
			continue
		}
		// Update Lockshift-owned fields only; preserve owner/due/notes, comments, and unknown keys.
		setScalarField(node, "id", s.ID, "!!str")
		setScalarField(node, "title", s.Title, "!!str")
		setScalarField(node, "recipe", s.Recipe, "!!str")
		setSeqStrings(node, "assets", s.Assets)
		setScalarField(node, "wave", strconv.Itoa(s.Wave), "!!int")
		setOptionalString(node, "band", s.Band)
		if s.Slack != nil {
			setScalarField(node, "slack", strconv.FormatFloat(*s.Slack, 'f', -1, 64), "!!float")
		} else {
			mapDelete(node, "slack")
		}
		setOptionalString(node, "gate", s.Gate)
		setOptionalString(node, "effort", s.Effort)
		if len(s.DependsOn) > 0 {
			setSeqStrings(node, "depends_on", s.DependsOn)
		} else {
			mapDelete(node, "depends_on")
		}
		if userEdits {
			setOptionalString(node, "owner", s.Owner)
			setOptionalString(node, "due", s.Due)
			setOptionalString(node, "notes", s.Notes)
		}
		setScalarField(node, "state", string(s.State), "!!str")
		setScalarField(node, "version", strconv.Itoa(s.Version), "!!int")
		newContent = append(newContent, node)
	}
	stepsNode.Content = newContent
	return MarshalYAMLNode(doc.Root)
}

// StepsWithUserContent returns the IDs of plan steps that hold something only a person
// can have written: due, notes, a comment, or a key Lockshift does not know. The owner is
// left out because Lockshift fills it from workspace.yaml when it creates the step.
func (d *YAMLDoc) StepsWithUserContent() map[string]bool {
	out := make(map[string]bool)
	if d == nil {
		return out
	}
	steps := mapGet(mappingRoot(d.Root), "steps")
	if steps == nil {
		return out
	}
	lockshiftKeys := map[string]bool{
		"id": true, "title": true, "owner": true, "recipe": true, "assets": true, "wave": true, "band": true, "slack": true,
		"effort": true, "gate": true, "depends_on": true, "state": true, "version": true,
	}
	for _, n := range steps.Content {
		id := mapGet(n, "id")
		if id == nil {
			continue
		}
		if hasComment(n) {
			out[id.Value] = true
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			val := n.Content[i+1]
			if !lockshiftKeys[n.Content[i].Value] && (val.Value != "" || len(val.Content) > 0) {
				out[id.Value] = true
			}
		}
	}
	return out
}

func hasComment(n *yaml.Node) bool {
	if n.HeadComment != "" || n.LineComment != "" || n.FootComment != "" {
		return true
	}
	for _, c := range n.Content {
		if hasComment(c) {
			return true
		}
	}
	return false
}

// SavePlanDoc writes updated plan.yaml atomically preserving comments and unknown fields.
func SavePlanDoc(path string, doc *YAMLDoc, p *Plan) error {
	out, err := UpdatePlanDoc(doc, p)
	if err != nil {
		return err
	}
	return writeAtomicNoFollow(path, out, 0o644)
}

// LoadExceptionsDoc loads exceptions.yaml preserving comments and unknown fields.
func LoadExceptionsDoc(path string) (*ExceptionsFile, *YAMLDoc, error) {
	data, err := readRegularNoFollow(path, MaxYAMLBytes)
	if err != nil {
		return nil, nil, err
	}
	return ParseExceptionsBytes(data)
}

// ParseExceptionsBytes parses exceptions.yaml bytes into struct + AST.
func ParseExceptionsBytes(data []byte) (*ExceptionsFile, *YAMLDoc, error) {
	root, err := ParseYAMLNode(data)
	if err != nil {
		return nil, nil, err
	}
	var ef ExceptionsFile
	if err := root.Decode(&ef); err != nil {
		return nil, nil, fmt.Errorf("decode exceptions: %w", err)
	}
	if err := checkSchemaMajor(ef.SchemaVersion); err != nil {
		return nil, nil, err
	}
	for i, ex := range ef.Exceptions {
		if err := ValidateSlug(fmt.Sprintf("exceptions[%d].id", i), ex.ID); err != nil {
			return nil, nil, err
		}
		if err := ValidateSlug(fmt.Sprintf("exceptions[%d].system", i), ex.System); err != nil {
			return nil, nil, err
		}
	}
	return &ef, &YAMLDoc{Root: root}, nil
}

// SaveExceptionsDoc updates exceptions.yaml preserving existing comments and unknown keys.
func SaveExceptionsDoc(path string, doc *YAMLDoc, ef *ExceptionsFile) error {
	if doc == nil || doc.Root == nil {
		doc = &YAMLDoc{Root: &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}}
	}
	if ef.SchemaVersion == "" {
		ef.SchemaVersion = SchemaVersion
	}
	if err := mergeStructIntoMapping(mappingRoot(doc.Root), ef); err != nil {
		return err
	}
	out, err := MarshalYAMLNode(doc.Root)
	if err != nil {
		return err
	}
	return writeAtomicNoFollow(path, out, 0o644)
}

func validateWorkspaceSlugs(ws *Workspace) error {
	for i, r := range ws.Repos {
		if err := ValidateSlug(fmt.Sprintf("repos[%d].id", i), r.ID); err != nil {
			return err
		}
	}
	seenSystems := make(map[string]bool, len(ws.Systems))
	for i, s := range ws.Systems {
		if err := ValidateSlug(fmt.Sprintf("systems[%d].id", i), s.ID); err != nil {
			return err
		}
		if seenSystems[s.ID] {
			return fmt.Errorf("workspace.yaml has two systems with id %q; give each its own id, or tier and data of one would silently replace the other", s.ID)
		}
		seenSystems[s.ID] = true
	}
	seenClasses := make(map[string]bool, len(ws.DataClasses))
	for _, dc := range ws.DataClasses {
		if seenClasses[dc.ID] {
			return fmt.Errorf("workspace.yaml has two data_classes with id %q; give each its own id", dc.ID)
		}
		seenClasses[dc.ID] = true
	}
	for i, v := range ws.Vendors {
		if err := ValidateSlug(fmt.Sprintf("vendors[%d].id", i), v.ID); err != nil {
			return err
		}
	}
	return nil
}

func checkSchemaMajor(ver string) error {
	if ver == "" {
		return errors.New("missing schema_version")
	}
	parts := strings.SplitN(ver, ".", 3)
	if len(parts) != 3 {
		return fmt.Errorf("invalid schema_version %q: expected MAJOR.MINOR.PATCH", ver)
	}
	fileMajor, err := strconv.Atoi(parts[0])
	if err != nil || fileMajor < 0 {
		return fmt.Errorf("invalid schema_version %q", ver)
	}
	curMajor := 1
	if fileMajor > curMajor {
		return fmt.Errorf("file requires Lockshift schema >= %d.0.0; upgrade Lockshift", fileMajor)
	}
	return nil
}

func mappingRoot(doc *yaml.Node) *yaml.Node {
	if doc == nil {
		return nil
	}
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 && doc.Content[0].Kind == yaml.MappingNode {
		return doc.Content[0]
	}
	if doc.Kind == yaml.MappingNode {
		return doc
	}
	return nil
}

func mapGet(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func mapSet(m *yaml.Node, key string, val *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			val.HeadComment = m.Content[i+1].HeadComment
			val.LineComment = m.Content[i+1].LineComment
			val.FootComment = m.Content[i+1].FootComment
			m.Content[i+1] = val
			return
		}
	}
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		val,
	)
}

func mapDelete(m *yaml.Node, key string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = append(m.Content[:i:i], m.Content[i+2:]...)
			return
		}
	}
}

// setOptionalString writes value, or removes the key when value is empty.
func setOptionalString(m *yaml.Node, key, value string) {
	if value == "" {
		mapDelete(m, key)
		return
	}
	setScalarField(m, key, value, "!!str")
}

func setScalarField(m *yaml.Node, key, value, tag string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1].Kind = yaml.ScalarNode
			m.Content[i+1].Tag = tag
			m.Content[i+1].Value = value
			return
		}
	}
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		&yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value},
	)
}

func setSeqStrings(m *yaml.Node, key string, vals []string) {
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, v := range vals {
		seq.Content = append(seq.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v})
	}
	mapSet(m, key, seq)
}

// mergeStructIntoMapping writes v into the user's document. Only what changed is touched:
// comments, key order and unknown keys survive, inside list entries too.
func mergeStructIntoMapping(dst *yaml.Node, v any) error {
	if dst == nil {
		return errors.New("expected mapping node")
	}
	var now, before yaml.Node
	if err := now.Encode(v); err != nil {
		return err
	}
	// What the file said in Lockshift's own terms, to tell a cleared field from an unknown key.
	old := reflect.New(reflect.TypeOf(v).Elem()).Interface()
	if err := dst.Decode(old); err != nil {
		return err
	}
	if err := before.Encode(old); err != nil {
		return err
	}
	if mappingRoot(&now) == nil || mappingRoot(&before) == nil {
		return errors.New("expected mapping node")
	}
	mergeNode(dst, mappingRoot(&before), mappingRoot(&now))
	return nil
}

// mergeNode changes dst, which currently means old, so that it means now.
func mergeNode(dst, old, now *yaml.Node) {
	if old != nil && sameYAML(old, now) {
		return
	}
	switch {
	case dst.Kind == yaml.MappingNode && now.Kind == yaml.MappingNode:
		if old != nil {
			for i := 0; i+1 < len(old.Content); i += 2 {
				if k := old.Content[i].Value; mapGet(now, k) == nil {
					mapDelete(dst, k)
				}
			}
		}
		for i := 0; i+1 < len(now.Content); i += 2 {
			k := now.Content[i].Value
			if cur := mapGet(dst, k); cur != nil {
				mergeNode(cur, mapGet(old, k), now.Content[i+1])
			} else if old == nil || mapGet(old, k) == nil || !sameYAML(mapGet(old, k), now.Content[i+1]) {
				dst.Content = append(dst.Content, now.Content[i], now.Content[i+1])
			}
		}
	case dst.Kind == yaml.SequenceNode && now.Kind == yaml.SequenceNode:
		used := make([]bool, len(dst.Content))
		aligned := old != nil && old.Kind == yaml.SequenceNode && len(old.Content) == len(dst.Content)
		if len(dst.Content) == 0 {
			dst.Style &^= yaml.FlowStyle
		}
		items := make([]*yaml.Node, 0, len(now.Content))
		for _, n := range now.Content {
			item := n
			for j := range dst.Content {
				if aligned && !used[j] && listKey(old.Content[j]) == listKey(n) {
					used[j] = true
					item = dst.Content[j]
					mergeNode(item, old.Content[j], n)
					break
				}
			}
			items = append(items, item)
		}
		dst.Content = items
	default:
		head, line, foot := dst.HeadComment, dst.LineComment, dst.FootComment
		*dst = *now
		dst.HeadComment, dst.LineComment, dst.FootComment = head, line, foot
	}
}

// listKey names a list entry, so that an edited entry is found again after others moved.
func listKey(n *yaml.Node) string {
	if n.Kind != yaml.MappingNode {
		return n.Value
	}
	for _, k := range []string{"id", "asset_id"} {
		if v := mapGet(n, k); v != nil {
			return k + "\x00" + v.Value
		}
	}
	var parts []string
	for _, k := range []string{"address", "port", "protocol", "sni", "user", "role", "name", "path", "glob"} {
		if v := mapGet(n, k); v != nil {
			parts = append(parts, k+"="+v.Value)
		}
	}
	return strings.Join(parts, "\x00")
}

func sameYAML(a, b *yaml.Node) bool {
	if a.Kind != b.Kind || a.Value != b.Value || a.Tag != b.Tag || len(a.Content) != len(b.Content) {
		return false
	}
	for i := range a.Content {
		if !sameYAML(a.Content[i], b.Content[i]) {
			return false
		}
	}
	return true
}

func readRegularNoFollow(path string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s exceeds max size %d bytes", path, maxBytes)
	}
	return data, nil
}

func writeAtomicNoFollow(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()

	// Refuse writing over a symlink target.
	if lst, err := root.Lstat(base); err == nil && lst.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to write symlink %s", path)
	}

	tmp := fmt.Sprintf(".%s.tmp.%d", base, os.Getpid())
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, perm)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := root.Rename(tmp, base); err != nil {
		return err
	}
	cleanup = false
	return nil
}
