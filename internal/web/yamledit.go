package web

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/kekurttel/lockshift/internal/model"
)

// yamlEdit changes single records of a user-owned YAML file. Everything that is not
// touched (comments, key order, private keys, other records) is written back as it was read.
type yamlEdit struct {
	path string
	raw  []byte // nil when the file does not exist yet
	doc  *yaml.Node
	top  *yaml.Node
}

func openYAMLEdit(path string) (*yamlEdit, error) {
	raw, err := readRegularNoFollow(path, model.MaxYAMLBytes)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read %s: %w", filepath.Base(path), err)
	}
	doc, err := model.ParseYAMLNode(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: expected a mapping at the top level", filepath.Base(path))
	}
	return &yamlEdit{path: path, raw: raw, doc: doc, top: doc.Content[0]}, nil
}

// save writes the file back after check accepted the new bytes. It fails with
// model.ErrConflict when somebody else changed the file since openYAMLEdit.
func (e *yamlEdit) save(check func([]byte) error) error {
	out, err := model.MarshalYAMLNode(e.doc)
	if err != nil {
		return err
	}
	if len(out) > model.MaxYAMLBytes {
		return fmt.Errorf("%s would exceed %d bytes", filepath.Base(e.path), model.MaxYAMLBytes)
	}
	if err := check(out); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(e.path), err)
	}
	now, err := readRegularNoFollow(e.path, model.MaxYAMLBytes)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if !bytes.Equal(now, e.raw) {
		return model.ErrConflict
	}
	return writeAtomicNoFollow(e.path, out, 0o644)
}

func resolveAlias(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

// yamlGet returns the value of key in mapping m, or nil.
func yamlGet(m *yaml.Node, key string) *yaml.Node {
	m = resolveAlias(m)
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return resolveAlias(m.Content[i+1])
		}
	}
	return nil
}

// yamlSet stores v under key in mapping m, keeping the comments and quoting of the old value.
func yamlSet(m *yaml.Node, key string, v any) error {
	val, err := yamlEncode(v)
	if err != nil {
		return err
	}
	m = resolveAlias(m)
	if m == nil || m.Kind != yaml.MappingNode {
		return fmt.Errorf("cannot set %s: its parent is not a mapping", key)
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value != key {
			continue
		}
		old := m.Content[i+1]
		val.HeadComment, val.LineComment, val.FootComment = old.HeadComment, old.LineComment, old.FootComment
		if old.Kind == yaml.ScalarNode && val.Kind == yaml.ScalarNode && val.Style == 0 && val.Tag == "!!str" {
			val.Style = old.Style & (yaml.DoubleQuotedStyle | yaml.SingleQuotedStyle)
		}
		if old.Kind == yaml.SequenceNode && val.Kind == yaml.SequenceNode {
			val.Style = old.Style
			for j, item := range val.Content {
				for _, was := range old.Content {
					if was.Kind == yaml.ScalarNode && was.Value == item.Value {
						val.Content[j] = was
						break
					}
				}
			}
		}
		m.Content[i+1] = val
		return nil
	}
	m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, val)
	return nil
}

func yamlEncode(v any) (*yaml.Node, error) {
	n := &yaml.Node{}
	s, isText := v.(string)
	if !isText {
		if err := n.Encode(v); err != nil {
			return nil, err
		}
		return n, nil
	}
	n.SetString(s)
	// yaml.v3 writes some multi-line text as an indented block that it cannot read back unchanged.
	if strings.ContainsAny(s, "\n\r") {
		var back map[string][]map[string]string
		out, err := yaml.Marshal(map[string]any{"l": []any{map[string]any{"v": n}}})
		if err != nil || yaml.Unmarshal(out, &back) != nil || back["l"][0]["v"] != s {
			n.Style = yaml.DoubleQuotedStyle
		}
	}
	return n, nil
}

// yamlRecord finds the mapping in list key of m whose idKey equals id.
func yamlRecord(m *yaml.Node, key, idKey, id string) *yaml.Node {
	list := yamlGet(m, key)
	if list == nil || list.Kind != yaml.SequenceNode {
		return nil
	}
	for _, item := range list.Content {
		if v := yamlGet(item, idKey); v != nil && v.Value == id {
			return resolveAlias(item)
		}
	}
	return nil
}

// yamlAppend adds record v to list key of m and creates the list when it is missing or empty.
func yamlAppend(m *yaml.Node, key string, v any) error {
	rec, err := yamlEncode(v)
	if err != nil {
		return err
	}
	list := yamlGet(m, key)
	if list == nil || list.Tag == "!!null" {
		return yamlSet(m, key, []any{v})
	}
	if list.Kind != yaml.SequenceNode {
		return fmt.Errorf("%s: expected a list", key)
	}
	if len(list.Content) == 0 {
		list.Style = 0
	}
	list.Content = append(list.Content, rec)
	return nil
}

func checkWorkspaceYAML(b []byte) error {
	_, _, err := model.ParseWorkspaceBytes(b)
	return err
}

func checkPlanYAML(b []byte) error {
	_, _, err := model.ParsePlanBytes(b)
	return err
}

func checkExceptionsYAML(b []byte) error {
	_, _, err := model.ParseExceptionsBytes(b)
	return err
}
