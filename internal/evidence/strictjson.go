package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"
)

// validateStrictJSONLine enforces spec/11-organisation.md §4 & AT-11 rules on a single raw JSONL line:
//   - valid UTF-8
//   - no CR (\r) or LF (\n) inside the line
//   - non-empty and within MaxLineBytes
//   - compact JSON (exact match with json.Compact, catching added/removed whitespace)
//   - root value is a JSON object
//   - zero duplicate keys at any nesting depth
//   - no trailing tokens
func validateStrictJSONLine(raw []byte) error {
	if len(raw) == 0 {
		return errors.New("evidence: empty line")
	}
	if len(raw) > MaxLineBytes {
		return fmt.Errorf("evidence: line exceeds max size %d bytes", MaxLineBytes)
	}
	if bytes.IndexByte(raw, '\r') >= 0 {
		return errors.New("evidence: CRLF or CR byte forbidden (strict LF required)")
	}
	if bytes.IndexByte(raw, '\n') >= 0 {
		return errors.New("evidence: embedded LF byte forbidden")
	}
	if !utf8.Valid(raw) {
		return errors.New("evidence: invalid UTF-8 bytes")
	}

	// Reject any extraneous whitespace outside strings (e.g. spaces/tabs added around ':' or ',').
	var compacted bytes.Buffer
	compacted.Grow(len(raw))
	if err := json.Compact(&compacted, raw); err != nil {
		return fmt.Errorf("evidence: invalid JSON: %w", err)
	}
	if !bytes.Equal(raw, compacted.Bytes()) {
		return errors.New("evidence: non-compact JSON (whitespace edit detected)")
	}

	if err := checkNoDuplicateJSONKeys(raw); err != nil {
		return err
	}
	return nil
}

// checkNoDuplicateJSONKeys parses raw JSON with encoding/json.Decoder and rejects duplicate keys
// in every object at every nesting depth (AT-11).
func checkNoDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("evidence: invalid JSON: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return errors.New("evidence: record must be a JSON object")
	}
	if err := walkObjectNoDupKeys(dec, 1); err != nil {
		return err
	}
	if extra, err := dec.Token(); err != io.EOF {
		if err != nil {
			return fmt.Errorf("evidence: trailing JSON error: %w", err)
		}
		return fmt.Errorf("evidence: unexpected trailing JSON token %v", extra)
	}
	return nil
}

func walkObjectNoDupKeys(dec *json.Decoder, depth int) error {
	if depth > MaxJSONDepth {
		return fmt.Errorf("evidence: JSON nesting depth exceeds %d", MaxJSONDepth)
	}
	seen := make(map[string]struct{})
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("evidence: invalid JSON object key: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return fmt.Errorf("evidence: expected string key, got %T", keyTok)
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("%w: %q", ErrDuplicateKey, key)
		}
		seen[key] = struct{}{}

		if err := walkValueNoDupKeys(dec, depth+1); err != nil {
			return err
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("evidence: unclosed JSON object: %w", err)
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return fmt.Errorf("evidence: expected '}', got %v", endTok)
	}
	return nil
}

func walkArrayNoDupKeys(dec *json.Decoder, depth int) error {
	if depth > MaxJSONDepth {
		return fmt.Errorf("evidence: JSON nesting depth exceeds %d", MaxJSONDepth)
	}
	for dec.More() {
		if err := walkValueNoDupKeys(dec, depth+1); err != nil {
			return err
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("evidence: unclosed JSON array: %w", err)
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != ']' {
		return fmt.Errorf("evidence: expected ']', got %v", endTok)
	}
	return nil
}

func walkValueNoDupKeys(dec *json.Decoder, depth int) error {
	if depth > MaxJSONDepth {
		return fmt.Errorf("evidence: JSON nesting depth exceeds %d", MaxJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("evidence: invalid JSON value: %w", err)
	}
	if delim, ok := tok.(json.Delim); ok {
		switch delim {
		case '{':
			return walkObjectNoDupKeys(dec, depth)
		case '[':
			return walkArrayNoDupKeys(dec, depth)
		default:
			return fmt.Errorf("evidence: unexpected delimiter %q", delim)
		}
	}
	return nil
}

// decodeStrictRecord validates a raw JSONL line and decodes it into a Record, rejecting unknown fields.
func decodeStrictRecord(raw []byte) (Record, error) {
	if err := validateStrictJSONLine(raw); err != nil {
		return Record{}, err
	}
	if err := checkExactFieldNames(raw); err != nil {
		return Record{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var rec Record
	if err := dec.Decode(&rec); err != nil {
		return Record{}, fmt.Errorf("evidence: decode record: %w", err)
	}
	if rec.Facts == nil {
		rec.Facts = map[string]any{}
	}
	return rec, nil
}

var (
	recordFieldNames    = jsonFieldNames(reflect.TypeFor[Record]())
	signatureFieldNames = jsonFieldNames(reflect.TypeFor[SignatureEnvelope]())
)

func jsonFieldNames(t reflect.Type) map[string]bool {
	out := make(map[string]bool, t.NumField())
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		out[name] = true
	}
	return out
}

// checkExactFieldNames rejects record and signature fields whose spelling differs from the
// schema. encoding/json matches names case-insensitively, so without this check a line could
// carry both "actor" and "Actor" and show different people to different readers.
func checkExactFieldNames(raw []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return fmt.Errorf("evidence: decode record: %w", err)
	}
	for name := range fields {
		if !recordFieldNames[name] {
			return fmt.Errorf("evidence: decode record: unknown field %q", name)
		}
	}
	sig, ok := fields["signature"]
	if !ok {
		return nil
	}
	var sigFields map[string]json.RawMessage
	if err := json.Unmarshal(sig, &sigFields); err != nil {
		return fmt.Errorf("evidence: decode signature: %w", err)
	}
	for name := range sigFields {
		if !signatureFieldNames[name] {
			return fmt.Errorf("evidence: decode signature: unknown field %q", name)
		}
	}
	return nil
}
