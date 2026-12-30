package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	// ProtocolVersion is the default MCP protocol version advertised by Lockshift.
	ProtocolVersion = "2025-03-26"

	// MaxMessageBytes caps a single newline-delimited JSON-RPC message (1 MiB) to prevent DoS.
	MaxMessageBytes = 1 << 20

	// Standard JSON-RPC 2.0 error codes.
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
)

var supportedProtocolVersions = map[string]bool{
	"2024-11-05": true,
	"2025-03-26": true,
	"2025-06-18": true,
}

// Request represents a JSON-RPC 2.0 request or notification message.
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Response represents a JSON-RPC 2.0 response message.
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError represents a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// InitializeParams carries client initialization details.
type InitializeParams struct {
	ProtocolVersion string         `json:"protocolVersion"`
	Capabilities    map[string]any `json:"capabilities,omitempty"`
	ClientInfo      *EntityInfo    `json:"clientInfo,omitempty"`
}

// EntityInfo identifies an MCP client or server.
type EntityInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// InitializeResult is returned for the MCP initialize request.
type InitializeResult struct {
	ProtocolVersion string             `json:"protocolVersion"`
	Capabilities    ServerCapabilities `json:"capabilities"`
	ServerInfo      EntityInfo         `json:"serverInfo"`
	Instructions    string             `json:"instructions,omitempty"`
}

// ServerCapabilities declares MCP capabilities supported by Lockshift.
type ServerCapabilities struct {
	Tools *ToolsCapability `json:"tools,omitempty"`
}

// ToolsCapability declares tool support.
type ToolsCapability struct {
	ListChanged bool `json:"listChanged"`
}

// Tool describes one MCP tool exposed in tools/list.
type Tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// ListToolsResult is returned for tools/list.
type ListToolsResult struct {
	Tools []Tool `json:"tools"`
}

// ToolCallParams carries parameters for tools/call.
type ToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// TextContent carries a text payload in an MCP tool result.
type TextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// ToolCallResult is returned for tools/call.
type ToolCallResult struct {
	Content           []TextContent `json:"content"`
	StructuredContent any           `json:"structuredContent,omitempty"`
	IsError           bool          `json:"isError,omitempty"`
}

func makeErrorResponse(id json.RawMessage, code int, msg string, data any) *Response {
	rid := id
	if len(rid) == 0 {
		rid = json.RawMessage("null")
	}
	return &Response{
		JSONRPC: "2.0",
		ID:      rid,
		Error: &RPCError{
			Code:    code,
			Message: msg,
			Data:    data,
		},
	}
}

func makeResultResponse(id json.RawMessage, result any) *Response {
	return &Response{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	}
}

func toolJSONResult(v any, isError bool) *ToolCallResult {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fallback, _ := json.Marshal(map[string]any{"error": fmt.Sprintf("marshal tool result: %v", err)})
		return &ToolCallResult{
			Content: []TextContent{{Type: "text", Text: string(fallback)}},
			IsError: true,
		}
	}
	return &ToolCallResult{
		Content:           []TextContent{{Type: "text", Text: string(b)}},
		StructuredContent: v,
		IsError:           isError,
	}
}

func toolErrorResult(code, message string, extra map[string]any) *ToolCallResult {
	payload := map[string]any{
		"error":   code,
		"message": message,
	}
	for k, v := range extra {
		payload[k] = v
	}
	return toolJSONResult(payload, true)
}

// readBoundedLine reads one newline-delimited message up to maxBytes (excluding the trailing LF/CRLF).
// If the line exceeds maxBytes, it drains the remainder of that line without unbounded memory growth
// and returns (nil, true, nil) so the server can respond with a JSON-RPC error and keep serving.
func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	if maxBytes <= 0 {
		maxBytes = MaxMessageBytes
	}
	var buf []byte
	tooLarge := false
	for {
		chunk, err := r.ReadSlice('\n')
		if err == nil {
			if !tooLarge {
				if len(buf)+len(chunk) > maxBytes+2 { // tolerate trailing \r\n
					tooLarge = true
					buf = nil
				} else {
					buf = append(buf, chunk...)
				}
			}
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			if !tooLarge {
				if len(buf)+len(chunk) > maxBytes {
					tooLarge = true
					buf = nil
				} else {
					buf = append(buf, chunk...)
				}
			}
			continue
		}
		if errors.Is(err, io.EOF) {
			if len(chunk) > 0 && !tooLarge {
				if len(buf)+len(chunk) > maxBytes {
					tooLarge = true
					buf = nil
				} else {
					buf = append(buf, chunk...)
				}
			}
			if tooLarge {
				return nil, true, nil
			}
			if len(buf) == 0 {
				return nil, false, io.EOF
			}
			break
		}
		return nil, false, err
	}
	if tooLarge {
		return nil, true, nil
	}
	trimmed := bytes.TrimSuffix(buf, []byte{'\n'})
	trimmed = bytes.TrimSuffix(trimmed, []byte{'\r'})
	if len(trimmed) > maxBytes {
		return nil, true, nil
	}
	return trimmed, false, nil
}
