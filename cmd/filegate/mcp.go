// Stdio MCP handshake, tool schemas and local API dispatch.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode"

	"filegate.local/filegate/internal/api"
	"filegate.local/filegate/internal/broker"
)

// MCP は固定ツールだけを同じ Unix API へ転送する。
func mcp(c *http.Client, data string) int {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), 64<<10)
	output := json.NewEncoder(os.Stdout)
	initialized, ready := false, false
	for scanner.Scan() {
		var r struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if json.Unmarshal(scanner.Bytes(), &r) != nil || r.JSONRPC != "2.0" {
			if output.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "INVALID_REQUEST"}}) != nil {
				return 2
			}
			continue
		}
		if len(r.ID) == 0 {
			if r.Method == "notifications/initialized" && initialized {
				ready = true
			}
			continue
		}
		response := map[string]any{"jsonrpc": "2.0", "id": r.ID}
		if r.Method != "initialize" && r.Method != "ping" && !ready {
			response["error"] = map[string]any{"code": -32000, "message": "NOT_INITIALIZED"}
			if output.Encode(response) != nil {
				return 2
			}
			continue
		}
		switch r.Method {
		case "initialize":
			var p struct {
				ProtocolVersion string         `json:"protocolVersion"`
				Capabilities    map[string]any `json:"capabilities"`
				ClientInfo      map[string]any `json:"clientInfo"`
			}
			if initialized || json.Unmarshal(r.Params, &p) != nil || p.ProtocolVersion == "" || p.Capabilities == nil || p.ClientInfo == nil {
				response["error"] = map[string]any{"code": -32602, "message": "INVALID_INITIALIZE"}
				break
			}
			initialized = true
			response["result"] = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]string{"name": "dejima", "version": "0.1.0-dev"}}
		case "ping":
			response["result"] = map[string]any{}
		case "tools/list":
			response["result"] = map[string]any{"tools": mcpTools()}
		case "tools/call":
			var p struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
				Meta      json.RawMessage `json:"_meta"`
			}
			var meta map[string]any
			if api.DecodeObject(r.Params, &p) != nil || len(p.Meta) != 0 && api.DecodeObject(p.Meta, &meta) != nil {
				response["error"] = map[string]any{"code": -32602, "message": "INVALID_ARGUMENT"}
				break
			}
			if len(p.Arguments) == 0 {
				p.Arguments = json.RawMessage(`{}`)
			}
			body, status, err := mcpCall(c, data, p.Name, p.Arguments)
			if err != nil {
				code := "INVALID_ARGUMENT"
				switch err.Error() {
				case "WAIT_STATUS_UNAVAILABLE", "WAIT_INTERRUPTED", "SERVICE_UNAVAILABLE", "INVALID_RESPONSE", "CONFIGURATION_ERROR", "INVALID_INPUT_PATH", "INPUT_ROOT_NOT_ALLOWED", "UNKNOWN_TOOL":
					code = err.Error()
				}
				body, _ = json.Marshal(map[string]string{"error": code})
				status = 400
			}
			response["result"] = map[string]any{"content": []any{map[string]any{"type": "text", "text": string(body)}}, "isError": status >= 400}
		default:
			response["error"] = map[string]any{"code": -32601, "message": "METHOD_NOT_FOUND"}
		}
		if output.Encode(response) != nil {
			return 2
		}
	}
	if scanner.Err() != nil {
		return 2
	}
	return 0
}

// mcpTools returns the input schemas for the fixed MCP tool set.
func mcpTools() []any {
	text := map[string]string{"type": "string"}
	// Add required string fields to the tool's optional parameters.
	tool := func(name, description string, required []string, properties map[string]any) map[string]any {
		if properties == nil {
			properties = map[string]any{}
		}
		for _, field := range required {
			properties[field] = text
		}
		return map[string]any{"name": name, "description": description, "inputSchema": map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false}}
	}
	job := []string{"job_id"}
	release := []string{"release_id"}
	return []any{
		tool("list_jobs", "Newest first. Use a small limit and keep state when paging with next_cursor.", []string{}, map[string]any{
			"state":  map[string]any{"type": "string", "enum": []string{"all", "active", "PASS", "HOLD", "BLOCK", "stale"}, "default": "all"},
			"cursor": map[string]any{"type": "string", "maxLength": 256},
			"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": 100, "default": 100},
		}),
		tool("get_job", "Check status, reasons and current release eligibility.", job, nil),
		tool("wait_job", "Wait in seconds. On timeout, wait again on the same job.", job, map[string]any{
			"timeout": map[string]any{"type": "integer", "minimum": 0, "maximum": 30, "default": 30},
		}),
		tool("cancel_job", "Cancel acquisition or scanning only.", job, nil),
		tool("rescan_job", "Start a new scan of the stored original.", job, nil),
		tool("release_file", "Save an eligible PASS to a configured destination. Reuse the key on retry.", []string{"job_id", "destination_id", "idempotency_key"}, nil),
		tool("get_release", "Check publication, output and cleanup status.", release, nil),
		tool("abort_release", "Request cancellation. Confirm ABORTED with get_release. Published files remain.", release, nil),
		tool("submit_file", "Submit a file under an allowed root. Retry with the same key and arguments to check the original intake without rereading the file.", []string{"path", "idempotency_key"}, map[string]any{"expected_type": text, "expected_sha256": text}),
		tool("submit_url", "Queue a direct HTTPS download. Release requires a matching expected_type. Retry with the same key and arguments to check the original intake without downloading again.", []string{"url", "idempotency_key"}, map[string]any{"expected_type": text, "expected_sha256": text}),
	}
}

// mcpCall validates a tool invocation and dispatches its local API request.
func mcpCall(c *http.Client, data, name string, args json.RawMessage) (json.RawMessage, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var values map[string]json.RawMessage
	if api.DecodeObject(args, &values) != nil {
		return nil, 0, errors.New("INVALID_ARGUMENT")
	}
	for _, value := range values {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return nil, 0, errors.New("INVALID_ARGUMENT")
		}
	}
	if name == "submit_url" {
		var p struct {
			URL          string  `json:"url"`
			Key          string  `json:"idempotency_key"`
			ExpectedType string  `json:"expected_type"`
			Hash         *string `json:"expected_sha256"`
		}
		// The key is sent as an HTTP header, where a control character would look like a connection failure.
		if api.DecodeObject(args, &p) != nil || p.URL == "" || p.Key == "" || strings.ContainsFunc(p.Key, unicode.IsControl) {
			return nil, 0, errors.New("INVALID_ARGUMENT")
		}
		return call(ctx, c, "POST", "/v1/jobs/url", broker.Request{SourceKind: "url", URL: p.URL, IdempotencyKey: p.Key, ExpectedType: &p.ExpectedType, ExpectedSHA256: p.Hash})
	}
	if name == "submit_file" {
		var p struct {
			Path         string  `json:"path"`
			Key          string  `json:"idempotency_key"`
			ExpectedType *string `json:"expected_type"`
			Hash         *string `json:"expected_sha256"`
		}
		if err := api.DecodeObject(args, &p); err != nil {
			return nil, 0, err
		}
		if p.Path == "" || p.Key == "" {
			return nil, 0, errors.New("INVALID_ARGUMENT")
		}
		rootID, source, err := localInput(data, p.Path)
		if err != nil {
			return nil, 0, err
		}
		return call(ctx, c, "POST", "/v1/jobs", broker.Request{SourceKind: "local", RootID: rootID, Source: source, IdempotencyKey: p.Key, ExpectedType: p.ExpectedType, ExpectedSHA256: p.Hash})
	}
	if name == "wait_job" {
		p := struct {
			JobID   string `json:"job_id"`
			Timeout int    `json:"timeout"`
		}{Timeout: 30}
		if api.DecodeObject(args, &p) != nil || !validID(p.JobID) {
			return nil, 0, errors.New("INVALID_ARGUMENT")
		}
		if p.Timeout < 0 || p.Timeout > 30 {
			return nil, 0, errors.New("INVALID_ARGUMENT")
		}
		return waitJob(ctx, c, p.JobID, time.Duration(p.Timeout)*time.Second)
	}
	if name == "get_release" || name == "abort_release" {
		var p struct {
			ReleaseID string `json:"release_id"`
		}
		if api.DecodeObject(args, &p) != nil || !validReleaseID(p.ReleaseID) {
			return nil, 0, errors.New("INVALID_ARGUMENT")
		}
		path := "/v1/releases/" + p.ReleaseID
		if name == "abort_release" {
			return call(ctx, c, "POST", path+"/abort", struct{}{})
		}
		return call(ctx, c, "GET", path, nil)
	}
	if name == "release_file" {
		var p struct {
			JobID       string `json:"job_id"`
			Destination string `json:"destination_id"`
			Key         string `json:"idempotency_key"`
		}
		if err := api.DecodeObject(args, &p); err != nil {
			return nil, 0, err
		}
		return call(ctx, c, "POST", "/v1/releases", map[string]string{"job_id": p.JobID, "destination": p.Destination, "idempotency_key": p.Key})
	}
	if name == "list_jobs" {
		p := struct {
			Cursor string `json:"cursor"`
			Limit  int    `json:"limit"`
			State  string `json:"state"`
		}{Limit: 100, State: "all"}
		if err := api.DecodeObject(args, &p); err != nil {
			return nil, 0, err
		}
		path, err := listPath(p.Cursor, p.Limit, p.State)
		if err != nil {
			return nil, 0, err
		}
		return call(ctx, c, "GET", path, nil)
	}
	if name != "get_job" && name != "cancel_job" && name != "rescan_job" {
		return nil, 0, errors.New("UNKNOWN_TOOL")
	}
	var p struct {
		JobID string `json:"job_id"`
	}
	if err := api.DecodeObject(args, &p); err != nil || !validID(p.JobID) {
		return nil, 0, errors.New("INVALID_ARGUMENT")
	}
	path := "/v1/jobs/" + p.JobID
	switch name {
	case "get_job":
		return call(ctx, c, "GET", path, nil)
	case "cancel_job":
		return call(ctx, c, "POST", path+"/cancel", struct{}{})
	default:
		return call(ctx, c, "POST", path+"/rescan", struct{}{})
	}
}
