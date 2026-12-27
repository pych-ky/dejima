// Provide shared execution and observation for FileGate verification suites.
package verification

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

type Object = map[string]any

type Options struct {
	Root, Out, Binary, Driver, Proof, Runner, Workspace, DefinitionManifest, BinaryProof, Inputs string
	Mode, Suite                                                                                  string
	Cases                                                                                        []string
	Paths                                                                                        map[string]string
	PrepareOnly, IntakeOnly                                                                      bool
}

type Failure struct{ Name string }

// Error returns the failed check name as the error text.
func (e Failure) Error() string { return e.Name }

var suites = map[string]func(*Harness){}

// Register adds a verification suite under a unique name.
func Register(name string, run func(*Harness)) {
	if suites[name] != nil {
		panic("DUPLICATE_SUITE")
	}
	suites[name] = run
}

type Harness struct {
	Options
	Data, InputDirectory, Socket string
	Record                       Object
	Checks                       []Object
	Responses, Logs              [][]byte
	Commands                     []Object
	Process                      *exec.Cmd
	processDone                  chan error
	stdout, stderr               bytes.Buffer
	Connections                  []net.Conn
	Temporary                    string
	StartTimeout, StopTimeout    time.Duration
}

// collect stops a case broker and adds its checks, logs and commands to the suite.
func (h *Harness) collect(sub *Harness) {
	// Keep the evidence of the case even if its broker does not stop cleanly.
	defer func() {
		if failure := recover(); failure != nil {
			h.Record["cleanup_failure"] = failureRecord(failure)
		}
		h.Checks = append(h.Checks, sub.Checks...)
		h.Logs = append(h.Logs, sub.Logs...)
		h.Commands = append(h.Commands, sub.Commands...)
	}()
	sub.Stop(false)
}

// newCase creates a harness with its own state and inputs below the given directory.
func (h *Harness) newCase(directory string) *Harness {
	data := filepath.Join(directory, "data")
	sub := &Harness{Options: h.Options, Data: data, InputDirectory: filepath.Join(directory, "inputs"), Socket: filepath.Join(data, "filegate.sock"), Record: Object{}}
	Must(os.MkdirAll(sub.InputDirectory, 0700))
	return sub
}

// selectCases returns the requested cases, each known and named once, or the full known set.
func selectCases(h *Harness, known []string) []string {
	if len(h.Cases) == 0 {
		return known
	}
	for i, name := range h.Cases {
		h.Check("selected_case_known_"+name, slices.Contains(known, name) && !slices.Contains(h.Cases[:i], name))
	}
	return h.Cases
}

// Decode decodes a single JSON object while retaining exact numbers.
func Decode(body []byte) Object {
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	var value Object
	if d.Decode(&value) != nil || value == nil || d.Decode(new(any)) != io.EOF {
		panic(Failure{"JSON_RESPONSE_INVALID"})
	}
	return value
}

// Encoded marshals a value to JSON and stop the check on an encoding error.
func Encoded(value any) []byte { body, err := json.Marshal(value); Must(err); return body }

// Get reads a value at nested object keys.
func Get(value any, keys ...string) any {
	for _, key := range keys {
		m, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		value = m[key]
	}
	return value
}

// Str reads a nested string, or return the empty string.
func Str(value any, keys ...string) string { text, _ := Get(value, keys...).(string); return text }

// Bool checks whether a nested value is the JSON boolean true.
func Bool(value any, keys ...string) bool { return Get(value, keys...) == true }

// Int reads a nested numeric value as an integer, or return -1 when unavailable.
func Int(value any, keys ...string) int64 {
	switch n := Get(value, keys...).(type) {
	case int:
		return int64(n)
	case int64:
		return n
	case uint64:
		return int64(n)
	case uint32:
		return int64(n)
	case uint:
		return int64(n)
	case json.Number:
		i, err := n.Int64()
		if err == nil {
			return i
		}
	case float64:
		return int64(n)
	}
	return -1
}

// Map reads a nested object.
func Map(value any, keys ...string) Object { m, _ := Get(value, keys...).(map[string]any); return m }

// List reads a nested array, including one still held as []Object.
func List(value any, keys ...string) []any {
	switch values := Get(value, keys...).(type) {
	case []any:
		return values
	case []Object:
		rows := make([]any, len(values))
		for i, row := range values {
			rows[i] = row
		}
		return rows
	}
	return nil
}

// column collects one string field from each row.
func column(rows []any, key string) []string {
	values := []string{}
	for _, row := range rows {
		values = append(values, Str(row, key))
	}
	return values
}

// Equal compares the JSON encodings of two values.
func Equal(a, b any) bool { return bytes.Equal(Encoded(a), Encoded(b)) }

// Contains checks whether an array includes a JSON-equivalent element.
func Contains(values any, expected any) bool {
	// Compare each element with the expected value.
	return slices.ContainsFunc(List(values), func(value any) bool { return Equal(value, expected) })
}

// Must stops verification if an operation returned an error.
func Must(err error) {
	if err != nil {
		panic(err)
	}
}

// Digest returns the SHA-256 digest of a byte slice.
func Digest(body []byte) string { sum := sha256.Sum256(body); return hex.EncodeToString(sum[:]) }

// FileDigest streams a file and returns its SHA-256 digest.
func FileDigest(path string) string {
	f, err := os.Open(path)
	Must(err)
	defer f.Close()
	h := sha256.New()
	_, err = io.Copy(h, f)
	Must(err)
	return hex.EncodeToString(h.Sum(nil))
}

// Read reads a fixture file and stop verification on failure.
func Read(path string) []byte { body, err := os.ReadFile(path); Must(err); return body }

// ReadJSON reads a fixture file as a JSON object.
func ReadJSON(path string) Object { return Decode(Read(path)) }

// Write writes a fixture file and create its parent directories with private permissions.
func Write(path string, body []byte) {
	Must(os.MkdirAll(filepath.Dir(path), 0700))
	Must(os.WriteFile(path, body, 0600))
}

// WriteJSON writes an indented JSON artifact ending in a newline.
func WriteJSON(path string, value any) {
	body, err := json.MarshalIndent(value, "", "  ")
	Must(err)
	Write(path, append(body, '\n'))
}

// ErrorCode reads the error code from either supported response form.
func ErrorCode(value Object) string {
	if text, ok := value["error"].(string); ok {
		return text
	}
	return Str(value, "error", "code")
}

// Exists treats a path as missing only when the lookup reports that it does not exist.
func Exists(path string) bool { _, err := os.Lstat(path); return !os.IsNotExist(err) }

// Check records a check and stop the suite if it failed.
func (h *Harness) Check(name string, passed bool, details ...Object) {
	row := Object{"name": name, "passed": passed}
	for _, detail := range details {
		maps.Copy(row, detail)
	}
	h.Checks = append(h.Checks, row)
	if !passed {
		panic(Failure{name})
	}
}

// Connect opens a deadline-bound connection to the test broker socket.
func (h *Harness) Connect() net.Conn {
	c, err := net.DialTimeout("unix", h.Socket, 3*time.Second)
	Must(err)
	Must(c.SetDeadline(time.Now().Add(3 * time.Second)))
	return c
}

// Request sends a request to the test broker and record its JSON reply.
func (h *Harness) Request(method, path string, value any, headers map[string]string, body []byte) (int, Object) {
	if value != nil {
		body = Encoded(value)
	}
	req, err := http.NewRequest(method, "http://filegate"+path, bytes.NewReader(body))
	Must(err)
	req.Close = true
	if value != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		if strings.EqualFold(k, "Host") {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	c := h.Connect()
	defer c.Close()
	Must(req.Write(c))
	response, err := http.ReadResponse(bufio.NewReader(c), req)
	Must(err)
	defer response.Body.Close()
	raw, err := io.ReadAll(response.Body)
	Must(err)
	h.Responses = append(h.Responses, raw)
	return response.StatusCode, Decode(raw)
}

// UploadHeader opens an upload request without sending its body.
func (h *Harness) UploadHeader(metadata Object, framing string, length int64) net.Conn {
	c := h.Connect()
	head := "POST /v1/uploads HTTP/1.1\r\nHost: filegate\r\nContent-Type: application/octet-stream\r\nFileGate-Metadata: " + base64Raw(metadata) + "\r\n"
	if framing == "length" {
		head += "Content-Length: " + strconv.FormatInt(length, 10) + "\r\n"
	} else {
		head += "Transfer-Encoding: chunked\r\n"
	}
	_, err := io.WriteString(c, head+"\r\n")
	Must(err)
	return c
}

// UnreadUpload reads the upload reply and check if the broker closed the connection.
func (h *Harness) UnreadUpload(metadata Object, framing string) (int, Object, bool, time.Duration) {
	started := time.Now()
	c := h.UploadHeader(metadata, framing, 200000)
	defer c.Close()
	status, value := ReadUploadResponse(h, c)
	n, err := c.Read(make([]byte, 1))
	return status, value, n == 0 && err == io.EOF, time.Since(started)
}

type Command struct {
	Argv           []string `json:"argv"`
	ExitCode       int      `json:"exit_code"`
	Stdout, Stderr []byte
}

// Execute runs a command with a deadline and capture its output and exit code.
func Execute(directory string, args []string, input []byte, timeout time.Duration, files ...*os.File) Command {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	command := exec.CommandContext(ctx, args[0], args[1:]...)
	command.Dir = directory
	command.Stdin = bytes.NewReader(input)
	command.ExtraFiles = files
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	if _, exited := err.(*exec.ExitError); err != nil && !exited {
		panic(err)
	}
	if ctx.Err() != nil {
		panic(Failure{"command_timeout"})
	}
	return Command{args, command.ProcessState.ExitCode(), stdout.Bytes(), stderr.Bytes()}
}

// goBuild builds a package, keeps its log and checks that the build succeeded.
func (h *Harness) goBuild(directory, target, pkg, log, check string, timeout time.Duration, flags ...string) {
	arguments := append(append([]string{"go", "build", "-trimpath", "-buildvcs=false"}, flags...), "-o", target, pkg)
	result := Execute(directory, arguments, nil, timeout)
	Write(filepath.Join(h.Out, log), append(result.Stdout, result.Stderr...))
	h.Check(check, result.ExitCode == 0)
}

// killAfter kills a child that exceeds its time limit, which also ends reads from its output.
func killAfter(command *exec.Cmd, limit time.Duration) *time.Timer {
	// Kill the child when the limit passes.
	return time.AfterFunc(limit, func() { _ = command.Process.Kill() })
}

// command runs the FileGate CLI and record the operation and response.
func (h *Harness) command(timeout time.Duration, arguments []string, input []byte, files ...*os.File) (int, Object) {
	args := append([]string{h.Binary, "--data-dir", h.Data}, arguments...)
	result := Execute(h.Root, args, input, timeout, files...)
	h.Responses = append(h.Responses, result.Stdout, result.Stderr)
	h.Commands = append(h.Commands, Object{"operation": arguments[0], "exit_code": result.ExitCode})
	return result.ExitCode, Decode(result.Stdout)
}

// CLI runs the FileGate CLI without standard input.
func (h *Harness) CLI(arguments ...string) (int, Object) { return h.CLIInput(nil, arguments...) }

// CLIInput runs the FileGate CLI with the supplied standard input.
func (h *Harness) CLIInput(input []byte, arguments ...string) (int, Object) {
	return h.command(10*time.Second, arguments, input)
}

// metadataFile holds submission metadata in an unlinked file that the CLI reads by descriptor.
func (h *Harness) metadataFile(metadata Object) *os.File {
	file, err := os.CreateTemp(h.Out, "metadata-*.json")
	Must(err)
	Must(os.Remove(file.Name()))
	_, err = file.Write(Encoded(metadata))
	Must(err)
	_, err = file.Seek(0, 0)
	Must(err)
	return file
}

// Submit submits a fixture and pass its metadata through a file descriptor.
func (h *Harness) Submit(kind, source string, metadata Object, input []byte) (int, Object) {
	copy := Object{"source": source}
	maps.Copy(copy, metadata)
	file := h.metadataFile(copy)
	defer file.Close()
	// The broker may spend 120 seconds receiving a large input.
	code, value := h.command(125*time.Second, []string{"submit", kind, "--metadata-fd", "3"}, input, file)
	command := h.Commands[len(h.Commands)-1]
	command["source_kind"] = kind
	command["metadata_transport"] = "fd"
	return code, value
}

// mcpLines encodes MCP messages as line-delimited JSON.
func mcpLines(messages []Object) []byte {
	var input []byte
	for _, message := range messages {
		input = append(append(input, Encoded(message)...), '\n')
	}
	return input
}

// mcpReplies indexes line-delimited MCP replies by request ID.
func mcpReplies(output []byte) map[int64]Object {
	replies := map[int64]Object{}
	for line := range bytes.SplitSeq(bytes.TrimSpace(output), []byte{'\n'}) {
		if len(line) > 0 {
			reply := Decode(line)
			replies[Int(reply, "id")] = reply
		}
	}
	return replies
}

// MCP sends line-delimited MCP messages and index replies by request ID.
func (h *Harness) MCP(messages []Object) (int, map[int64]Object) {
	result := Execute(h.Root, []string{h.Binary, "--data-dir", h.Data, "mcp"}, mcpLines(messages), 10*time.Second)
	h.Responses = append(h.Responses, result.Stdout, result.Stderr)
	return result.ExitCode, mcpReplies(result.Stdout)
}

// MCPInit builds the MCP initialization request and notification.
func MCPInit() []Object {
	return []Object{{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": Object{"protocolVersion": "2025-06-18", "capabilities": Object{}, "clientInfo": Object{"name": "filegate-e2e", "version": "1"}}}, {"jsonrpc": "2.0", "method": "notifications/initialized"}}
}

// MCPCall builds an MCP tool invocation.
func MCPCall(id int, name string, args Object) Object {
	return Object{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": Object{"name": name, "arguments": args}}
}

// MCPValue decodes the first content item of the tool reply as a JSON object.
func MCPValue(reply Object) Object {
	contents := List(reply, "result", "content")
	if len(contents) == 0 {
		panic(Failure{"MCP_CONTENT_MISSING"})
	}
	return Decode([]byte(Str(contents[0], "text")))
}

// Start starts the test broker and wait for a healthy response.
func (h *Harness) Start(extra ...string) Object {
	if h.Process != nil {
		panic(Failure{"service_already_started"})
	}
	h.stdout.Reset()
	h.stderr.Reset()
	args := []string{"--data-dir", h.Data, "serve", "--input-root", "fixture=" + h.InputDirectory, "--input-root", "alias=" + h.InputDirectory}
	args = append(args, extra...)
	h.Process = exec.Command(h.Binary, args...)
	h.Process.Stdout = &h.stdout
	h.Process.Stderr = &h.stderr
	Must(h.Process.Start())
	process, done := h.Process, make(chan error, 1)
	h.processDone = done
	// Collect the test broker exit status.
	go func() { done <- process.Wait() }()
	timeout := 8 * time.Second
	if slices.Contains(extra, "--vm-runner") {
		timeout = 30 * time.Second
	}
	if h.StartTimeout > 0 {
		timeout = h.StartTimeout
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			h.retainOutput()
			var reply struct {
				Error string `json:"error"`
			}
			if json.Unmarshal(h.stdout.Bytes(), &reply) == nil && reply.Error == "RESOURCE_MONITOR_FAILED" {
				panic(Failure{reply.Error})
			}
			panic(fmt.Errorf("service_start:%v", err))
		default:
		}
		var health Object
		// Read the health reply without failing the startup poll.
		func() {
			// Allow the startup poll to retry an unavailable health endpoint.
			defer func() { _ = recover() }()
			status, value := h.Request("GET", "/v1/health", nil, nil, nil)
			if status == 200 {
				health = value
			}
		}()
		if health != nil {
			return health
		}
		time.Sleep(30 * time.Millisecond)
	}
	panic(Failure{"service_start_timeout"})
}

// retainOutput keeps the output of an exited test broker.
func (h *Harness) retainOutput() {
	h.Process = nil
	h.Logs = append(h.Logs, bytes.Clone(h.stdout.Bytes()), bytes.Clone(h.stderr.Bytes()))
}

// Stop stops the test broker and retain its output.
func (h *Harness) Stop(crash bool) {
	if h.Process == nil {
		return
	}
	timeout := 8 * time.Second
	if h.Paths["vm-runner"] != "" {
		timeout = 30 * time.Second
	}
	if h.StopTimeout > 0 {
		timeout = h.StopTimeout
	}
	if h.ServiceAlive() {
		signal := syscall.SIGTERM
		if crash {
			signal = syscall.SIGKILL
		}
		Must(h.Process.Process.Signal(signal))
	}
	select {
	case err := <-h.processDone:
		h.retainOutput()
		if !crash {
			h.Check("service_stop", err == nil)
		}
	case <-time.After(timeout):
		_ = h.Process.Process.Kill()
		<-h.processDone
		h.retainOutput()
		panic(Failure{"service_stop_timeout"})
	}
}

// ServiceAlive checks whether the test broker is still running.
func (h *Harness) ServiceAlive() bool {
	if h.Process == nil {
		return false
	}
	select {
	case err := <-h.processDone:
		h.processDone <- err
		return false
	default:
		return true
	}
}

// finished checks whether a job reached a terminal phase.
func finished(job Object) bool {
	return slices.Contains([]string{"FINISHED", "FAILED", "CANCELLED"}, Str(job, "phase"))
}

// WaitJob waits for a job to enter the requested terminal or nonterminal state.
func (h *Harness) WaitJob(id string, terminal bool) Object {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		status, job := h.Request("GET", "/v1/jobs/"+id, nil, nil, nil)
		if status == 200 && finished(job) == terminal {
			return job
		}
		time.Sleep(20 * time.Millisecond)
	}
	panic(Failure{"job_transition_timeout"})
}

// BeginPartial starts a partial test upload and identify its acquiring job.
func (h *Harness) BeginPartial(key string) (Object, net.Conn, string) {
	_, before := h.Request("GET", "/v1/jobs", nil, nil, nil)
	previous := column(List(before, "jobs"), "job_id")
	metadata := Object{"source_kind": "upload", "idempotency_key": key, "display_name": "synthetic.txt"}
	c := h.UploadHeader(metadata, "length", 1048576)
	h.Connections = append(h.Connections, c)
	_, err := c.Write([]byte("A"))
	Must(err)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, current := h.Request("GET", "/v1/jobs", nil, nil, nil)
		pending := []string{}
		for _, job := range List(current, "jobs") {
			if !slices.Contains(previous, Str(job, "job_id")) && Str(job, "phase") == "ACQUIRING" {
				pending = append(pending, Str(job, "job_id"))
			}
		}
		if len(pending) == 1 {
			return metadata, c, pending[0]
		}
		time.Sleep(20 * time.Millisecond)
	}
	panic(Failure{"acquisition_not_observed"})
}

// readRows reads the column names and rows of a query from a SQLite database.
func readRows(source, query string, args ...any) ([]string, [][]any) {
	db, err := sql.Open("sqlite3", source)
	Must(err)
	defer db.Close()
	rows, err := db.Query(query, args...)
	Must(err)
	defer rows.Close()
	columns, err := rows.Columns()
	Must(err)
	result := [][]any{}
	for rows.Next() {
		values := make([]any, len(columns))
		pointers := make([]any, len(columns))
		for i := range values {
			pointers[i] = &values[i]
		}
		Must(rows.Scan(pointers...))
		result = append(result, values)
	}
	Must(rows.Err())
	return columns, result
}

// namedRows reads query rows by column name, decoding the JSON kept in data columns.
func namedRows(source, query string, args ...any) []Object {
	columns, rows := readRows(source, query, args...)
	result := []Object{}
	for _, values := range rows {
		row := Object{}
		for i, name := range columns {
			if raw, ok := values[i].([]byte); ok {
				values[i] = string(raw)
			}
			row[name] = values[i]
			if text, ok := values[i].(string); ok && name == "data" {
				row[name] = Decode([]byte(text))
			}
		}
		result = append(result, row)
	}
	return result
}

// database locates the test database for reading only.
func (h *Harness) database() string {
	return "file:" + filepath.Join(h.Data, "state.sqlite") + "?mode=ro"
}

// Query reads rows from the test SQLite database.
func (h *Harness) Query(query string, args ...any) [][]any {
	_, rows := readRows(h.database(), query, args...)
	return rows
}

// Rows reads named rows from the test SQLite database.
func (h *Harness) Rows(query string, args ...any) []Object {
	return namedRows(h.database(), query, args...)
}

// dataRows reads the JSON data column of each result row.
func dataRows(source, query string, args ...any) []any {
	values := []any{}
	for _, row := range namedRows(source, query, args...) {
		values = append(values, row["data"])
	}
	return values
}

// QueryObjects reads JSON data columns from the test SQLite database.
func QueryObjects(h *Harness, query string, args ...any) []any {
	return dataRows(h.database(), query, args...)
}

// Count reads the single integer that a query returns.
func (h *Harness) Count(query string, args ...any) int64 {
	return Int(h.Query(query, args...)[0][0])
}

// Counts reads the row count of each table and reports whether every table is empty.
func (h *Harness) Counts(tables ...string) (Object, bool) {
	counts, empty := Object{}, true
	for _, table := range tables {
		count := h.Count("SELECT count(*) FROM " + table)
		counts[table] = count
		empty = empty && count == 0
	}
	return counts, empty
}

// Exec runs a fixture statement against the test database.
func (h *Harness) Exec(statement string, args ...any) {
	db, err := sql.Open("sqlite3", filepath.Join(h.Data, "state.sqlite"))
	Must(err)
	defer db.Close()
	_, err = db.Exec(statement, args...)
	Must(err)
}

// entryNames lists the names in a directory.
func entryNames(path string) []string {
	entries, err := os.ReadDir(path)
	Must(err)
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}
