// Share VM verification setup, observations, and evidence recording.
package verification

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"filegate.local/filegate/internal/fixtures"
	"filegate.local/filegate/internal/hostvm"
)

type vmSuite struct {
	h           *Harness
	directories []string
	cases       []Object
	runner      Object
}

// vmUseFixture points the harness at the isolated state, broker and runtime of one crash case.
func vmUseFixture(h *Harness, label string, fixture Object) *vmSuite {
	h.Data = filepath.Join(h.Temporary, label)
	h.Socket = filepath.Join(h.Data, "filegate.sock")
	h.Binary, h.Workspace = Str(fixture, "binary"), Str(fixture, "workspace")
	h.Runner = filepath.Join(h.Workspace, ".build/filegate-vm")
	return &vmSuite{h: h}
}

// newVMSuite validates the VM inputs and initialize the test suite.
func newVMSuite(h *Harness) *vmSuite {
	for _, entry := range []struct {
		path  *string
		alias string
	}{{&h.Runner, "vm-runner"}, {&h.Workspace, "vm-workspace"}, {&h.Proof, "vm-proof"}} {
		if *entry.path == "" {
			*entry.path = h.Paths[entry.alias]
		}
		h.Check("required_"+entry.alias, *entry.path != "")
		canonical, err := filepath.EvalSymlinks(*entry.path)
		Must(err)
		*entry.path = canonical
	}
	h.Check("go_runner_fixed_workspace_path", h.Runner == filepath.Join(h.Workspace, ".build/filegate-vm"))
	if h.StopTimeout == 0 {
		h.StopTimeout = 30 * time.Second
	}
	runtime, err := hostvm.New(h.Workspace)
	Must(err)
	h.Check("shared_runtime_slot_initially_empty", !Exists(filepath.Join(runtime.State, "active-vm.json")))
	h.Record["vm_runner_sha256"] = FileDigest(h.Runner)
	h.Record["native_proof_sha256"] = FileDigest(h.Proof)
	h.Record["vm_build_sha256"] = FileDigest(filepath.Join(h.Workspace, "experiments/vm/evidence/build.json"))
	Write(filepath.Join(h.Out, "vm-build.json"), Read(filepath.Join(h.Workspace, "experiments/vm/evidence/build.json")))
	return &vmSuite{h: h}
}

// start starts the broker with the verified VM runtime.
func (s *vmSuite) start() Object {
	return s.h.Start("--vm-runner", s.h.Runner, "--vm-workspace", s.h.Workspace, "--vm-proof", s.h.Proof)
}

// vmWaitFile waits for a VM verification artifact to appear.
func vmWaitFile(h *Harness, path string, timeout time.Duration) Object {
	end := time.Now().Add(timeout)
	next := time.Now().Add(10 * time.Second)
	for time.Now().Before(end) {
		if Exists(path) {
			var value Object
			body, err := os.ReadFile(path)
			if err == nil && json.Unmarshal(body, &value) == nil && value != nil {
				return Decode(body)
			}
		}
		if !time.Now().Before(next) {
			fmt.Println(string(Encoded(Object{"event": "WAITING_FOR_RUNTIME", "artifact": filepath.Base(path)})))
			next = time.Now().Add(10 * time.Second)
		}
		time.Sleep(50 * time.Millisecond)
	}
	h.Check("runtime_artifact_timeout_"+filepath.Base(path), false)
	return nil
}

// vmWaitJob waits for a VM job to enter the requested state.
func vmWaitJob(h *Harness, id string, timeout time.Duration) Object {
	end := time.Now().Add(timeout)
	for time.Now().Before(end) {
		status, job := h.Request("GET", "/v1/jobs/"+id, nil, nil, nil)
		h.Check("job_poll_"+id, status == 200)
		if finished(job) {
			return job
		}
		time.Sleep(100 * time.Millisecond)
	}
	h.Check("runtime_job_timeout", false)
	return nil
}

// vmWaitCLI observes job completion with the ordinary wait command.
func vmWaitCLI(h *Harness, id string) (int, Object) {
	code, job := h.command(345*time.Second, []string{"wait", id, "--require-pass", "--timeout", "330"}, nil)
	h.Check("wait_response", len(h.Responses[len(h.Responses)-1]) == 0)
	return code, job
}

// database records the job's VM state and associated resources.
func (s *vmSuite) database(job Object) Object {
	h := s.h
	attempt := h.Rows("SELECT * FROM attempts WHERE id=?", Str(job, "attempt_id"))
	runtime := h.Rows("SELECT * FROM runtime_runs WHERE attempt_id=?", Str(job, "attempt_id"))
	h.Check("attempt_runtime_rows", len(attempt) == 1 && len(runtime) == 1)
	return Object{"attempt": attempt[0], "runtime": runtime[0], "rejection_evidence": h.Rows("SELECT * FROM rejection_evidence WHERE attempt_id=?", Str(job, "attempt_id")), "remaining_pins": h.Count("SELECT count(*) FROM resource_pins WHERE owner_id=?", Str(job, "attempt_id")), "remaining_queue": h.Count("SELECT count(*) FROM scan_queue WHERE job_id=?", Str(job, "job_id"))}
}

// submit submits a corpus case and verify its intake receipt.
func (s *vmSuite) submit(test Object, key string) (Object, string) {
	h := s.h
	name := Str(test, "name")
	code, receipt := h.Submit("file", filepath.Join(h.InputDirectory, name), Object{"idempotency_key": key, "expected_type": Str(test, "kind"), "expected_sha256": Str(test, "sha256")}, nil)
	h.Check(key+"_intake", code == 0 && Str(receipt, "intake_status") == "COMMITTED" && Str(receipt, "input_receipt", "sha256") == Str(test, "sha256") && Int(receipt, "input_receipt", "byte_size") == Int(test, "bytes"))
	directory := filepath.Join(h.Data, "runtime", Str(receipt, "job", "attempt_id"))
	s.directories = append(s.directories, directory)
	return receipt, directory
}

// vmIdentityKey encodes the fixture process ID and start time as a comparison key.
func vmIdentityKey(identity Object) string {
	return string(Encoded([]any{Get(identity, "pid"), Get(identity, "start_abstime")}))
}

// stopped returns the verified summary and its path so recovery cases preserve the same evidence.
func (s *vmSuite) stopped(directory string) (Object, string) {
	h := s.h
	out := filepath.Join(directory, "output")
	path := "output/results.json"
	if Exists(filepath.Join(out, "recovery-results.json")) {
		path = "output/recovery-results.json"
	}
	summary := vmWaitFile(h, filepath.Join(directory, path), 45*time.Second)
	native := vmWaitFile(h, filepath.Join(out, "watchdog/results.json"), 5*time.Second)
	request := ReadJSON(filepath.Join(directory, "request.json"))
	terminal := Map(native, "terminal")
	h.Check(filepath.Base(directory)+"_native_stop", Bool(terminal, "all_exited") && Bool(native, "guardian_result_verified") && Bool(native, "cleanup_all_exited") && Bool(native, "temporary_service_absent") && Get(native, "emergency_owned_cleanup") != true)
	started := ReadJSON(filepath.Join(out, "vm-started.json"))
	exited := map[string]bool{}
	for _, row := range List(native, "cleanup_after") {
		id := Map(row, "identity")
		if Get(row, "same_identity_live") == false && hostvm.IdentityReadback(id)["same_identity_live"] == false {
			exited[vmIdentityKey(id)] = true
		}
	}
	identities := List(started, "processes")
	same := len(identities) == 3
	for _, row := range identities {
		same = same && exited[vmIdentityKey(Map(row))]
	}
	h.Check(filepath.Base(directory)+"_same_processes_exited", same)
	preparation := ReadJSON(filepath.Join(out, "preparation-intent.json"))
	h.Check(filepath.Base(directory)+"_raw_and_slot_reclaimed", Bool(summary, "raw_reclaimed") && Bool(summary, "vm_slot_finalized") && Int(summary, "reservation_charge_bytes") == 0 && Get(summary, "job_id") == Get(request, "job_id") && Get(summary, "attempt_id") == Get(request, "attempt_id") && Str(summary, "native_evidence", "sha256") == FileDigest(filepath.Join(out, "watchdog/results.json")) && !Exists(filepath.Join(Str(preparation, "run_directory"), "work.raw")))
	return summary, path
}

// persist persists the recorded results for the VM case.
func (s *vmSuite) persist(name string, receipt, job Object, directory string, reportRequired bool) Object {
	h := s.h
	summary, resultPath := s.stopped(directory)
	database := s.database(job)
	request := ReadJSON(filepath.Join(directory, "request.json"))
	original := filepath.Join(h.Data, "objects", Str(receipt, "input_receipt", "object_id"))
	stat, err := os.Stat(original)
	Must(err)
	h.Check(name+"_input_binding", Get(request, "job_id") == Get(job, "job_id") && Get(request, "attempt_id") == Get(job, "attempt_id") && Str(request, "expected_sha256") == Str(receipt, "input_receipt", "sha256") && Int(request, "byte_size") == Int(receipt, "input_receipt", "byte_size") && FileDigest(original) == Str(receipt, "input_receipt", "sha256") && stat.Size() == Int(receipt, "input_receipt", "byte_size"))
	h.Check(name+"_cleanup_accounting", Bool(job, "runtime_cleanup_complete") && Int(database, "runtime", "raw_reserved") == 0 && Int(database, "remaining_pins") == 0 && Int(database, "remaining_queue") == 0)
	h.Check(name+"_durable_attempt", Get(database, "attempt", "data", "verdict") == Get(job, "verdict") && Get(database, "attempt", "data", "phase") == Get(job, "phase") && Get(job, "release", "eligible") == false)
	reportPath := filepath.Join(directory, "output/report.json")
	if reportRequired {
		report := ReadJSON(reportPath)
		h.Check(name+"_report_binding", Get(report, "job_id") == Get(job, "job_id") && Get(report, "attempt_id") == Get(job, "attempt_id") && Equal(Get(report, "input"), Object{"sha256": Get(receipt, "input_receipt", "sha256"), "byte_size": Get(receipt, "input_receipt", "byte_size")}) && Int(report, "worker_uid") == 65534 && Int(report, "schema_version") == 2 && Str(report, "policy_digest") == "filegate-product-scan-v4" && Bool(report, "report_complete") && Bool(summary, "report_accepted") && Str(summary, "report_sha256") == FileDigest(reportPath) && Get(report, "result", "required_checks_complete") == false)
		if Int(request, "schema_version") == 2 {
			h.Check(name+"_format_only_av_incomplete", Str(report, "av_process_status") == "not_started" && Str(report, "av_result") == "inconclusive" && Get(report, "av", "binding") == nil && Int(report, "av", "normal_result_count") == 0 && len(List(report, "av", "objects")) == 0 && len(List(report, "av", "confirmed_detections")) == 0 && Equal(Get(report, "av", "reason_codes"), []string{"INCOMPLETE_REQUIRED_CHECKS"}))
		}
		if Str(job, "verdict") == "BLOCK" {
			evidence := List(database, "rejection_evidence")
			h.Check(name+"_validated_rejection", Str(report, "result", "structure_status") == "BLOCK" && Equal(Get(report, "result", "reason_codes"), []string{"UNSAFE_ARCHIVE_PATH"}) && len(List(report, "result", "confirmed_rejections")) == 1 && len(evidence) == 1 && Str(evidence[0], "report_sha256") == FileDigest(reportPath) && Str(evidence[0], "input_sha256") == Str(receipt, "input_receipt", "sha256") && Str(evidence[0], "job_id") == Str(job, "job_id") && Str(evidence[0], "reason_code") == "UNSAFE_ARCHIVE_PATH")
		}
	}
	files := []string{"request.json", resultPath, "output/vm-started.json", "output/preparation-intent.json", "output/raw-cleanup.json", "output/watchdog/results.json", "output/watchdog/config.json", "output/watchdog/events.jsonl", "output/watchdog/guardian-result.json", "output/watchdog/producer-source.json", "output/prepared.json"}
	if Get(summary, "recovery_evidence") != nil {
		for _, file := range []string{"cleanup-complete.json", "cleanup-intent.json", "stop-proof.json", "slot-owner.json", "preparation-owner.json", "prepared-identity.json"} {
			files = append(files, "output/"+file)
		}
	}
	if reportRequired || Exists(reportPath) {
		files = append(files, "output/report.json")
	}
	if Exists(filepath.Join(directory, "output/exchange.json")) {
		files = append(files, "output/exchange.json")
	}
	copied := Object{}
	for _, file := range files {
		destination := filepath.Join(h.Out, name, file)
		Write(destination, Read(filepath.Join(directory, file)))
		copied[file] = FileDigest(destination)
	}
	WriteJSON(filepath.Join(h.Out, name, "state.json"), Object{"intake": receipt, "job": job, "database": database})
	s.cases = append(s.cases, Object{"name": name, "job_id": job["job_id"], "attempt_id": job["attempt_id"], "verdict": job["verdict"], "artifacts_sha256": copied})
	h.Record["cases"] = s.cases
	return database
}

// finish stops the VM suite and record its final state.
func (s *vmSuite) finish() {
	h := s.h
	h.Stop(false)
	if s.runner != nil {
		h.Check("runner_exited", hostvm.IdentityReadback(s.runner)["same_identity_live"] == false)
	}
	for _, directory := range s.directories {
		s.stopped(directory)
	}
	h.Record["all_runtime_cleanup_confirmed"] = true
}

// directoriesAbsent checks that every external directory recorded for cleanup is gone.
func directoriesAbsent(intent Object) bool {
	return !slices.ContainsFunc(column(List(intent, "directories"), "path"), Exists)
}

// identitiesStopped checks that no native process recorded after cleanup is still running.
func identitiesStopped(native Object) bool {
	for _, row := range List(native, "cleanup_after") {
		if Get(row, "same_identity_live") != false {
			return false
		}
	}
	return true
}

// networkDisabled checks that the recorded VM arguments end up without a network device.
func networkDisabled(arguments []any) bool {
	disabled := false
	for i, value := range arguments {
		if i > 0 && arguments[i-1] == "-nic" {
			disabled = value == "none"
		}
	}
	return disabled
}

// slotReleased checks that the shared VM slot and its pending claim are gone.
func slotReleased(out string) bool {
	pending := Str(ReadJSON(filepath.Join(out, "resource-intent.json")), "slot_pending")
	return !Exists(filepath.Join(filepath.Dir(pending), "active-vm.json")) && !Exists(pending)
}

// stopRecordsBound checks that the cleanup and stop records are chained by digest and describe the same input.
func stopRecordsBound(out string, complete, intent, proof, binding Object) bool {
	proofSHA := FileDigest(filepath.Join(out, "stop-proof.json"))
	bound := Str(complete, "cleanup_intent_sha256") == FileDigest(filepath.Join(out, "cleanup-intent.json")) && Str(complete, "stop_proof_sha256") == proofSHA && Str(intent, "stop_proof_sha256") == proofSHA && Str(intent, "slot_owner_sha256") == FileDigest(filepath.Join(out, "slot-owner.json")) && Bool(proof, "stopped")
	for _, record := range []Object{complete, intent, proof} {
		bound = bound && Equal(record["kind"], proof["kind"])
		for key, want := range binding {
			bound = bound && Equal(record[key], want)
		}
	}
	return bound
}

// receiptGroups maps each digest group of a VM build receipt to the directory that its names are relative to.
func receiptGroups(workspace string) map[string]string {
	vm := filepath.Join(workspace, "experiments/vm")
	return map[string]string{"product_sources_sha256": workspace, "sources_sha256": vm, "external_sources_sha256": filepath.Join(workspace, "experiments"), "artifacts": vm}
}

// vmCorpus locates and unpack the verified fixture corpus.
func vmCorpus(h *Harness) string {
	archive := filepath.Join(h.Workspace, "experiments/vm/.build/contracts-fixtures.tar.gz")
	if h.Workspace == "" {
		archive = h.Paths["source"]
	}
	h.Check("fixture_corpus_available", archive != "" && Exists(archive))
	destination := filepath.Join(h.Out, "corpus")
	manifest := filepath.Join(h.Root, "experiments/contracts/corpus-v1.json")
	_, err := fixtures.ExtractCorpus(archive, manifest, destination, false)
	Must(err)
	h.Record["corpus_sha256"] = FileDigest(archive)
	h.Record["corpus_manifest_sha256"] = FileDigest(manifest)
	return destination
}

// vmCorpusCases reads the selected fixture cases from the corpus.
func vmCorpusCases(h *Harness, root, collection string, names []string) []Object {
	manifest := "fixture-manifest.json"
	if collection == "ooxml" {
		manifest = "ooxml-manifest.json"
	}
	value := ReadJSON(filepath.Join(root, manifest))
	rows := List(value, collection)
	if collection == "ooxml" {
		rows = List(value, "cases")
	}
	result := []Object{}
	for _, name := range names {
		var test Object
		for _, row := range rows {
			if Str(row, "id") == name {
				test = Map(row)
				break
			}
		}
		h.Check("fixture_exists_"+name, test != nil)
		source := filepath.Join(root, Str(test, "input"))
		body := Read(source)
		h.Check("fixture_identity_"+name, Digest(body) == Str(test, "sha256") && int64(len(body)) == Int(test, "bytes"))
		kind := Str(test, "metadata", "expected_type")
		if kind == "" {
			kind = "zip"
			if collection == "text_cases" {
				kind = "txt"
			}
		}
		copy := Decode(Encoded(test))
		copy["kind"] = kind
		copy["name"] = name + "." + kind
		Write(filepath.Join(h.InputDirectory, Str(copy, "name")), body)
		Write(filepath.Join(h.Out, "inputs", Str(copy, "name")), body)
		result = append(result, copy)
	}
	return result
}

// vmRunnerObserver builds an isolated broker that records runner outcomes.
func vmRunnerObserver(h *Harness) {
	path := filepath.Join(h.Root, "internal/broker/runtime.go")
	marker := "\tsummary, e := readRuntimeSummary(run)\n"
	exits := filepath.Join(h.Out, "runner-exits")
	Must(os.Mkdir(exits, 0700))
	insert := "\tif writePrivate(filepath.Join(" + string(Encoded(exits)) + ", run.job.AttemptID+\".json\"), map[string]any{\"schema\":1,\"job_id\":run.job.JobID,\"attempt_id\":run.job.AttemptID,\"finished_event\":seenFinished,\"exit_code\":cmd.ProcessState.ExitCode(),\"exit_success\":!runnerFailed})!=nil { panic(\"FIXTURE_RUNNER_EXIT_RECORD_FAILED\") }\n"
	binary := filepath.Join(h.Out, "filegate-observed")
	buildWithGatesClosed(h, "runner-exit", binary, map[string]string{path: ReplaceOnce(string(Read(path)), marker, insert+marker)})
	h.Binary = binary
}

// vmAssertRunnerExit requires a successful recorded runner exit for a job.
func vmAssertRunnerExit(h *Harness, job Object) {
	path := filepath.Join(h.Out, "runner-exits", Str(job, "attempt_id")+".json")
	value := ReadJSON(path)
	h.Check("runner_normal_exit_"+Str(job, "attempt_id"), Equal(value, Object{"schema": 1, "job_id": job["job_id"], "attempt_id": job["attempt_id"], "finished_event": true, "exit_code": 0, "exit_success": true}) && len(List(job, "execution_errors")) == 0)
}

// vmEntryInput describes a fixture input with its type, size, and digest.
func vmEntryInput(name, kind string, body []byte) Object {
	return Object{"id": strings.TrimSuffix(name, filepath.Ext(name)), "name": name, "kind": kind, "sha256": Digest(body), "bytes": len(body)}
}
