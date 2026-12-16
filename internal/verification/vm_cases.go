// Run VM verification for scans, documents, and URL intake.
package verification

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"filegate.local/filegate/internal/buildtools"
	"filegate.local/filegate/internal/hostvm"
)

// init registers the VM case suites.
func init() {
	Register("vm", runVM)
	Register("documents", runVMDocuments)
	Register("url", runVMURL)
	Register("product-av-vm", runProductAVVM)
}

// Build a single-page PDF with an optional embedded JSON file.
func vmPDF(attachment []byte) []byte {
	objects := []string{
		"<</Type/Catalog/Pages 2 0 R>>",
		"<</Type/Pages/Kids[3 0 R]/Count 1>>",
		"<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]/Resources<<>>/Contents 4 0 R>>",
		"<</Length 3>>\nstream\nq Q\nendstream",
	}
	if attachment != nil {
		objects[0] = "<</Type/Catalog/Pages 2 0 R/Names<</EmbeddedFiles<</Names[(note.json) 5 0 R]>>>>>>"
		objects = append(objects, "<</Type/Filespec/F(note.json)/EF<</F 6 0 R>>>>",
			fmt.Sprintf("<</Type/EmbeddedFile/Length %d>>\nstream\n%s\nendstream", len(attachment), attachment))
	}
	return vmPDFBytes("1.7", objects)
}

// Exercise bookmark counts, tab order and a highly compressed image in one PDF.
func vmOutlinePDF(pageExtra string) []byte {
	var image bytes.Buffer
	writer := zlib.NewWriter(&image)
	_, err := writer.Write(make([]byte, 256*256))
	Must(err)
	Must(writer.Close())
	content := "q 64 0 0 64 10 10 cm /Sample Do Q BT /F1 12 Tf 10 140 Td (JavaScript: const sum = 2 + 3;) Tj ET"
	return vmPDFBytes("1.4", []string{
		"<</Type/Catalog/Pages 2 0 R/Outlines 5 0 R>>",
		"<</Type/Pages/Kids[3 0 R]/Count 1>>",
		"<</Type/Page/Parent 2 0 R/MediaBox[0 0 240 200]/Resources<</Font<</F1 8 0 R>>/XObject<</Sample 9 0 R>>>>/Contents 4 0 R/Tabs/S " + pageExtra + ">>",
		fmt.Sprintf("<</Length %d>>\nstream\n%s\nendstream", len(content), content),
		"<</Type/Outlines/First 6 0 R/Last 6 0 R>>",
		"<</Title(Chapter)/Parent 5 0 R/First 7 0 R/Last 7 0 R>>",
		"<</Title(Example)/Parent 6 0 R/Dest[3 0 R /Fit]>>",
		"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>",
		fmt.Sprintf("<</Type/XObject/Subtype/Image/ColorSpace/DeviceGray/Width 256/Height 256/BitsPerComponent 8/Filter/FlateDecode/Length %d>>\nstream\n%s\nendstream", image.Len(), image.Bytes()),
	})
}

// Write the cross-reference table from the actual offsets of the fixture objects.
func vmPDFBytes(version string, objects []string) []byte {
	var pdf, offsets bytes.Buffer
	pdf.WriteString("%PDF-" + version + "\n")
	for i, object := range objects {
		fmt.Fprintf(&offsets, "%010d 00000 n \n", pdf.Len())
		fmt.Fprintf(&pdf, "%d 0 obj\n%s\nendobj\n", i+1, object)
	}
	size, start := len(objects)+1, pdf.Len()
	fmt.Fprintf(&pdf, "xref\n0 %d\n0000000000 65535 f \n%strailer\n<</Root 1 0 R/Size %d>>\nstartxref\n%d\n%%%%EOF\n", size, offsets.Bytes(), size, start)
	return pdf.Bytes()
}

// Combine supported formats to check nested inspection in a single job.
func vmMixedZIP(root string, pdf, document []byte) []byte {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, item := range []struct {
		name string
		body []byte
	}{
		{"plain.pdf", pdf},
		{"data.json", document},
		{"word.docx", Read(filepath.Join(root, "inputs", "ooxml_docx_plain.bin"))},
		{"picture.png", Read(filepath.Join(root, "inputs", "image_png_color_2_depth_8.bin"))},
	} {
		header := &zip.FileHeader{Name: item.name, Method: zip.Store}
		header.SetMode(0600)
		target, err := w.CreateHeader(header)
		Must(err)
		_, err = target.Write(item.body)
		Must(err)
	}
	Must(w.Close())
	return buf.Bytes()
}

// runVM checks the selected VM cases using the verified runtime.
func runVM(h *Harness) {
	s := newVMSuite(h)
	defer s.finish()
	vmRunnerObserver(h)
	root := vmCorpus(h)
	text := vmCorpusCases(h, root, "text_cases", []string{"ascii"})[0]
	archive := vmCorpusCases(h, root, "cases", []string{"parent_path"})[0]
	document, binary := []byte("{\"count\":5}\n"), []byte{0, 0xff, 0x80, 1}
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	_, err := writer.Write(document)
	Must(err)
	Must(writer.Close())
	Write(filepath.Join(h.InputDirectory, "data.json"), document)
	Write(filepath.Join(h.InputDirectory, "document.png"), document)
	invalid := []byte(`{"count":1,"count":2}`)
	Write(filepath.Join(h.InputDirectory, "invalid.json"), invalid)
	Write(filepath.Join(h.InputDirectory, "data.bin.png"), binary)
	Write(filepath.Join(h.InputDirectory, "data.unknown"), compressed.Bytes())
	pdf, attached := vmPDF(nil), vmPDF(document)
	Write(filepath.Join(h.InputDirectory, "plain.pdf"), pdf)
	Write(filepath.Join(h.InputDirectory, "attached.pdf"), attached)
	broken := vmOutlinePDF("/Annots[5 0 R]")
	Write(filepath.Join(h.InputDirectory, "broken.pdf"), broken)
	mixed := vmMixedZIP(root, vmOutlinePDF(""), document)
	Write(filepath.Join(h.InputDirectory, "mixed.zip"), mixed)
	h.Check("existing_fixture_expectations", Str(text, "expected", "text_validation") == "ACCEPT_TXT_STRUCTURE" && Str(archive, "expected", "zip_validation") == "BLOCK" && Str(archive, "expected", "reason") == "UNSAFE_ARCHIVE_PATH")
	h.Check("gates_closed", GatesClosed(s.start()))
	var blocked Object
	var blockedDB Object
	for _, test := range []struct {
		name, verdict string
		code          int
		input         Object
	}{{"normal-txt", "HOLD", 10, text}, {"unsafe-zip", "BLOCK", 20, archive},
		{"json", "HOLD", 10, vmEntryInput("data.json", "", document)},
		{"renamed-json", "HOLD", 10, vmEntryInput("document.png", "", document)},
		{"invalid-json", "HOLD", 10, vmEntryInput("invalid.json", "", invalid)},
		{"pdf", "HOLD", 10, vmEntryInput("plain.pdf", "", pdf)},
		{"attached-pdf", "HOLD", 10, vmEntryInput("attached.pdf", "", attached)},
		{"broken-pdf", "HOLD", 10, vmEntryInput("broken.pdf", "", broken)},
		{"mixed-zip", "HOLD", 10, vmEntryInput("mixed.zip", "", mixed)},
		{"unknown-binary", "HOLD", 10, vmEntryInput("data.bin.png", "", binary)},
		{"scan-only-gzip", "HOLD", 10, vmEntryInput("data.unknown", "", compressed.Bytes())}} {
		fmt.Println(string(Encoded(Object{"event": "STARTING_CASE", "case": test.name})))
		receipt, directory := s.submit(test.input, test.name)
		code, job := vmWaitCLI(h, Str(receipt, "job_id"))
		h.Check(test.name+"_terminal", code == test.code && Str(job, "phase") == "FINISHED" && Str(job, "verdict") == test.verdict)
		vmAssertRunnerExit(h, job)
		db := s.persist(test.name, receipt, job, directory, true)
		manifest := List(ReadJSON(filepath.Join(directory, "output/report.json")), "result", "manifest")
		h.Check(test.name+"_original_required_for_av", len(manifest) > 0 && Bool(manifest[0], "av_required") && Str(manifest[0], "sha256") == Str(test.input, "sha256") && Int(manifest[0], "byte_size") == Int(test.input, "bytes"))
		scope := Map(job, "scan_details", "scope")
		switch test.name {
		case "json", "renamed-json":
			h.Check(test.name+"_structure_verified", Str(scope, "format") == "json" && Bool(scope, "structure_complete") &&
				Contains(Get(ReadJSON(filepath.Join(directory, "output/report.json")), "result", "completed_checks"), "json-structure"))
			if test.name == "renamed-json" {
				h.Check("renamed_json_extension_mismatch", Contains(Get(job, "reason_codes"), "UNSUPPORTED_FORMAT"))
			}
		case "invalid-json":
			h.Check("duplicate_json_key_rejected", !Bool(scope, "structure_complete") && Contains(Get(job, "reason_codes"), "INVALID_JSON"))
		case "pdf":
			checks := Get(ReadJSON(filepath.Join(directory, "output/report.json")), "result", "completed_checks")
			h.Check("pdf_structure_verified", Str(scope, "format") == "pdf" && Bool(scope, "structure_complete") &&
				Contains(checks, "pdf-structure") && Contains(checks, "pdf-passive"))
		case "attached-pdf":
			h.Check("pdf_attachment_required_for_av", Str(scope, "format") == "pdf" && Contains(Get(job, "reason_codes"), "PDF_ATTACHMENTS") &&
				len(manifest) == 2 && Bool(manifest[1], "av_required") && Str(manifest[1], "sha256") == Digest(document) && Int(job, "coverage", "required_av_input_count") == 2)
		case "broken-pdf":
			h.Check("invalid_annotation_still_rejected", !Bool(scope, "structure_complete") && Contains(Get(job, "reason_codes"), "PDF_STRUCTURE_UNVERIFIED"))
		case "mixed-zip":
			checks := Get(ReadJSON(filepath.Join(directory, "output/report.json")), "result", "completed_checks")
			h.Check("pdf_display_settings_verified", Bool(scope, "pdf_bookmarks_recounted") && Bool(scope, "pdf_legacy_tabs") && Bool(scope, "pdf_image_size_verified"))
			h.Check("mixed_format_checks_received", Bool(scope, "structure_complete") && len(manifest) == 8 &&
				Contains(checks, "pdf-passive") && Contains(checks, "json-structure") && Contains(checks, "ooxml-profile") && Contains(checks, "image-decode"))
		case "unknown-binary":
			h.Check("binary_format_incomplete", Str(scope, "format") == "unknown" && Get(scope, "structure_complete") == false && Contains(Get(job, "reason_codes"), "UNSUPPORTED_FORMAT"))
		case "scan-only-gzip":
			h.Check("gzip_member_required_for_av", Str(scope, "format") == "gzip" && Contains(Get(job, "reason_codes"), "SCAN_ONLY_FORMAT") &&
				len(manifest) == 2 && Str(manifest[1], "sha256") == Digest(document) && Bool(manifest[1], "av_required") && Int(job, "coverage", "required_av_input_count") == 2)
		}
		if test.verdict == "BLOCK" {
			blocked = job
			blockedDB = db
		}
	}
	h.Stop(false)
	s.start()
	status, reopened := h.Request("GET", "/v1/jobs/"+Str(blocked, "job_id"), nil, nil, nil)
	h.Check("block_survives_restart", status == 200 && Str(reopened, "verdict") == "BLOCK" && Equal(s.database(reopened)["rejection_evidence"], blockedDB["rejection_evidence"]))
	receipt, directory := s.submit(text, "broker-death")
	started := vmWaitFile(h, filepath.Join(directory, "output/vm-started.json"), 90*time.Second)
	roles := map[string]bool{}
	identities := List(started, "processes")
	valid := len(identities) == 3
	for _, row := range identities {
		role := Str(row, "role")
		valid = valid && !roles[role] && Int(row, "pid") > 1 && Int(row, "start_abstime") > 0
		roles[role] = true
	}
	h.Check("kill_bound_to_live_attempt", Get(started, "job_id") == Get(receipt, "job_id") && Get(started, "attempt_id") == Get(receipt, "job", "attempt_id") && valid && roles["guardian"] && roles["vm"] && roles["helper"])
	children := Execute(h.Root, []string{"/usr/bin/pgrep", "-P", strconv.Itoa(h.Process.Process.Pid)}, nil, 5*time.Second)
	pids := strings.Fields(string(children.Stdout))
	h.Check("single_direct_runner", children.ExitCode == 0 && len(pids) == 1)
	pid, err := strconv.Atoi(pids[0])
	Must(err)
	identity, err := hostvm.NativeIdentity(pid)
	Must(err)
	h.Check("runner_start_identity", identity != nil && Int(identity, "start_abstime") > 0 && Int(identity, "exit_abstime") == 0)
	s.runner = Object{"pid": pid, "start_abstime": identity["start_abstime"]}
	h.Stop(true)
	s.stopped(directory)
	end := time.Now().Add(15 * time.Second)
	for time.Now().Before(end) && hostvm.IdentityReadback(s.runner)["same_identity_live"] != false {
		time.Sleep(50 * time.Millisecond)
	}
	h.Check("orphan_runner_exited", hostvm.IdentityReadback(s.runner)["same_identity_live"] == false)
	s.start()
	job := vmWaitJob(h, Str(receipt, "job_id"), 45*time.Second)
	h.Check("broker_death_recovers_hold", Str(job, "phase") == "FAILED" && Str(job, "verdict") == "HOLD" && Contains(Get(job, "execution_errors"), "INTERRUPTED"))
	s.persist("broker-death", receipt, job, directory, false)
}

// runVMDocuments verifies document handling using the VM fixture corpus.
func runVMDocuments(h *Harness) {
	s := newVMSuite(h)
	defer s.finish()
	root := vmCorpus(h)
	cases := vmCorpusCases(h, root, "ooxml", []string{"docx_plain", "xlsx_values", "docx_field_simple_ddeauto", "xlsx_formula_image", "docx_content_type_mismatch"})
	h.Check("gates_closed", GatesClosed(s.start()))
	for _, test := range cases {
		name := Str(test, "id")
		receipt, directory := s.submit(test, name)
		code, job := vmWaitCLI(h, Str(receipt, "job_id"))
		h.Check(name+"_terminal_hold", code == 10 && Str(job, "phase") == "FINISHED" && Str(job, "verdict") == "HOLD" && len(List(job, "execution_errors")) == 0 && Get(job, "release", "eligible") == false)
		db := s.persist(name, receipt, job, directory, true)
		report := ReadJSON(filepath.Join(directory, "output/report.json"))
		expected := Map(test, "expected")
		reason := Str(expected, "reason")
		reasons := []string{}
		if reason != "" {
			reasons = append(reasons, reason)
		}
		h.Check(name+"_profile_result", Get(report, "result", "structure_status") == Get(expected, "product_validation") && Equal(Get(report, "result", "reason_codes"), reasons) && len(db["rejection_evidence"].([]Object)) == 0)
		if Str(expected, "product_validation") == "ACCEPT_FORMAT_STRUCTURE" {
			manifest := List(report, "result", "manifest")
			valid := Bool(report, "manifest_complete") && len(manifest) > 0 && Str(manifest[0], "format") == Str(test, "kind") && Str(manifest[0], "kind") == "container"
			formats := []string{}
			for i, item := range manifest {
				formats = append(formats, Str(item, "format"))
				if i > 0 {
					valid = valid && Str(item, "format") == "ooxml-part" && Str(item, "parent_id") == Str(manifest[0], "object_id") && Bool(item, "av_required")
				}
			}
			for _, check := range List(expected, "completed_checks") {
				valid = valid && Contains(Get(report, "result", "completed_checks"), check)
			}
			h.Check(name+"_complete_ooxml_manifest", valid && Int(report, "result", "required_av_input_count") == int64(len(manifest)) && Int(report, "result", "archive_entry_count") == Int(expected, "archive_entry_count") && Int(report, "result", "required_av_input_count") == Int(expected, "required_av_input_count") && Equal(formats, Get(expected, "manifest_formats")))
		} else {
			h.Check(name+"_reason_persists", Get(report, "manifest_complete") == false && Contains(Get(job, "reason_codes"), reason))
		}
	}
	h.Stop(false)
	s.start()
	for _, test := range s.cases {
		status, job := h.Request("GET", "/v1/jobs/"+Str(test, "job_id"), nil, nil, nil)
		saved := ReadJSON(filepath.Join(h.Out, Str(test, "name"), "state.json"))
		h.Check(Str(test, "name")+"_restart_preserves_hold", status == 200 && Str(job, "verdict") == "HOLD" && Equal(job, Get(saved, "job")))
	}
}

// runVMURL verifies URL intake using a local VM test network fixture.
func runVMURL(h *Harness) {
	info, stopNetwork := StartNetworkFixture(h)
	expectedCounts := Object{"/ok": 2, "/hash": 1, "/broken": 1, "/status": 1}
	// Stop the local network fixture and check its request counts.
	defer func() {
		if failure := recover(); failure != nil {
			// Preserve the original failure if fixture cleanup also fails.
			defer func() { panic(failure) }()
		}
		stopNetwork()
		h.Check("url_fixture_exact_counts", Equal(h.Record["tls_fixture_counts"], expectedCounts))
	}()
	binary := filepath.Join(h.Out, "filegate-url")
	source := filepath.Join(h.Root, "internal/acquire/network.go")
	buildWithGatesClosed(h, "url-network", binary, map[string]string{source: NetworkFactory(info)})
	h.Binary = binary
	var suite *vmSuite
	if !h.IntakeOnly {
		suite = newVMSuite(h)
		defer suite.finish()
		h.Check("gates_closed", GatesClosed(suite.start()))
	} else {
		h.Check("gates_closed", GatesClosed(h.Start()))
	}
	defer h.Stop(false)
	// Submit a URL to the local verification transport.
	submit := func(path, expected string) (int, Object) {
		url := "https://example.com/" + path + "?synthetic=PRIVATE_URL_QUERY_MARKER"
		return h.CLIInput([]byte(url+"\n"), "submit", "url", "--url-stdin", "--idempotency-key", "url-"+path, "--expected-type", "txt", "--expected-sha256", expected)
	}
	code, first := submit("ok", Str(info, "sha256"))
	h.Check("url_initial_receipt", code == 0 && Str(first, "job_id") != "" && Get(first, "replayed") == false)
	var job Object
	if h.IntakeOnly {
		job = vmWaitJob(h, Str(first, "job_id"), 30*time.Second)
	} else {
		code, job = vmWaitCLI(h, Str(first, "job_id"))
		h.Check("url_vm_hold", code == 10)
	}
	h.Check("url_complete_holds", Str(job, "verdict") == "HOLD" && Str(job, "intake_status") == "COMMITTED" && Get(job, "release", "eligible") == false)
	receipt := Map(job, "input_receipt")
	original := Read(filepath.Join(h.Data, "objects", Str(receipt, "object_id")))
	h.Check("url_original_binding", Str(receipt, "sha256") == Str(info, "sha256") && Int(receipt, "byte_size") == Int(info, "byte_size") && string(original) == Str(info, "body"))
	code, replay := submit("ok", Str(info, "sha256"))
	h.Check("url_replay_does_not_refetch", code == 0 && Bool(replay, "replayed") && Get(replay, "current_input_checked") == false && Get(replay, "job_id") == Get(first, "job_id") && Equal(Get(replay, "input_receipt"), receipt))
	if suite != nil {
		directory := filepath.Join(h.Data, "runtime", Str(job, "attempt_id"))
		suite.directories = append(suite.directories, directory)
		suite.persist("url-txt", replay, job, directory, true)
	}
	for _, test := range []struct{ path, expected, reason string }{{"hash", strings.Repeat("0", 64), "INPUT_HASH_MISMATCH"}, {"broken", Str(info, "sha256"), "DOWNLOAD_INCOMPLETE"}, {"status", Str(info, "sha256"), "DOWNLOAD_HTTP_STATUS"}} {
		code, submitted := submit(test.path, test.expected)
		h.Check(test.path+"_accepted_for_acquisition", code == 0)
		failed := vmWaitJob(h, Str(submitted, "job_id"), 30*time.Second)
		h.Check(test.path+"_failed_without_original", Str(failed, "phase") == "FAILED" && Str(failed, "verdict") == "HOLD" && Get(failed, "input_receipt") == nil && Contains(Get(failed, "execution_errors"), test.reason) && Bool(failed, "runtime_cleanup_complete") && Get(failed, "release", "eligible") == false)
	}
	metadata := vmRows(h, "SELECT data FROM intake_metadata WHERE job_id=?", Str(first, "job_id"))
	h.Check("response_mime_persisted", len(metadata) == 1 && Str(metadata[0], "data", "declared_media_type") == "text/plain")
	partials, err := os.ReadDir(filepath.Join(h.Data, "partial"))
	Must(err)
	objects, err := os.ReadDir(filepath.Join(h.Data, "objects"))
	Must(err)
	h.Check("only_success_commits_original", vmScalar(h, "SELECT count(*) FROM reservations") == 0 && len(partials) == 0 && len(objects) == 1)
	h.Stop(false)
	if suite != nil {
		suite.start()
	} else {
		h.Start()
	}
	code, replay = submit("ok", Str(info, "sha256"))
	h.Check("url_replay_survives_restart", code == 0 && Bool(replay, "replayed") && Get(replay, "job_id") == Get(first, "job_id") && Equal(Get(replay, "input_receipt"), receipt) && Str(replay, "job", "verdict") == "HOLD")
	code, unspecified := h.CLIInput([]byte("https://example.com/ok\n"), "submit", "url", "--url-stdin", "--idempotency-key", "url-no-type")
	h.Check("url_no_type_receipt", code == 0 && Str(unspecified, "job_id") != "")
	code, job = vmWaitCLI(h, Str(unspecified, "job_id"))
	h.Check("url_no_type_scan_only", code == 10 && Str(job, "input_receipt", "sha256") == Str(info, "sha256") && Get(job, "release", "eligible") == false)
	if suite != nil {
		directory := filepath.Join(h.Data, "runtime", Str(job, "attempt_id"))
		suite.directories = append(suite.directories, directory)
		h.Check("url_no_type_original_required_for_av", Contains(Get(job, "reason_codes"), "EXPECTED_TYPE_REQUIRED") &&
			Bool(job, "scan_details", "scope", "structure_complete") && Int(job, "coverage", "required_av_input_count") == 1)
	}
	h.Stop(false)
	leaked := bytes.Contains(Read(filepath.Join(h.Data, "state.sqlite")), []byte("PRIVATE_URL_QUERY_MARKER"))
	for _, body := range append(h.Logs, h.Responses...) {
		leaked = leaked || bytes.Contains(body, []byte("PRIVATE_URL_QUERY_MARKER"))
	}
	h.Check("url_query_not_persisted_or_logged", !leaked)
	h.Record["expected_fixture_counts"] = expectedCounts
}

// runProductAVVM verifies the product AV path with its recorded VM build.
func runProductAVVM(h *Harness) {
	s := newVMSuite(h)
	build := ReadJSON(filepath.Join(h.Workspace, "experiments/vm/evidence/build.json"))
	h.Check("fixture_profile_adoption_disabled", Get(build, "normal_product_profile_installed") == false && Get(build, "official_definitions_adopted") == false)
	observation := Str(build, "av_fixture", "observation_path")
	h.Check("fixture_observation_binding", observation != "" && FileDigest(observation) == Str(build, "av_fixture", "observation_sha256"))
	inputs := filepath.Join(h.Out, "inputs")
	generated, err := buildtools.GenerateAVFixtures(h.Workspace, inputs, observation)
	Must(err)
	h.Check("installed_fixture_inputs_exact", Equal(generated["files_sha256"], Get(build, "av_fixture", "files_sha256")))
	Write(filepath.Join(h.Out, "observation-matrix.json"), Read(observation))
	expectedCases := List(ReadJSON(filepath.Join(inputs, "product-fixtures/manifest.json")), "cases")
	out := filepath.Join(h.Out, "runtime")
	result := Execute(h.Workspace, []string{h.Runner, "--fixture", "product-av-normalization", "--out", out, "--proof", h.Proof}, nil, 330*time.Second)
	h.Record["runtime_exit_code"] = result.ExitCode
	runtime := ReadJSON(filepath.Join(out, "results.json"))
	h.Check("protected_runtime_and_cleanup", result.ExitCode == 0 && Bool(runtime, "passed") && Bool(runtime, "raw_reclaimed") && Bool(runtime, "vm_slot_finalized") && Int(runtime, "reservation_charge_bytes") == 0 && Get(runtime, "product_enabled") == false && Get(runtime, "stage0_gate_passed") == false)
	exchange := ReadJSON(filepath.Join(out, "exchange.json"))
	events := []Object{}
	for _, event := range List(exchange, "events") {
		if Str(event, "event") == "product_av_result" {
			events = append(events, Map(event))
		}
	}
	h.Check("single_fixture_report", len(events) == 1)
	cases := List(events[0], "cases")
	actualExpected := []any{}
	for _, test := range cases {
		actualExpected = append(actualExpected, Get(test, "expected"))
	}
	h.Check("exact_four_case_set", len(cases) == 4 && Equal(actualExpected, expectedCases))
	for _, test := range cases {
		expected, actual := Map(test, "expected"), Map(test, "actual")
		engine, form := Map(actual, "av"), Map(actual, "result")
		name := Str(expected, "id")
		h.Check(name+"_result", Bool(test, "passed") && Int(actual, "schema_version") == 1 && Str(engine, "process_status") == "completed" && Bool(engine, "results_complete") && Bool(engine, "binding_verified") && Get(engine, "av_result") == Get(expected, "expected_av_result") && len(List(engine, "reason_codes")) == 0 && Int(engine, "required_input_count") == Int(expected, "expected_required_count") && Int(engine, "normal_result_count") == Int(expected, "expected_required_count") && int64(len(List(engine, "confirmed_detections"))) == Int(expected, "expected_detected_count"))
		required, normal := map[string]bool{}, map[string]bool{}
		// Build a key from the reported artifact identity.
		key := func(item any) string {
			return string(Encoded([]any{Get(item, "object_id"), Get(item, "sha256"), Get(item, "byte_size")}))
		}
		for _, item := range List(form, "manifest") {
			if Bool(item, "av_required") {
				required[key(item)] = true
			}
		}
		for _, item := range List(engine, "objects") {
			if Bool(item, "input_verified") && Bool(item, "normal_result_present") {
				normal[key(item)] = true
			}
		}
		h.Check(name+"_object_set", Equal(required, normal) && len(normal) == len(List(engine, "objects")))
		manifest := List(form, "manifest")
		h.Check(name+"_binding", Bool(engine, "binding", "fixture_definitions_only") && Str(engine, "binding", "profile_sha256") == FileDigest(filepath.Join(inputs, "product-profile-fixture.json")) && Str(engine, "binding", "observation_sha256") == Str(build, "av_fixture", "observation_sha256") && len(manifest) > 0 && Str(manifest[0], "sha256") == Str(expected, "sha256") && Get(form, "required_checks_complete") == false)
	}
	native := ReadJSON(filepath.Join(out, "watchdog/results.json"))
	state, err := hostvm.New(h.Workspace)
	Must(err)
	kind, err := state.NativeChecks(native)
	Must(err)
	preparation := ReadJSON(filepath.Join(out, "preparation-intent.json"))
	h.Check("fixture_cleanup_independent_readback", kind == "native_guardian" && Get(native, "emergency_owned_cleanup") != true && !Exists(Str(preparation, "run_directory")) && !Exists(Str(native, "control_directory")) && !Exists(filepath.Join(state.State, "active-vm.json")))
	h.Record["fixture_definitions_only"] = true
	h.Record["official_definitions_adopted"] = false
	h.Record["runtime_sha256"] = FileDigest(filepath.Join(out, "results.json"))
	h.Record["all_runtime_cleanup_confirmed"] = true
	s.directories = nil
}
