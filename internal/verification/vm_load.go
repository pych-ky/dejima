// Verify VM load and capacity boundaries with synthetic inputs.
package verification

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"filegate.local/filegate/internal/hostvm"
)

// init registers the VM load and capacity suites.
func init() { Register("load", runVMLoad); Register("capacity-boundaries", runVMCapacity) }

// vmRepack repacks an archive for a synthetic load input.
func vmRepack(body []byte, part, start, end, replacement string) []byte {
	source, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	Must(err)
	var out bytes.Buffer
	writer := zip.NewWriter(&out)
	found := false
	for _, entry := range source.File {
		reader, err := entry.Open()
		Must(err)
		data, err := io.ReadAll(reader)
		Must(err)
		Must(reader.Close())
		if entry.Name == part {
			content := string(data)
			left, right := strings.Index(content, start), strings.Index(content, end)
			if left < 0 || right <= left {
				panic(Failure{"ooxml_load_part_marker"})
			}
			content = content[:left+len(start)] + replacement + content[right:]
			data = []byte(content)
			found = true
		}
		header := entry.FileHeader
		header.Extra = nil
		target, err := writer.CreateHeader(&header)
		Must(err)
		_, err = target.Write(data)
		Must(err)
	}
	Must(writer.Close())
	if !found {
		panic(Failure{"ooxml_load_part_missing"})
	}
	return out.Bytes()
}

// vmLoadInputs prepares the corpus cases for the load suite.
func vmLoadInputs(h *Harness) []Object {
	root := vmCorpus(h)
	office := vmCorpusCases(h, root, "ooxml", []string{"docx_plain", "xlsx_values"})
	// Save a synthetic input with the number of objects that the scan must cover.
	add := func(name, kind string, body []byte, required int) Object {
		Write(filepath.Join(h.InputDirectory, name), body)
		Write(filepath.Join(h.Out, "inputs", name), body)
		test := vmEntryInput(name, kind, body)
		test["required_av_inputs"] = required
		return test
	}
	block := []byte("Synthetic FileGate measurement text.\n")
	chunk := bytes.Repeat(block, (1<<20)/len(block)+1)[:1<<20]
	text := add("large.txt", "txt", bytes.Repeat(chunk, 64), 1)
	var archive bytes.Buffer
	zipWriter := zip.NewWriter(&archive)
	for i := range 9500 {
		header := &zip.FileHeader{Name: fmt.Sprintf("synthetic_%05d.txt", i), Method: zip.Store}
		header.SetMode(0644)
		target, err := zipWriter.CreateHeader(header)
		Must(err)
		_, err = target.Write(bytes.Repeat([]byte("Synthetic ordinary text.\n"), 10))
		Must(err)
	}
	Must(zipWriter.Close())
	var paragraphs, rows strings.Builder
	for i := range 10000 {
		fmt.Fprintf(&paragraphs, "<w:p><w:r><w:t>Synthetic paragraph %d.</w:t></w:r></w:p>", i)
		fmt.Fprintf(&rows, "<row r=\"%d\"><c r=\"A%d\"><v>%d</v></c><c r=\"B%d\" t=\"b\"><v>1</v></c></row>", i+1, i+1, i+1, i+1)
	}
	docx := vmRepack(Read(filepath.Join(h.InputDirectory, Str(office[0], "name"))), "word/document.xml", "<w:body>", "</w:body>", paragraphs.String())
	xlsx := vmRepack(Read(filepath.Join(h.InputDirectory, Str(office[1], "name"))), "xl/worksheets/sheet1.xml", "<sheetData>", "</sheetData>", rows.String())
	inputs := []Object{text, add("many.zip", "zip", archive.Bytes(), 9501), add("paragraphs.docx", "docx", docx, 4), add("values.xlsx", "xlsx", xlsx, 6)}
	WriteJSON(filepath.Join(h.Out, "input-manifest.json"), inputs)
	return inputs
}

// runVMLoad verifies VM behavior under the selected fixture load.
func runVMLoad(h *Harness) {
	VerifyBinaryProof(h)
	s := newVMSuite(h)
	defer s.finish()
	inputs := vmLoadInputs(h)
	h.Check("gates_closed", GatesClosed(s.start()))
	measurements := []Object{}
	for _, test := range inputs {
		started := time.Now()
		receipt, directory := s.submit(test, Str(test, "kind"))
		samples := []Object{}
		var job Object
		for {
			status, current := h.Request("GET", "/v1/jobs/"+Str(receipt, "job_id"), nil, nil, nil)
			h.Check("load_job_poll", status == 200)
			identity, err := hostvm.NativeIdentity(h.Process.Process.Pid)
			Must(err)
			h.Check("broker_memory_available", identity != nil)
			samples = append(samples, Object{"elapsed_seconds": time.Since(started).Seconds(), "broker_resident_bytes": identity["resident_bytes"]})
			if finished(current) {
				job = current
				break
			}
			h.Check("load_job_deadline", time.Since(started) < 315*time.Second)
			time.Sleep(time.Second)
		}
		name := Str(test, "kind")
		h.Check(name+"_format_only_hold", Str(job, "phase") == "FINISHED" && Str(job, "verdict") == "HOLD" && Bool(job, "runtime_cleanup_complete"))
		s.persist(name, receipt, job, directory, true)
		report := ReadJSON(filepath.Join(directory, "output/report.json"))
		h.Check(name+"_all_objects_checked", Int(report, "result", "required_av_input_count") == Int(test, "required_av_inputs") && Bool(report, "result", "format_checks_complete"))
		native := ReadJSON(filepath.Join(directory, "output/watchdog/results.json"))
		peak, count := int64(0), 0
		for _, event := range List(native, "events") {
			if Str(event, "event") == "SAMPLE" && Int(event, "observed_memory_bytes") >= 0 {
				count++
				peak = max(peak, Int(event, "observed_memory_bytes"))
			}
		}
		h.Check(name+"_bounded_native_memory", count > 0 && peak < 2<<30)
		h.Check(name+"_within_job_deadline", time.Since(started) < 300*time.Second)
		brokerPeak := int64(0)
		for _, sample := range samples {
			brokerPeak = max(brokerPeak, Int(sample, "broker_resident_bytes"))
		}
		measurements = append(measurements, Object{"case": test, "intake_to_finished_seconds": time.Since(started).Seconds(), "broker_resident_observed_after_intake_max_bytes": brokerPeak, "broker_sample_interval_seconds": 1, "native_observed_memory_peak_bytes": peak, "native_memory_samples": count, "native_auxiliary_resources": native["auxiliary_resources"], "broker_samples": samples})
		WriteJSON(filepath.Join(h.Out, "measurements.json"), measurements)
	}
	h.Record["measurements"] = measurements
	h.Record["not_demonstrated"] = []string{"AV scan performance", "customer material", "RSS peak during intake", "concurrent update/release", "GUI performance"}
}

// copyArtifact streams a large verification artifact to a private file.
func copyArtifact(source, target string) {
	Must(os.MkdirAll(filepath.Dir(target), 0700))
	input, err := os.Open(source)
	Must(err)
	defer input.Close()
	output, err := os.Create(target)
	Must(err)
	defer output.Close()
	_, err = io.Copy(output, input)
	Must(err)
}

// vmLedger records the resource counts for capacity verification.
func vmLedger(h *Harness) Object {
	value, _ := h.Counts("objects", "reservations", "runtime_runs", "resource_pins", "scan_queue")
	value["raw_reserved"] = h.Count("SELECT coalesce(sum(raw_reserved),0) FROM runtime_runs")
	for _, name := range []string{"partial", "objects"} {
		value[name+"_files"] = entryNames(filepath.Join(h.Data, name))
	}
	return value
}

// vmCapacityInputs generates or checks the six pinned capacity fixtures.
func vmCapacityInputs(h *Harness) []Object {
	generator := FileDigest(filepath.Join(h.Root, "internal/verification/capacity_fixtures.go"))
	h.Check("capacity_generator_identity", generator == "0b74b7930d83d9de10f62eb288d12ae6380c1de453e915c77e1d8daed5f191dc")
	proofPath := h.Paths["fixture-proof"]
	if proofPath == "" && h.Inputs == "" {
		h.Inputs = filepath.Join(h.Out, "capacity-inputs")
		cases, err := GenerateCapacityFixtures(h.Inputs)
		Must(err)
		proofPath = filepath.Join(h.Inputs, "fixture-proof.json")
		WriteJSON(proofPath, Object{"cases": cases, "source_sha256": generator})
	}
	h.Check("capacity_fixture_provenance", FileDigest(proofPath) == "f8664b7133eb791c0eb96a22023c050e2bb50af494985a0d73bf6605121acbcc")
	// Sizes, member geometry, ratio and digests are rechecked from the limit constants, not taken from the proof alone.
	rows := []Object{}
	for _, row := range List(ReadJSON(proofPath), "cases") {
		rows = append(rows, Map(row))
	}
	inputs, err := VerifyCapacityFixtures(h.Inputs, rows)
	h.Check("capacity_fixture_independent_verification", err == nil)
	for _, test := range inputs {
		name := Str(test, "path")
		test["name"], test["bytes"], test["kind"] = name, test["byte_size"], strings.TrimPrefix(filepath.Ext(name), ".")
		test["source"] = filepath.Join(h.Inputs, name)
	}
	Write(filepath.Join(h.Out, "fixture-generation-proof.json"), Read(proofPath))
	return inputs
}

// runVMCapacity verifies the capacity boundary results with the selected VM.
func runVMCapacity(h *Harness) {
	VerifyBinaryProof(h)
	s := newVMSuite(h)
	defer s.finish()
	inputs := vmCapacityInputs(h)
	h.Check("gates_closed", GatesClosed(s.start()))
	rows := []any{}
	for _, test := range inputs {
		rows = append(rows, test)
	}
	selected := selectCases(h, column(rows, "id"))
	for _, test := range inputs {
		name := Str(test, "id")
		if !slices.Contains(selected, name) {
			continue
		}
		target := filepath.Join(h.InputDirectory, Str(test, "name"))
		copyArtifact(Str(test, "source"), target)
		metadata := Object{"idempotency_key": name, "expected_type": Str(test, "kind"), "expected_sha256": Str(test, "sha256")}
		if name == "input-262144001" {
			before := vmLedger(h)
			code, rejected := h.Submit("file", target, metadata, nil)
			h.Check(name+"_rejected", code == 2 && ErrorCode(rejected) == "LIMIT_EXCEEDED")
			receipt := Map(rejected, "error", "receipt")
			job := Map(receipt, "job")
			h.Check(name+"_failed_hold", Str(receipt, "intake_status") == "FAILED" && Get(receipt, "input_receipt") == nil && Str(job, "phase") == "FAILED" && Str(job, "verdict") == "HOLD" && Equal(Get(job, "reason_codes"), []string{"LIMIT_EXCEEDED"}) && Equal(Get(job, "execution_errors"), []string{"LIMIT_EXCEEDED"}) && Bool(job, "runtime_cleanup_complete"))
			h.Check(name+"_no_original_or_reservation", Equal(vmLedger(h), before) && Int(before, "reservations") == 0 && Int(before, "resource_pins") == 0 && Int(before, "scan_queue") == 0 && Int(before, "raw_reserved") == 0)
			h.Stop(false)
			s.start()
			Must(os.Remove(target))
			code, replay := h.Submit("file", target, metadata, nil)
			h.Check(name+"_first_failure_preserved", code == 2 && ErrorCode(replay) == "INTAKE_TERMINAL_WITHOUT_INPUT" && Equal(Get(replay, "error", "receipt", "job"), job) && Equal(vmLedger(h), before))
			WriteJSON(filepath.Join(h.Out, name, "state.json"), Object{"initial_response": rejected, "replay": replay, "ledger": before})
			s.cases = append(s.cases, Object{"name": name, "job_id": job["job_id"], "verdict": "HOLD", "vm_started": false})
			continue
		}
		receipt, directory := s.submit(test, name)
		code, job := vmWaitCLI(h, Str(receipt, "job_id"))
		h.Check(name+"_terminal_hold", code == 10 && Str(job, "phase") == "FINISHED" && Str(job, "verdict") == "HOLD")
		database := s.persist(name, receipt, job, directory, true)
		report := ReadJSON(filepath.Join(directory, "output/report.json"))
		result := Map(report, "result")
		h.Check(name+"_av_pending_without_rejection", Str(report, "av_process_status") == "not_started" && (Str(report, "av_result") == "pending" || Str(report, "av_result") == "inconclusive") && Get(result, "required_checks_complete") == false && len(List(result, "confirmed_rejections")) == 0 && len(List(database, "rejection_evidence")) == 0 && Get(job, "release", "eligible") == false)
		members, manifest := List(test, "members"), List(result, "manifest")
		h.Check(name+"_root_manifest", len(manifest) > 0 && Str(manifest[0], "sha256") == Str(test, "sha256") && Int(manifest[0], "byte_size") == Int(test, "bytes") && Bool(manifest[0], "av_required") && Int(result, "archive_entry_count") == int64(len(members)))
		if strings.HasSuffix(name, "-over") {
			// An oversized member is still extracted for the antivirus scan.
			complete := int64(1)
			if name == "cumulative-over" {
				complete = 10
			}
			h.Check(name+"_exact_limit_reason", Str(result, "structure_status") == "HOLD" && Equal(Get(result, "reason_codes"), []string{"LIMIT_EXCEEDED"}) && Contains(Get(job, "reason_codes"), "LIMIT_EXCEEDED") && Get(report, "manifest_complete") == false && Get(result, "structure_checks_complete") == false && Get(result, "format_checks_complete") == false)
			bytesValid := Int(result, "extracted_bytes") == Int(members[0], "uncompressed_bytes")
			if name != "file-over" {
				bytesValid = Int(result, "extracted_bytes") >= 1000<<20 && Int(result, "extracted_bytes") <= 1<<30
			}
			h.Check(name+"_bounded_incomplete_counts", Int(result, "extracted_file_count") == complete && Int(result, "required_av_input_count") == complete+1 && int64(len(manifest)) == complete+1 && bytesValid)
			for i, item := range manifest[1:] {
				h.Check(fmt.Sprintf("%s_verified_member_%d", name, i), Bool(item, "av_required") && Str(item, "parent_id") == Str(manifest[0], "object_id") &&
					Str(item, "sha256") == Str(members[i], "sha256") && Int(item, "byte_size") == Int(members[i], "uncompressed_bytes"))
			}
		} else {
			expected, observed := map[string]int{}, map[string]int{}
			var total int64
			for _, member := range members {
				key := fmt.Sprintf("%s:%d", Str(member, "sha256"), Int(member, "uncompressed_bytes"))
				expected[key]++
				total += Int(member, "uncompressed_bytes")
			}
			valid := true
			for _, item := range manifest[1:] {
				observed[fmt.Sprintf("%s:%d", Str(item, "sha256"), Int(item, "byte_size"))]++
				valid = valid && Bool(item, "av_required") && Str(item, "parent_id") == Str(manifest[0], "object_id")
			}
			h.Check(name+"_exact_boundary_accepted", Str(result, "structure_status") == "ACCEPT_FORMAT_STRUCTURE" && len(List(result, "reason_codes")) == 0 && Bool(report, "manifest_complete") && Bool(result, "structure_checks_complete") && Bool(result, "format_checks_complete"))
			h.Check(name+"_complete_manifest_and_counters", Equal(expected, observed) && len(manifest) == len(members)+1 && Int(result, "extracted_file_count") == int64(len(members)) && Int(result, "required_av_input_count") == int64(len(members)+1) && Int(result, "extracted_bytes") == total && valid)
		}
		Must(os.Remove(target))
		code, replay := h.Submit("file", target, metadata, nil)
		h.Check(name+"_first_receipt_preserved", code == 0 && Get(replay, "job_id") == Get(receipt, "job_id") && Equal(Get(replay, "input_receipt"), Get(receipt, "input_receipt")) && Get(replay, "current_input_checked") == false && Get(replay, "body_consumed") == false && Equal(s.database(job)["attempt"], database["attempt"]))
		ledger := vmLedger(h)
		h.Check(name+"_no_pending_resources", Int(ledger, "reservations") == 0 && Int(ledger, "resource_pins") == 0 && Int(ledger, "scan_queue") == 0 && Int(ledger, "raw_reserved") == 0)
	}
	h.Record["cases"] = s.cases
}
