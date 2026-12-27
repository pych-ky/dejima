// Monitored exchange for named VM fixtures.
package fixturebridge

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filegate.local/filegate/internal/hostvm"
)

// RunFixture runs the requested fixture and relays its observations.
func RunFixture(run, fixture string, hold bool, input io.Reader, output io.Writer) (returned error) {
	if hold && fixture != "transfer" {
		return invalid
	}
	if err := privateDirectory(run); err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return err
	}
	catalog, _, err := hostvm.ReadAsset(filepath.Join(filepath.Dir(filepath.Dir(executable)), "fixtures.json"), 1<<20)
	contract := hostvm.Map(hostvm.Map(catalog, "fixtures"), fixture)
	if err != nil || hostvm.Int(catalog, "schema") != 1 || contract == nil {
		return invalid
	}
	guest, err := connect(run, output)
	if err != nil {
		return err
	}
	defer guest.conn.Close()
	var terminal any
	// Record and relay the exchange outcome when the fixture runs without a hold.
	defer func() {
		if hold {
			return
		}
		outcome := "verified"
		var failure any
		if returned != nil {
			outcome, failure = "failed", "FIXTURE_EXCHANGE_INVALID"
		}
		artifact := filepath.Join(run, "exchange.json")
		if _, err := hostvm.WriteNew(artifact, object{"schema": 2, "fixture": fixture, "expected": contract, "events": guest.records, "outcome": outcome,
			"failure": failure, "product_scan": false, "received_bytes": guest.received, "relay_bytes": guest.relayed, "process_stop_confirmation": "separate_watchdog_artifact_required"}); err != nil {
			returned = err
			return
		}
		if err := guest.relay(object{"event": "exchange_finished", "guest_final_event": terminal, "outcome": outcome, "artifact": artifact}); err != nil {
			returned = err
		}
	}()
	if err = guest.start(input); err != nil {
		return err
	}
	started := time.Now()
	if hold {
		if err = saveObservation(run, object{"schema": 2, "fixture": fixture, "death_test": true, "input_transfer_started": false,
			"ordinary_exchange_finished_permitted": false, "workspace_relay_continues": true, "ready_acknowledged": true}); err != nil {
			return err
		}
		for time.Since(started) < 300*time.Second {
			record, err := guest.receive()
			if err != nil {
				return err
			}
			if stopped, err := guest.relayWorkspace(record); err != nil || stopped {
				return invalid
			}
		}
		return invalid
	}
	data := []byte("FileGate stage 0 synthetic transfer\n")
	actual := hostvm.HashBytes(data)
	declared := actual
	if fixture == "input-hash-mismatch" {
		declared = strings.Repeat("0", 64)
	}
	if err = guest.sendInput(fixture, declared, data); err != nil {
		return err
	}
	var selected object
	// Keep the selected action with its acknowledgement and latest observation.
	save := func(acknowledged bool, last any) error {
		return saveObservation(run, object{"schema": 2, "fixture": fixture, "started": selected, "acknowledged": acknowledged, "last_observation": last})
	}
	var progress freshclamProgress
	for time.Since(started) < 300*time.Second {
		record, err := guest.receive()
		if err != nil {
			return err
		}
		switch record["event"] {
		case "workspace":
			stopped, err := guest.relayWorkspace(record)
			if err != nil {
				return err
			}
			if stopped {
				waitForWatchdog()
			}
		case "fixture_started":
			if selected != nil || contract["expected_stop_reason"] == nil || record["fixture"] != fixture || record["action"] != contract["start_action"] ||
				!hostvm.Equal(record["target_paths"], contract["start_target_paths"]) || record["phase"] != "selected_before_execution" || record["completed"] != false || record["ack_required_before_action"] != true {
				return invalid
			}
			selected = record
			if err = save(false, nil); err != nil {
				return err
			}
			// workspace-block-io is acknowledged only after the fixed QMP arming and its readback are persisted.
			var armed *qmpFixture
			if fixture == "workspace-block-io" {
				if armed, err = armBlockIO(run); err != nil {
					return err
				}
			}
			if err = guest.send([]byte("FIXTURE_READY\n")); err != nil {
				return err
			}
			if err = save(true, nil); err != nil {
				return err
			}
			if armed != nil {
				go armed.observe()
			}
		case "fixture_observation":
			if selected == nil || record["fixture"] != fixture && hostvm.Str(hostvm.Map(record, "result"), "fixture") != fixture {
				return invalid
			}
			if err = save(true, record); err != nil {
				return err
			}
		case "freshclam_progress":
			if fixture != "freshclam-adapter" || !progress.accept(record) {
				return invalid
			}
		default:
			if contract["expected_stop_reason"] != nil || record["event"] != contract["expected_terminal"] {
				return invalid
			}
			terminal = record["event"]
			result, met := hostvm.Map(record, "result"), false
			switch fixture {
			case "transfer":
				worker := hostvm.Map(record, "worker")
				met = record["job_id"] == "probe-job" && record["attempt_id"] == "probe-attempt" && record["sha256"] == actual && hostvm.Int(record, "byte_size") == int64(len(data)) &&
					worker["sha256"] == actual && hostvm.Int(worker, "byte_size") == int64(len(data)) && hostvm.Int(worker, "uid") == 65534
			case "input-hash-mismatch":
				met = record["reason"] == "INPUT_HASH_MISMATCH" && record["sha256"] == actual
			case "workspace-boundary":
				met = result["expectation_met"] == true
			case "workspace-reuse":
				met = hostvm.Int(result, "uid") == 65534 && hostvm.Int(result, "bytes_written") == 5368709120 && result["cumulative_exceeds_fixed_capacity"] == true && result["reason"] == ""
			default:
				met = record["runner_success"] == true && (fixture != "freshclam-adapter" || progress.count == len(freshclamCheckpoints))
			}
			if !met {
				return invalid
			}
			return nil
		}
	}
	return invalid
}
