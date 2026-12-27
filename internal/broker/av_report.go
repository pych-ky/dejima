// Validation of antivirus coverage and reported scan evidence.
package broker

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"

	"filegate.local/filegate/internal/av"
	"filegate.local/filegate/internal/inspect"
)

type avReportValidation struct {
	NormalResultCount   int
	ConfirmedRejections []inspect.Rejection
}

// validateAVReport checks the antivirus result against the format report and expected runtime binding.
func validateAVReport(r inspect.Result, a av.Result, expected *av.Binding) (avReportValidation, error) {
	// Return the standard unusable-report result.
	invalid := func() (avReportValidation, error) {
		return avReportValidation{}, failure("REPORT_VALIDATION_FAILED", 409)
	}
	validated := avReportValidation{ConfirmedRejections: []inspect.Rejection{}}
	if v := a.DefinitionVersions; v != nil && (!a.BindingVerified || a.Binding == nil || a.Binding.FixtureDefinitionsOnly || v.Main == 0 || v.Daily == 0 || v.Bytecode == 0) {
		return invalid()
	}
	if a.SchemaVersion != 1 || a.ProfileID != av.ProfileID || a.TIFFWarnings != nil && !a.ValidTIFFWarnings() {
		return invalid()
	}
	if a.ProcessStatus == "not_started" {
		if a.AVResult != "inconclusive" || a.ResultsComplete || a.BindingVerified || a.Binding != nil || a.RequiredInputCount != 0 || a.NormalResultCount != 0 || a.ExitCode != nil || a.StdoutBytes != 0 || a.StdoutSHA256 != "" || a.StderrBytes != 0 || a.StderrSHA256 != "" || len(a.Objects) != 0 || len(a.ConfirmedDetections) != 0 || len(a.ReasonCodes) != 1 || a.ReasonCodes[0] != "INCOMPLETE_REQUIRED_CHECKS" {
			return invalid()
		}
		return validated, nil
	}
	// The expected binding comes from dispatch state, never from the report itself.
	if expected == nil || a.Binding == nil || *a.Binding != *expected || a.Binding.BinarySHA256 != av.BinarySHA256 || a.Binding.ConfigurationSHA256 != av.ConfigurationSHA256 {
		return invalid()
	}
	for _, digest := range []string{a.Binding.ProfileSHA256, a.Binding.ScannerManifestSHA256, a.Binding.BinarySHA256, a.Binding.ConfigurationSHA256, a.Binding.DefinitionSetSHA256, a.Binding.ObservationSHA256} {
		if !validDigest(digest) {
			return invalid()
		}
	}
	if r.RequiredAVInputCount < 1 || r.RequiredAVInputCount > 10001 || a.RequiredInputCount != r.RequiredAVInputCount || len(a.Objects) != a.RequiredInputCount {
		return invalid()
	}
	required := make(map[string]inspect.Object, r.RequiredAVInputCount)
	for _, object := range r.Manifest {
		if object.AVRequired {
			required[object.ID] = object
		}
	}
	if a.ExitCode == nil {
		if a.BindingVerified || a.StdoutBytes != 0 || a.StdoutSHA256 != "" || a.StderrBytes != 0 || a.StderrSHA256 != "" {
			return invalid()
		}
	} else {
		exit := *a.ExitCode
		if exit < -1 || exit > 2 || !avStream(a.StdoutBytes, a.StdoutSHA256, av.StdoutLimit+1) || !avStream(a.StderrBytes, a.StderrSHA256, av.StderrLimit+1) {
			return invalid()
		}
	}
	reasons := make(map[string]bool)
	switch a.ProcessStatus {
	case "completed":
		if a.ExitCode == nil || (*a.ExitCode != 0 && *a.ExitCode != 1) || !a.BindingVerified || a.StdoutBytes > av.StdoutLimit || a.StderrBytes != 0 && len(a.TIFFWarnings) == 0 {
			return invalid()
		}
	case "failed":
		reasons["SCANNER_ERROR"] = true
	case "timed_out":
		reasons["SCAN_TIMEOUT"] = true
	default:
		return invalid()
	}
	if !a.BindingVerified && a.ExitCode != nil {
		reasons["SCANNER_ERROR"] = true
	} else if a.BindingVerified && !a.Binding.FixtureDefinitionsOnly && a.DefinitionVersions == nil {
		reasons["DEFINITION_VERSION_UNAVAILABLE"] = true
	}
	complete, allClean, found := true, true, false
	detections := make(map[string]av.Detection)
	for _, object := range a.Objects {
		input, exists := required[object.ObjectID]
		if !exists || object.SHA256 != input.SHA256 || object.ByteSize != input.ByteSize || !object.ValidSignature() {
			return invalid()
		}
		delete(required, object.ObjectID)
		if a.ExitCode == nil && (object.InputVerified || object.NormalResultPresent || object.Status != "pending" && object.ReasonCode != "INPUT_HASH_MISMATCH") {
			return invalid()
		}
		if object.NormalResultPresent {
			validated.NormalResultCount++
		}
		if !object.NormalResultPresent || !object.InputVerified {
			complete = false
		}
		if object.Status != "clean" {
			allClean = false
		}
		switch object.Status {
		case "pending":
			if object.ReasonCode != "INCOMPLETE_REQUIRED_CHECKS" || object.SignatureSHA256 != "" || object.NormalResultPresent {
				return invalid()
			}
			complete = false
		case "clean":
			if object.ReasonCode != "" || object.SignatureSHA256 != "" || !object.NormalResultPresent || !object.InputVerified {
				return invalid()
			}
		case "detected":
			if object.ReasonCode != "MALWARE_DETECTED" || !validDigest(object.SignatureSHA256) || !object.NormalResultPresent || !object.InputVerified || a.ExitCode == nil || *a.ExitCode == 0 {
				return invalid()
			}
			found = true
			if a.BindingVerified {
				detections[object.ObjectID] = av.Detection{ObjectID: object.ObjectID, SHA256: object.SHA256, ByteSize: object.ByteSize, ReasonCode: object.ReasonCode, SignatureSHA256: object.SignatureSHA256}
			}
		case "hold":
			if !validDigest(object.SignatureSHA256) || !object.NormalResultPresent || !object.InputVerified {
				return invalid()
			}
			found, complete = true, false
		case "error":
			if (object.ReasonCode != "SCANNER_ERROR" && object.ReasonCode != "INPUT_HASH_MISMATCH") || object.SignatureSHA256 != "" || (object.NormalResultPresent && !object.InputVerified) {
				return invalid()
			}
			if object.ReasonCode == "INPUT_HASH_MISMATCH" {
				if object.InputVerified || object.NormalResultPresent {
					return invalid()
				}
				reasons["SCANNER_ERROR"] = true
			}
			complete = false
		default:
			return invalid()
		}
		if object.ReasonCode != "" && object.ReasonCode != "MALWARE_DETECTED" {
			reasons[object.ReasonCode] = true
		}
		if a.ProcessStatus == "completed" && (!object.NormalResultPresent || !object.InputVerified || object.Status == "pending" || object.Status == "error") {
			return invalid()
		}
	}
	if len(required) != 0 || validated.NormalResultCount != a.NormalResultCount || len(detections) != len(a.ConfirmedDetections) {
		return invalid()
	}
	if a.ProcessStatus == "completed" && ((*a.ExitCode == 0 && !allClean) || (*a.ExitCode == 1 && !found)) {
		return invalid()
	}
	for _, detection := range a.ConfirmedDetections {
		expected, exists := detections[detection.ObjectID]
		if !exists || detection != expected {
			return invalid()
		}
		delete(detections, detection.ObjectID)
		validated.ConfirmedRejections = append(validated.ConfirmedRejections, inspect.Rejection{ObjectID: detection.ObjectID, ReasonCode: detection.ReasonCode})
	}
	if len(a.ReasonCodes) != len(reasons) {
		return invalid()
	}
	for _, reason := range a.ReasonCodes {
		if !reasons[reason] {
			return invalid()
		}
		delete(reasons, reason)
	}
	complete = complete && a.BindingVerified && a.ProcessStatus == "completed" && len(a.ReasonCodes) == 0
	result := "inconclusive"
	if len(validated.ConfirmedRejections) != 0 {
		result = "detected"
	} else if complete && allClean {
		result = "clean"
	}
	if a.ResultsComplete != complete || a.AVResult != result {
		return invalid()
	}
	return validated, nil
}

// avStream checks the length and digest of a captured output stream.
func avStream(size int64, digest string, limit int64) bool {
	const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	return size >= 0 && size <= limit && validDigest(digest) && (size != 0 || digest == emptySHA256)
}

// strictObject decodes a JSON object whose fields match the struct exactly.
func strictObject(body []byte, value any) error {
	if err := strictJSON(body, value); err != nil {
		return err
	}
	return completeFields(body, reflect.TypeOf(value).Elem())
}

// completeFields rejects absent or null values that decoding would accept as zero. Only plain pointers may be null, and only omitempty fields may be absent.
func completeFields(body json.RawMessage, kind reflect.Type) error {
	null := bytes.Equal(body, []byte("null"))
	if kind.Kind() == reflect.Pointer {
		if null {
			return nil
		}
		kind = kind.Elem()
	}
	invalid := errors.New("missing JSON field")
	if null {
		return invalid
	}
	switch kind.Kind() {
	case reflect.Struct:
		var fields map[string]json.RawMessage
		if json.Unmarshal(body, &fields) != nil {
			return invalid
		}
		for _, field := range reflect.VisibleFields(kind) {
			if field.Anonymous || !field.IsExported() {
				continue
			}
			name, option, _ := strings.Cut(field.Tag.Get("json"), ",")
			value, ok := fields[name]
			optional := option == "omitempty"
			if !ok && optional {
				continue
			}
			if !ok || optional && bytes.Equal(value, []byte("null")) || completeFields(value, field.Type) != nil {
				return invalid
			}
			delete(fields, name)
		}
		if len(fields) != 0 {
			return invalid
		}
	case reflect.Slice:
		if kind.Elem().Kind() == reflect.Uint8 {
			return nil
		}
		var values []json.RawMessage
		if json.Unmarshal(body, &values) != nil {
			return invalid
		}
		for _, value := range values {
			if err := completeFields(value, kind.Elem()); err != nil {
				return err
			}
		}
	}
	return nil
}
