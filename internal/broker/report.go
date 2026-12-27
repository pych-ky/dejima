// Strict parsing and private reads of scan reports.
package broker

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"unicode/utf8"

	"filegate.local/filegate/internal/av"
	"filegate.local/filegate/internal/inspect"
	updatecontrol "filegate.local/filegate/internal/update"
	"filegate.local/filegate/internal/vmbridge"
)

const formatPolicy = "filegate-product-scan-v4"
const reportLimit int64 = 32 << 20

type scanRequest struct {
	SchemaVersion  int                           `json:"schema_version"`
	JobID          string                        `json:"job_id"`
	AttemptID      string                        `json:"attempt_id"`
	PolicyDigest   string                        `json:"policy_digest"`
	InputPath      string                        `json:"input_path"`
	ExpectedSHA256 string                        `json:"expected_sha256"`
	ByteSize       int64                         `json:"byte_size"`
	Metadata       inspect.Metadata              `json:"metadata"`
	Definition     *updatecontrol.ScanDefinition `json:"definition,omitempty"`
}

type scanReport struct {
	SchemaVersion int    `json:"schema_version"`
	Event         string `json:"event"`
	JobID         string `json:"job_id"`
	AttemptID     string `json:"attempt_id"`
	PolicyDigest  string `json:"policy_digest"`
	Input         struct {
		SHA256   string `json:"sha256"`
		ByteSize int64  `json:"byte_size"`
	} `json:"input"`
	WorkerUID        int            `json:"worker_uid"`
	AVProcessStatus  string         `json:"av_process_status"`
	AVResult         string         `json:"av_result"`
	ReportComplete   bool           `json:"report_complete"`
	ManifestComplete bool           `json:"manifest_complete"`
	Result           inspect.Result `json:"result"`
	AV               av.Result      `json:"av"`
	avValidation     avReportValidation
}

var objectPattern = regexp.MustCompile(`^object_[0-9]{6}$`)
var storedPattern = regexp.MustCompile(`^object_[0-9]{6}\.data$`)

// validDigest checks for a canonical SHA-256 string.
func validDigest(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32 && hex.EncodeToString(decoded) == value
}

// Unknown bytes may be scanned, but cannot satisfy a completed structure check.
func validFormat(o inspect.Object, complete bool) bool {
	switch o.Kind {
	case "container":
		return o.Format == "zip" || o.Format == "docx" || o.Format == "xlsx" || !complete && (o.Format == "gzip" || o.Format == "tar" || o.Format == "pdf")
	case "regular_file":
		return o.Format == "txt" || o.Format == "json" || o.Format == "pdf" || o.Format == "png" || o.Format == "jpeg" ||
			o.Format == "ooxml-part" && o.ParentID != "" || o.Format == "unknown" && !complete
	}
	return false
}

// decodeReport reads and validates the report associated with a scan attempt.
func decodeReport(path string, j Job, expected *av.Binding) (scanReport, string, error) {
	var report scanReport
	invalid := failure("REPORT_VALIDATION_FAILED", 409)
	body, err := readPrivate(path, reportLimit)
	if err != nil || strictObject(body, &report) != nil || !validFormatReport(report, j) {
		return report, "", invalid
	}
	r := report.Result
	report.avValidation, err = validateAVReport(r, report.AV, expected)
	if err != nil {
		return report, "", invalid
	}
	return report, hashBytes(body), nil
}

// validFormatReport checks the report's identity, counts, manifest and structure result against the submitted original.
func validFormatReport(report scanReport, j Job) bool {
	if j.InputReceipt == nil || report.SchemaVersion != 2 || report.Event != "product_result" || report.JobID != j.JobID || report.AttemptID != j.AttemptID || report.PolicyDigest != formatPolicy || report.WorkerUID != 65534 || !report.ReportComplete || report.Input.SHA256 != j.InputReceipt.SHA256 || report.Input.ByteSize != j.InputReceipt.ByteSize || report.AVProcessStatus != report.AV.ProcessStatus || report.AVResult != report.AV.AVResult {
		return false
	}
	r := report.Result
	if r.SchemaVersion != 1 || r.RequiredChecksComplete || r.ArchiveEntryCount < 0 || r.ArchiveEntryCount > 10000 || r.ExtractedFileCount < 0 || r.ExtractedFileCount > 10000 || r.RequiredAVInputCount < 0 || r.RequiredAVInputCount > 10001 || r.ExtractedBytes < 0 || r.ExtractedBytes > 1<<30 || len(r.Manifest) > 10001 || len(r.Reasons) > 1 {
		return false
	}
	checkNames := vmbridge.FormatChecks()
	for _, check := range r.Checks {
		if !checkNames[check] {
			return false
		}
		delete(checkNames, check)
	}
	if r.StructureChecksComplete && !checkNames["pdf-javascript-action"] ||
		!checkNames["pdf-bookmarks-forward-only"] && checkNames["pdf-bookmarks-recounted"] {
		return false
	}
	objects := make(map[string]inspect.Object, len(r.Manifest))
	paths := make(map[string]bool, len(r.Manifest))
	avCount := 0
	var extracted int64
	for i, o := range r.Manifest {
		if _, exists := objects[o.ID]; exists || !objectPattern.MatchString(o.ID) || o.ByteSize < 0 {
			return false
		}
		if i == 0 {
			if o.ParentID != "" || o.Path != "" || o.SHA256 != report.Input.SHA256 || o.ByteSize != report.Input.ByteSize {
				return false
			}
		} else {
			parent, exists := objects[o.ParentID]
			if !exists || parent.Kind != "container" || !inspect.ValidMemberSize(o.ByteSize, o.Format, r.StructureChecksComplete) ||
				o.Format == "ooxml-part" && parent.Format != "docx" && parent.Format != "xlsx" {
				return false
			}
			extracted += o.ByteSize
		}
		if o.Format == "pdf" && r.StructureChecksComplete && (checkNames["pdf-structure"] || checkNames["pdf-passive"] || r.FormatChecksComplete && checkNames["declared-type"]) {
			return false
		}
		if o.Format == "json" && (checkNames["json-structure"] || checkNames["txt-encoding"] || checkNames["txt-controls"] || checkNames["txt-identification"] || r.FormatChecksComplete && checkNames["declared-type"]) {
			return false
		}
		if o.Kind == "verified_empty_directory" {
			if i == 0 || o.AVRequired || o.AVExclusionReason != "VERIFIED_EMPTY_DIRECTORY" || o.Format != "" || o.SHA256 != "" || o.ByteSize != 0 || o.Path != "" {
				return false
			}
		} else {
			if !o.AVRequired || !validDigest(o.SHA256) || o.AVExclusionReason != "" || i != 0 && (!storedPattern.MatchString(o.Path) || paths[o.Path]) || !validFormat(o, r.StructureChecksComplete) {
				return false
			}
			avCount++
			paths[o.Path] = true
		}
		objects[o.ID] = o
	}
	if avCount != r.RequiredAVInputCount || extracted > r.ExtractedBytes || r.ExtractedFileCount > r.ArchiveEntryCount || avCount > r.ExtractedFileCount+1 || len(r.Manifest) > r.ArchiveEntryCount+1 {
		return false
	}
	if r.StructureChecksComplete && (len(r.Manifest) != r.ArchiveEntryCount+1 || r.ExtractedFileCount != avCount-1 || extracted != r.ExtractedBytes) {
		return false
	}
	if r.StructureStatus == "ACCEPT_FORMAT_STRUCTURE" {
		return report.ManifestComplete && r.StructureChecksComplete && r.FormatChecksComplete && len(r.Reasons) == 0 && len(r.ConfirmedRejections) == 0
	}
	if report.ManifestComplete || r.FormatChecksComplete || len(r.Reasons) != 1 {
		return false
	}
	switch r.StructureStatus {
	case "BLOCK":
		if r.StructureChecksComplete || len(r.ConfirmedRejections) != 1 {
			return false
		}
		e := r.ConfirmedRejections[0]
		return objects[e.ObjectID].Kind == "container" && e.ReasonCode == r.Reasons[0] && (e.ReasonCode == "UNSAFE_ARCHIVE_PATH" || e.ReasonCode == "ARCHIVE_NAME_COLLISION" || e.ReasonCode == "ARCHIVE_PATH_TYPE_CONFLICT")
	case "HOLD":
		if len(r.ConfirmedRejections) != 0 {
			return false
		}
		switch r.Reasons[0] {
		case "UNSUPPORTED_FORMAT", "UNEXPECTED_ARTIFACT_TYPE", "EXPECTED_TYPE_REQUIRED":
			// A metadata mismatch can follow successful content checks.
			return true
		case "ENCRYPTED_PDF", "PDF_STRUCTURE_UNVERIFIED", "PDF_ACTIVE_CONTENT", "PDF_ATTACHMENTS",
			"INVALID_JSON", "LIMIT_EXCEEDED", "WORKSPACE_IO_ERROR", "SCAN_TIMEOUT", "ARCHIVE_CORRUPT", "ARCHIVE_ENTRY_TYPE_CONFLICT", "ARCHIVE_SPECIAL_ENTRY", "ARCHIVE_PROFILE_UNSUPPORTED", "ENCRYPTED_ARCHIVE", "DOCX_FIELD_REQUIRES_REVIEW", "XLSX_FORMULA_OR_CONNECTION", "ACTIVE_CONTENT_REQUIRES_REVIEW", "SCAN_ONLY_FORMAT":
			return !r.StructureChecksComplete
		}
	}
	return false
}

// readPrivate reads a bounded private file and checks that its identity is stable.
func readPrivate(path string, limit int64) ([]byte, error) {
	f, err := openPrivate(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() > limit || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("invalid private file")
	}
	body, err := io.ReadAll(io.LimitReader(f, limit+1))
	after, statErr := f.Stat()
	if err != nil || statErr != nil || int64(len(body)) > limit || int64(len(body)) != info.Size() || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
		return nil, errors.New("invalid private file")
	}
	return body, nil
}

// strictJSON decodes one JSON value without allowing duplicate keys or trailing data.
func strictJSON(body []byte, value any) error {
	return strictJSONKeys(body, value, 128)
}

// strictJSONKeys walks the JSON input to detect duplicate object keys.
func strictJSONKeys(body []byte, value any, keyLimit int) error {
	if !utf8.Valid(body) {
		return errors.New("invalid JSON")
	}
	probe := json.NewDecoder(bytes.NewReader(body))
	var walk func(int) error
	// Walk the next JSON value and detect duplicate object keys and excessive nesting.
	walk = func(depth int) error {
		if depth > 16 {
			return errors.New("JSON depth")
		}
		token, err := probe.Token()
		if err != nil {
			return err
		}
		if text, ok := token.(string); ok && len(text) > 4096 {
			return errors.New("JSON string")
		}
		if delim, ok := token.(json.Delim); ok {
			switch delim {
			case '{':
				seen := map[string]bool{}
				for probe.More() {
					key, err := probe.Token()
					if err != nil {
						return err
					}
					name, ok := key.(string)
					if !ok || len(name) > keyLimit || seen[name] {
						return errors.New("JSON key")
					}
					seen[name] = true
					if err = walk(depth + 1); err != nil {
						return err
					}
				}
			case '[':
				for probe.More() {
					if err := walk(depth + 1); err != nil {
						return err
					}
				}
			default:
				return errors.New("JSON delimiter")
			}
			_, err = probe.Token()
			return err
		}
		return nil
	}
	if err := walk(0); err != nil {
		return err
	}
	if _, err := probe.Token(); err != io.EOF {
		return errors.New("JSON trailing")
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	return d.Decode(value)
}
