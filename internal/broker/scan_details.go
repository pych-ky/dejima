// Projection of validated scan evidence into job details.
package broker

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"filegate.local/filegate/internal/av"
	"filegate.local/filegate/internal/inspect"
)

type ScanDetails struct {
	ManifestComplete     bool             `json:"manifest_complete"`
	FormatTargetCount    *int             `json:"format_target_count"`
	FormatCompletedCount *int             `json:"format_completed_count"`
	AVInputCount         int              `json:"av_input_count"`
	AVNormalResultCount  int              `json:"av_normal_result_count"`
	EngineResult         string           `json:"engine_result,omitempty"`
	Diagnostics          *ScanDiagnostics `json:"diagnostics,omitempty"`
	Scope                *ScanScope       `json:"scope,omitempty"`
	Versions             *ScanVersions    `json:"versions,omitempty"`
}

// Keep the full object list in the report, with a bounded sample in the management database.
type ScanDiagnostics struct {
	ExitCode     *int              `json:"exit_code"`
	StderrBytes  int64             `json:"stderr_bytes"`
	StderrSHA256 string            `json:"stderr_sha256"`
	Affected     int               `json:"affected"`
	Objects      []av.ObjectResult `json:"objects,omitempty"`
}

// ScanScope counts only verified file results, excluding empty directories and scanner errors.
type ScanScope struct {
	Format                  string `json:"format"`
	StructureComplete       bool   `json:"structure_complete"`
	ExtractedFiles          int    `json:"extracted_files"`
	CheckedFiles            int    `json:"checked_files"`
	RespondedFiles          int    `json:"responded_files,omitempty"`
	UnreadEntries           int    `json:"unread_entries"`
	LargeMembers            int    `json:"large_members,omitempty"`
	EntryCountUnknown       bool   `json:"entry_count_unknown,omitempty"`
	OriginalResult          string `json:"original_result"`
	PDFBookmarksRecounted   bool   `json:"pdf_bookmarks_recounted,omitempty"`
	PDFBookmarksForwardOnly bool   `json:"pdf_bookmarks_forward_only,omitempty"`
	PDFLegacyTabs           bool   `json:"pdf_legacy_tabs,omitempty"`
	PDFImageSizeVerified    bool   `json:"pdf_image_size_verified,omitempty"`
	PDFJavaScriptAction     bool   `json:"pdf_javascript_action,omitempty"`
}

type ScanVersions struct {
	PolicyID              string                 `json:"policy_id"`
	HostSHA256            string                 `json:"host_sha256"`
	WorkerSHA256          string                 `json:"worker_sha256"`
	BuildSHA256           string                 `json:"build_sha256"`
	FormatsSHA256         string                 `json:"formats_sha256"`
	AVProfileID           string                 `json:"av_profile_id"`
	Engine                string                 `json:"engine"`
	EngineSHA256          string                 `json:"engine_sha256"`
	ScannerManifestSHA256 string                 `json:"scanner_manifest_sha256"`
	ConfigurationSHA256   string                 `json:"configuration_sha256"`
	DefinitionsSHA256     string                 `json:"definitions_sha256"`
	ObservationsSHA256    string                 `json:"observations_sha256"`
	DefinitionUpdateID    string                 `json:"definition_update_id"`
	DefinitionGeneration  int64                  `json:"definition_generation"`
	Definitions           *av.DefinitionVersions `json:"definitions,omitempty"`
}

// scanDetailsForReport builds the stored summary of checks, counts and runtime versions.
func scanDetailsForReport(ctx context.Context, q queryer, run *scanRun, report scanReport) (*ScanDetails, error) {
	r := report.Result
	details := &ScanDetails{ManifestComplete: report.ManifestComplete, AVInputCount: r.RequiredAVInputCount,
		AVNormalResultCount: report.avValidation.NormalResultCount, EngineResult: report.AV.AVResult}
	if report.AV.AVResult != "clean" {
		d := &ScanDiagnostics{ExitCode: report.AV.ExitCode, StderrBytes: report.AV.StderrBytes, StderrSHA256: report.AV.StderrSHA256}
		// Earlier warnings must not crowd detections out of the bounded summary.
		for _, status := range []string{"detected", "error", "hold", "pending"} {
			for _, o := range report.AV.Objects {
				if o.Status != status {
					continue
				}
				d.Affected++
				if len(d.Objects) < 8 {
					d.Objects = append(d.Objects, o)
				}
			}
		}
		details.Diagnostics = d
	}
	if len(r.Manifest) > 0 {
		original := r.Manifest[0]
		scope := &ScanScope{Format: original.Format, StructureComplete: r.StructureChecksComplete,
			ExtractedFiles: r.ExtractedFileCount, UnreadEntries: r.ArchiveEntryCount + 1 - len(r.Manifest), OriginalResult: "inconclusive",
			PDFBookmarksRecounted:   slices.Contains(r.Checks, "pdf-bookmarks-recounted"),
			PDFBookmarksForwardOnly: slices.Contains(r.Checks, "pdf-bookmarks-forward-only"),
			PDFLegacyTabs:           slices.Contains(r.Checks, "pdf-legacy-tabs"),
			PDFImageSizeVerified:    slices.Contains(r.Checks, "pdf-image-size-verified"),
			PDFJavaScriptAction:     slices.Contains(r.Checks, "pdf-javascript-action")}
		for _, member := range r.Manifest[1:] {
			if member.ByteSize > inspect.FileLimit {
				scope.LargeMembers++
			}
		}
		if len(r.Reasons) > 0 {
			switch r.Reasons[0] {
			case "ARCHIVE_CORRUPT", "ARCHIVE_PROFILE_UNSUPPORTED", "LIMIT_EXCEEDED", "SCAN_TIMEOUT", "WORKSPACE_IO_ERROR":
				scope.EntryCountUnknown = original.ByteSize > MaxInputBytes || original.Kind == "container"
			}
		}
		for _, object := range report.AV.Objects {
			if !report.AV.BindingVerified || !object.InputVerified || !object.NormalResultPresent {
				continue
			}
			if object.ObjectID != original.ID {
				scope.RespondedFiles++
			}
			if object.Status != "detected" && report.AV.ProcessStatus != "completed" {
				continue
			}
			if object.ObjectID == original.ID {
				scope.OriginalResult = object.Status
			} else if object.Status == "clean" || object.Status == "detected" {
				scope.CheckedFiles++
			}
		}
		details.Scope = scope
	}
	if report.ManifestComplete && r.StructureStatus == "ACCEPT_FORMAT_STRUCTURE" && r.StructureChecksComplete && r.FormatChecksComplete {
		count := len(r.Manifest)
		details.FormatTargetCount, details.FormatCompletedCount = &count, &count
	}
	if run.definition == nil {
		return details, nil
	}
	row, err := loadScanRelease(ctx, q, run.job.AttemptID)
	if errors.Is(err, sql.ErrNoRows) {
		return details, nil
	}
	if err != nil {
		return nil, storageError()
	}
	// Versions are historical metadata of this attempt, so they are shown for every readable schema without requiring currentness.
	snapshot, ok := row.decode(run.job.AttemptID)
	if !ok || run.job.InputReceipt == nil || snapshot.Object != *run.job.InputReceipt || snapshot.Policy != report.PolicyDigest {
		return details, nil
	}
	definition, binding := run.definition, run.definition.Binding
	revision := av.Revision{ProfileID: definition.Profile.ProfileID, ScannerManifestSHA256: binding.ScannerManifestSHA256,
		BinarySHA256: binding.BinarySHA256, ConfigurationSHA256: binding.ConfigurationSHA256, ObservationSHA256: binding.ObservationSHA256}
	if !av.KnownRevision(revision) {
		return details, nil
	}
	engine := "ClamAV 1.4.6"
	if revision.BinarySHA256 == av.BinarySHA256 {
		engine = "ClamAV 1.4.7"
	}
	versions := &ScanVersions{PolicyID: snapshot.Policy, HostSHA256: snapshot.Pins[snapshot.Host].SHA256,
		WorkerSHA256: snapshot.WorkerSHA256, BuildSHA256: snapshot.BuildSHA256, FormatsSHA256: snapshot.FormatsSHA256,
		AVProfileID: definition.Profile.ProfileID, Engine: engine, EngineSHA256: binding.BinarySHA256,
		ScannerManifestSHA256: binding.ScannerManifestSHA256, ConfigurationSHA256: binding.ConfigurationSHA256,
		DefinitionsSHA256: binding.DefinitionSetSHA256, ObservationsSHA256: binding.ObservationSHA256,
		DefinitionUpdateID: definition.UpdateID, DefinitionGeneration: definition.Generation, Definitions: report.AV.DefinitionVersions}
	for _, digest := range []string{versions.HostSHA256, versions.WorkerSHA256, versions.BuildSHA256, versions.FormatsSHA256,
		versions.EngineSHA256, versions.ScannerManifestSHA256, versions.ConfigurationSHA256, versions.DefinitionsSHA256, versions.ObservationsSHA256} {
		if !validDigest(digest) {
			return details, nil
		}
	}
	details.Versions = versions
	return details, nil
}
