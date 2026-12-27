// Package inspect validates formats inside the isolated inspection VM.
package inspect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"strings"
	"unicode/utf8"
)

const (
	InputLimit   = int64(250 << 20)
	AVInputLimit = int64(512 << 20)
	FileLimit    = int64(100 << 20)
	TotalLimit   = int64(1 << 30)
	EntryLimit   = 10000
)

// Large members are AV-only. A TAR stream may supply more AV inputs but can never authorize release.
func ValidMemberSize(size int64, format string, structureComplete bool) bool {
	return size <= FileLimit || !structureComplete && size <= AVInputLimit && (format == "unknown" || format == "tar")
}

type Metadata struct {
	DisplayName       string `json:"display_name,omitempty"`
	DeclaredMediaType string `json:"declared_media_type,omitempty"`
	ExpectedType      string `json:"expected_type,omitempty"`
}

type Object struct {
	ID                string `json:"object_id"`
	ParentID          string `json:"parent_id,omitempty"`
	Kind              string `json:"kind"`
	Format            string `json:"format,omitempty"`
	SHA256            string `json:"sha256,omitempty"`
	ByteSize          int64  `json:"byte_size"`
	AVRequired        bool   `json:"av_required"`
	AVExclusionReason string `json:"av_exclusion_reason,omitempty"`
	Path              string `json:"path,omitempty"`
}

type Rejection struct {
	ObjectID   string `json:"object_id"`
	ReasonCode string `json:"reason_code"`
}

type Result struct {
	SchemaVersion           int         `json:"schema_version"`
	StructureStatus         string      `json:"structure_status"`
	StructureChecksComplete bool        `json:"structure_checks_complete"`
	FormatChecksComplete    bool        `json:"format_checks_complete"`
	RequiredChecksComplete  bool        `json:"required_checks_complete"`
	Reasons                 []string    `json:"reason_codes"`
	Checks                  []string    `json:"completed_checks"`
	ArchiveEntryCount       int         `json:"archive_entry_count"`
	ExtractedFileCount      int         `json:"extracted_file_count"`
	RequiredAVInputCount    int         `json:"required_av_input_count"`
	ExtractedBytes          int64       `json:"extracted_bytes"`
	Manifest                []Object    `json:"manifest"`
	ConfirmedRejections     []Rejection `json:"confirmed_rejections"`
}

type failure struct{ reason string }

func (f failure) Error() string { return f.reason }
func fail(reason string) error  { return failure{reason} }

type inspector struct {
	ctx           context.Context
	result        Result
	work          *os.Root
	sequence      int
	formats       bool
	metadataErr   error
	pdfImageBytes int64
}

func newInspector(ctx context.Context) *inspector {
	return &inspector{ctx: ctx, result: Result{SchemaVersion: 1, StructureStatus: "HOLD", Reasons: []string{}, Checks: []string{}, Manifest: []Object{}, ConfirmedRejections: []Rejection{}}}
}

// Preserve registered antivirus inputs even when format or metadata checks fail.
func (v *inspector) finish(err error, status string) Result {
	v.orderManifest()
	if err == nil && v.work != nil {
		var dir *os.File
		dir, err = v.work.Open(".")
		if err == nil {
			err = dir.Sync()
			closeErr := dir.Close()
			if err == nil {
				err = closeErr
			}
		}
	}
	if err == nil && v.pdfImageBytes > 0 {
		v.addChecks("pdf-image-size-verified")
	}
	if err == nil && v.metadataErr != nil {
		v.result.StructureChecksComplete = true
		err = v.metadataErr
	}
	if err != nil {
		reason := "WORKSPACE_IO_ERROR"
		if f, ok := errors.AsType[failure](err); ok {
			reason = f.reason
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			reason = "SCAN_TIMEOUT"
		}
		v.result.Reasons = []string{reason}
		if reason == "UNSAFE_ARCHIVE_PATH" || reason == "ARCHIVE_NAME_COLLISION" || reason == "ARCHIVE_PATH_TYPE_CONFLICT" {
			v.result.StructureStatus = "BLOCK"
		}
		return v.result
	}
	v.result.StructureStatus = status
	v.result.StructureChecksComplete = true
	v.result.FormatChecksComplete = v.formats
	if status == "ACCEPT_FORMAT_STRUCTURE" {
		v.addChecks("declared-type")
	}
	return v.result
}

// ZIP registers siblings before parsing them. Report each container followed by its contents.
func (v *inspector) orderManifest() {
	objects := v.result.Manifest
	if len(objects) < 3 {
		return
	}
	children := make(map[string][]int)
	for i := 1; i < len(objects); i++ {
		parent := objects[i].ParentID
		children[parent] = append(children[parent], i)
	}
	ordered := make([]Object, 0, len(objects))
	var visit func(int)
	// Visit each container before its descendants in manifest order.
	visit = func(i int) {
		ordered = append(ordered, objects[i])
		for _, child := range children[objects[i].ID] {
			visit(child)
		}
	}
	visit(0)
	v.result.Manifest = ordered
}

func (v *inspector) id() string {
	v.sequence++
	return fmt.Sprintf("object_%06d", v.sequence)
}

// Inspect checks supported formats, but never runs AV or produces a PASS verdict.
func Inspect(ctx context.Context, inputPath string, metadata Metadata, workdir string) Result {
	v := newInspector(ctx)
	v.formats = true
	f, err := os.Open(inputPath)
	if err != nil {
		return v.finish(err, "")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return v.finish(err, "")
	}
	if !st.Mode().IsRegular() {
		return v.finish(fail("UNSUPPORTED_FORMAT"), "")
	}
	if err = v.original(f, st.Size()); err != nil {
		return v.finish(err, "")
	}
	v.work, err = os.OpenRoot(workdir)
	if err != nil {
		return v.finish(err, "")
	}
	defer v.work.Close()
	err = v.check(f, metadata, 0, 0)
	return v.finish(err, "ACCEPT_FORMAT_STRUCTURE")
}

// ValidateZIP isolates ZIP responsibilities from the contained format adapters.
func ValidateZIP(ctx context.Context, r io.ReaderAt, size int64, workdir string) Result {
	v := newInspector(ctx)
	var err error
	v.work, err = os.OpenRoot(workdir)
	if err != nil {
		return v.finish(err, "")
	}
	defer v.work.Close()
	if err = v.original(r, size); err == nil {
		err = v.check(r, Metadata{ExpectedType: "zip"}, 0, 0)
	}
	return v.finish(err, "ACCEPT_ZIP_STRUCTURE")
}

// ValidateTXT checks a declared text file independently of content detection.
func ValidateTXT(ctx context.Context, r io.Reader, size int64, metadata Metadata) Result {
	v := newInspector(ctx)
	v.formats = true
	if size < 0 || size > InputLimit {
		return v.finish(fail("LIMIT_EXCEEDED"), "")
	}
	if err := matchingMetadata(metadata, "txt"); err != nil {
		return v.finish(err, "")
	}
	h := sha256.New()
	_, err := text(ctx, io.TeeReader(r, h), size, true)
	if err == nil {
		v.result.Manifest = append(v.result.Manifest, Object{ID: v.id(), Kind: "regular_file", Format: "txt", SHA256: hex.EncodeToString(h.Sum(nil)), ByteSize: size, AVRequired: true})
		v.result.RequiredAVInputCount = 1
		v.result.Checks = append(v.result.Checks, "txt-encoding", "txt-controls", "txt-identification", "declared-type")
	}
	return v.finish(err, "ACCEPT_TXT_STRUCTURE")
}

// Bind the original before any optional parsing or extraction.
func (v *inspector) original(r io.ReaderAt, size int64) error {
	if size < 0 || size > AVInputLimit {
		return fail("LIMIT_EXCEEDED")
	}
	h := sha256.New()
	n, err := copyContext(v.ctx, h, io.NewSectionReader(r, 0, size))
	if err != nil {
		return err
	}
	if n != size {
		return fail("WORKSPACE_IO_ERROR")
	}
	v.register("", "", size, h.Sum(nil))
	// Large originals go to the scanner intact, without entering the format parsers.
	if size > InputLimit {
		return fail("LIMIT_EXCEEDED")
	}
	return nil
}

// Add a required antivirus input before checking its format.
func (v *inspector) register(parent, stored string, size int64, digest []byte) int {
	index := len(v.result.Manifest)
	o := Object{ID: v.id(), ParentID: parent, Kind: "regular_file", SHA256: hex.EncodeToString(digest), ByteSize: size, AVRequired: true, Path: stored}
	if v.formats {
		o.Format = "unknown"
	}
	v.result.Manifest = append(v.result.Manifest, o)
	v.result.RequiredAVInputCount++
	return index
}

// Metadata remains mandatory for release, but cannot veto content checks.
func (v *inspector) match(metadata Metadata, format string) {
	if v.metadataErr == nil {
		v.metadataErr = matchingMetadata(metadata, format)
	}
}

// Select the format checks from the contents of a registered file.
func (v *inspector) check(r io.ReaderAt, metadata Metadata, index, depth int) error {
	o := &v.result.Manifest[index]
	size, parent := o.ByteSize, o.ParentID
	prefix := make([]byte, min(size, 8))
	if _, err := r.ReadAt(prefix, 0); err != nil && err != io.EOF {
		return err
	}
	zip := bytes.HasPrefix(prefix, []byte("PK\x03\x04")) || bytes.HasPrefix(prefix, []byte("PK\x05\x06"))
	if !zip && v.formats && size >= 22 {
		end := make([]byte, 4)
		if _, err := r.ReadAt(end, size-22); err != nil {
			return err
		}
		zip = bytes.Equal(end, []byte("PK\x05\x06"))
	}
	if !v.formats && parent != "" {
		// Structure fixtures name nested containers; member magic belongs to the format adapter.
		zip = strings.EqualFold(path.Ext(metadata.DisplayName), ".zip")
	}
	if metadata.ExpectedType == "zip" && !zip && !v.formats {
		// The ZIP-only contract also validates inputs with damaged identifying bytes.
		zip = true
	}
	kind := "regular_file"
	format := "txt"
	if zip {
		kind, format = "container", "zip"
	} else if v.formats && bytes.HasPrefix(prefix, []byte{0x1f, 0x8b}) {
		kind, format = "container", "gzip"
	} else if v.formats && bytes.Equal(prefix, []byte("\x89PNG\r\n\x1a\n")) {
		format = "png"
	} else if v.formats && bytes.HasPrefix(prefix, []byte{0xff, 0xd8}) {
		format = "jpeg"
	} else if v.formats && bytes.HasPrefix(prefix, []byte("%PDF-")) {
		format = "pdf"
	} else if v.formats && size >= 512 {
		var magic [8]byte
		if _, err := r.ReadAt(magic[:], 257); err != nil {
			return err
		}
		if string(magic[:]) == "ustar\x0000" || string(magic[:]) == "ustar  \x00" {
			kind, format = "container", "tar"
		}
	}
	if parent != "" && size > FileLimit && format != "tar" {
		return fail("LIMIT_EXCEEDED")
	}
	o.Kind = kind
	if format != "txt" {
		o.Format = format
	}
	if kind == "container" {
		if depth > 3 {
			return fail("LIMIT_EXCEEDED")
		}
		if !zip {
			return v.streamArchive(r, *o, depth)
		}
		return v.zip(r, size, o.ID, depth, metadata)
	}
	if !v.formats {
		return nil
	}
	if format == "pdf" {
		if err := v.pdf(r, index, depth); err != nil {
			return err
		}
		v.addChecks("pdf-structure", "pdf-passive")
	} else if format == "png" || format == "jpeg" {
		if err := validateImage(v.ctx, r, size, format); err != nil {
			return err
		}
		v.addChecks("image-structure", "image-decode")
	} else {
		ext := strings.ToLower(path.Ext(metadata.DisplayName))
		media, _, _ := mime.ParseMediaType(metadata.DeclaredMediaType)
		if ext == ".json" || metadata.ExpectedType == "json" || media == "application/json" {
			format = "json"
		}
		document, err := documentText(v.ctx, io.NewSectionReader(r, 0, size))
		if err != nil {
			return err
		}
		first, err := text(v.ctx, io.NewSectionReader(r, 0, size), size, document)
		if err != nil {
			if err == fail("UNSUPPORTED_FORMAT") && metadata.ExpectedType != "" && metadata.ExpectedType != "unspecified" && metadata.ExpectedType != format {
				return fail("UNEXPECTED_ARTIFACT_TYPE")
			}
			return err
		}
		v.addChecks("txt-encoding", "txt-controls", "txt-identification")
		if format == "json" || first == '{' || first == '[' {
			// A bracket can also begin ordinary text. An explicit JSON declaration always requires a valid document.
			err = validateJSON(v.ctx, io.NewSectionReader(r, 0, size))
			if err == nil {
				v.addChecks("json-structure")
				if ext != ".txt" && metadata.ExpectedType != "txt" && media != "text/plain" {
					format = "json"
				}
			} else if format == "json" || err != fail("INVALID_JSON") {
				return err
			}
		}
		o.Format = format
		if !document {
			metadata = textMetadata(metadata)
		}
	}
	v.match(metadata, format)
	return nil
}

func (v *inspector) addChecks(checks ...string) {
	for _, check := range checks {
		found := false
		for _, completed := range v.result.Checks {
			found = found || completed == check
		}
		if !found {
			v.result.Checks = append(v.result.Checks, check)
		}
	}
}

// Find RTF, PDF and PostScript, which keep the TXT rules. macOS opens a PDF whose header follows any amount of text.
func documentText(ctx context.Context, r io.Reader) (bool, error) {
	buf := make([]byte, 64<<10)
	kept := 0
	for lead := true; ; {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		n, err := io.ReadFull(r, buf[kept:])
		data := buf[:kept+n]
		body := bytes.TrimLeft(data, " \t\r\n\f")
		if bytes.Contains(data, []byte("%PDF-")) || bytes.Contains(data, []byte("%!PS")) || lead && bytes.HasPrefix(body, []byte(`{\rtf`)) {
			return true, nil
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		// Keep the end of this block so that a split marker is still found.
		lead = lead && len(body) < 5
		kept = copy(buf, data[len(data)-4:])
	}
}

// Text may use any name or media type except the archive, image and document ones listed below.
// Office applications also open HTML saved under a document name.
func textMetadata(m Metadata) Metadata {
	switch strings.ToLower(path.Ext(m.DisplayName)) {
	case ".zip", ".gz", ".tgz", ".tar", ".png", ".jpg", ".jpeg", ".pdf",
		".doc", ".docm", ".docx", ".dot", ".dotm", ".dotx", ".rtf",
		".xla", ".xlam", ".xls", ".xlsb", ".xlsm", ".xlsx", ".xlt", ".xltm", ".xltx",
		".pot", ".potm", ".potx", ".ppa", ".ppam", ".pps", ".ppsm", ".ppsx", ".ppt", ".pptm", ".pptx":
	default:
		m.DisplayName = ""
	}
	media, _, err := mime.ParseMediaType(m.DeclaredMediaType)
	if err != nil || !strings.Contains(media, "/") {
		return m
	}
	for format, known := range mediaTypes {
		if media == known && format != "txt" && format != "json" {
			return m
		}
	}
	m.DeclaredMediaType = ""
	return m
}

var mediaTypes = map[string]string{"txt": "text/plain", "json": "application/json", "zip": "application/zip", "png": "image/png", "jpeg": "image/jpeg",
	"pdf": "application/pdf", "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	"xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}

// Check the declared type and filename against the detected format.
func matchingMetadata(m Metadata, format string) error {
	if m.ExpectedType == "unspecified" {
		return fail("EXPECTED_TYPE_REQUIRED")
	}
	if m.ExpectedType != "" && m.ExpectedType != format {
		return fail("UNEXPECTED_ARTIFACT_TYPE")
	}
	ext := strings.ToLower(path.Ext(m.DisplayName))
	if ext != "" && ext != "."+format && !(format == "jpeg" && ext == ".jpg") {
		return fail("UNSUPPORTED_FORMAT")
	}
	if m.DeclaredMediaType == "" {
		return nil
	}
	media, params, err := mime.ParseMediaType(m.DeclaredMediaType)
	if err != nil {
		return fail("UNSUPPORTED_FORMAT")
	}
	if media != "application/octet-stream" && media != mediaTypes[format] {
		return fail("UNSUPPORTED_FORMAT")
	}
	for name, value := range params {
		if (format != "txt" && format != "json") || name != "charset" || !strings.EqualFold(value, "utf-8") {
			return fail("UNSUPPORTED_FORMAT")
		}
	}
	return nil
}

// Read exactly one value. The strict decoder retains names in open objects to reject duplicate keys.
func validateJSON(ctx context.Context, r io.Reader) error {
	d := jsontext.NewDecoder(r)
	var names int64
	complete := false
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		kind, count := d.StackIndex(d.StackDepth())
		token, err := d.ReadToken()
		if complete && err == io.EOF {
			return ctx.Err()
		}
		if err != nil {
			var syntax *jsontext.SyntacticError
			if err == io.EOF || err == io.ErrUnexpectedEOF || errors.As(err, &syntax) {
				return fail("INVALID_JSON")
			}
			return err
		}
		if complete {
			return fail("INVALID_JSON")
		}
		if kind == '{' && count%2 == 0 {
			if token.Kind() == '}' {
				names -= count / 2
			} else {
				names++
				if names > 1<<20 {
					return fail("LIMIT_EXCEEDED")
				}
			}
		}
		complete = d.StackDepth() == 0
	}
}

// Validate text and return the first non-space rune for JSON detection. The TXT contract also excludes scripts and markup.
func text(ctx context.Context, input io.Reader, size int64, plain bool) (rune, error) {
	r := bufio.NewReader(io.LimitReader(input, size+1))
	prefix, err := r.Peek(512)
	if err != nil && err != io.EOF && err != bufio.ErrBufferFull {
		return 0, err
	}
	probe := bytes.TrimPrefix(prefix, []byte{0xef, 0xbb, 0xbf})
	if plain && (bytes.HasPrefix(probe, []byte("#!")) || len(probe) != 0 && !strings.HasPrefix(http.DetectContentType(probe), "text/plain")) {
		return 0, fail("UNSUPPORTED_FORMAT")
	}
	var n int64
	var first rune
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		c, width, err := r.ReadRune()
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, err
		}
		n += int64(width)
		if n > size || (c == utf8.RuneError && width == 1) || (c < 32 && c != '\t' && c != '\n' && c != '\r') || c == 127 {
			return 0, fail("UNSUPPORTED_FORMAT")
		}
		if first == 0 && c > ' ' {
			first = c
		}
	}
	if n != size {
		return 0, fail("WORKSPACE_IO_ERROR")
	}
	return first, nil
}

func copyContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 64<<10)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, err := src.Read(buf)
		if n > 0 {
			written, writeErr := dst.Write(buf[:n])
			total += int64(written)
			if writeErr != nil {
				return total, writeErr
			}
			if written != n {
				return total, io.ErrShortWrite
			}
		}
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}
