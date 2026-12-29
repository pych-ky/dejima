// Inspect PDF structure, active content and embedded files inside the guest.
package inspect

import (
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"io"
	"maps"
	"net/url"
	"slices"
	"strconv"

	"github.com/pdfcpu/pdfcpu/pkg/filter"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/validate"
)

type pdfReview struct {
	doc                 *model.Context
	embedded            map[int]bool
	attachments         bool
	active              bool
	javaScriptAction    bool
	recounted           bool
	incompleteBacklinks bool
	legacyTabs          bool
}

// Preserve cancellation and distinguish encrypted PDFs from unreadable structures.
func pdfFailure(err error) error {
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.Is(err, pdfcpu.ErrWrongPassword), errors.Is(err, pdfcpu.ErrEncrypted), errors.Is(err, pdfcpu.ErrPermissionDenied):
		return fail("ENCRYPTED_PDF")
	case errors.Is(err, filter.ErrDecodeLimitExceeded), errors.Is(err, model.ErrMaxRecursionDepthExceeded):
		return fail("LIMIT_EXCEEDED")
	}
	return fail("PDF_STRUCTURE_UNVERIFIED")
}

// A viewer may repair a damaged cross-reference table. Do not authorize a repaired interpretation of the original.
func pdfEnd(r io.ReaderAt, size int64) bool {
	tail := make([]byte, min(size, 1024))
	if _, err := r.ReadAt(tail, size-int64(len(tail))); err != nil {
		return false
	}
	i := bytes.LastIndex(tail, []byte("startxref"))
	if i < 0 {
		return false
	}
	fields := bytes.Fields(tail[i:])
	if len(fields) != 3 || string(fields[0]) != "startxref" || string(fields[2]) != "%%EOF" {
		return false
	}
	offset, err := strconv.ParseInt(string(fields[1]), 10, 64)
	if err != nil || offset <= 0 || offset >= size-int64(len(tail)-i) {
		return false
	}
	var start [4]byte
	if _, err = r.ReadAt(start[:], offset); err != nil {
		return false
	}
	return string(start[:]) == "xref" || start[0] >= '0' && start[0] <= '9'
}

// Validate a passive PDF and pass readable attachments to the shared inspector.
func (v *inspector) pdf(r io.ReaderAt, index, depth int) (err error) {
	// A parser failure must leave the original in the AV manifest.
	defer func() {
		if recover() != nil {
			err = fail("PDF_STRUCTURE_UNVERIFIED")
		}
	}()
	size := v.result.Manifest[index].ByteSize
	conf := model.NewStatelessConfiguration()
	conf.ValidationMode = model.ValidationStrict
	conf.Offline = true
	conf.Optimize = false
	conf.Limits.MaxInputBytes = InputLimit
	conf.Limits.MaxStreamBytes = FileLimit
	conf.Limits.MaxDecodeBytes = FileLimit
	conf.Limits.MaxObjectCount = 100000
	conf.Limits.MaxXRefEntries = conf.Limits.MaxObjectCount
	conf.Limits.MaxObjectStreamCount = EntryLimit
	doc, err := pdfcpu.Read(v.ctx, io.NewSectionReader(r, 0, size), conf)
	if err != nil {
		return pdfFailure(err)
	}
	if doc.Encrypt != nil {
		return fail("ENCRYPTED_PDF")
	}
	p := pdfReview{doc: doc, embedded: make(map[int]bool)}
	checkBookmarks := false
	// Inspect all current objects, including compressed objects and direct dictionaries, before validation can modify them.
	for _, n := range slices.Sorted(maps.Keys(doc.Table)) {
		if err = v.ctx.Err(); err != nil {
			return err
		}
		entry := doc.Table[n]
		if entry.Free {
			continue
		}
		obj := entry.Object
		if lazy, ok := obj.(types.LazyObjectStreamObject); ok {
			obj, err = lazy.DecodedObject(v.ctx)
			if err != nil {
				return pdfFailure(err)
			}
		}
		if err = p.check(obj, n); err != nil {
			return pdfFailure(err)
		}
		if d, ok := obj.(types.Dict); ok {
			if d["First"] != nil && (d["Count"] == types.Integer(0) || d["Title"] != nil && d["Count"] == nil) {
				checkBookmarks = true
			}
			// Check the optional tab order separately, without raising the version for any other feature.
			if d.IsPage() && doc.XRefTable.Version() < model.V15 {
				switch d["Tabs"] {
				case types.Name("R"), types.Name("C"), types.Name("S"):
					delete(d, "Tabs")
					p.legacyTabs = true
				}
			}
		}
	}
	if len(p.embedded) > 0 {
		v.result.Manifest[index].Kind = "container"
		if err = v.pdfFiles(&p, v.result.Manifest[index].ID, depth); err != nil {
			return err
		}
	}
	if p.active {
		if p.javaScriptAction {
			v.addChecks("pdf-javascript-action")
		}
		return fail("PDF_ACTIVE_CONTENT")
	}
	if p.attachments || len(p.embedded) > 0 {
		return fail("PDF_ATTACHMENTS")
	}
	if !pdfEnd(r, size) || doc.Read.RepairOffset != 0 {
		return fail("PDF_STRUCTURE_UNVERIFIED")
	}
	if err = v.checkPDFStreams(doc); err != nil {
		return err
	}
	if checkBookmarks {
		catalog, err := doc.Catalog()
		if err != nil {
			return pdfFailure(err)
		}
		if ref, ok := catalog["Outlines"].(types.IndirectRef); ok {
			if _, err = p.countBookmarks(v.ctx, ref, 0, make(map[types.Integer]bool)); err != nil {
				return pdfFailure(err)
			}
		}
	}
	if err = validate.XRefTable(v.ctx, doc); err != nil {
		return pdfFailure(err)
	}
	if !doc.Valid || doc.PageCount < 1 || !doc.ValidationReport().Empty() {
		return fail("PDF_STRUCTURE_UNVERIFIED")
	}
	if p.recounted {
		v.addChecks("pdf-bookmarks-recounted")
		if p.incompleteBacklinks {
			v.addChecks("pdf-bookmarks-forward-only")
		}
	}
	if p.legacyTabs {
		v.addChecks("pdf-legacy-tabs")
	}
	return v.ctx.Err()
}

// Recount only linked, nonempty bookmark lists in the inspection copy. Leave other counts for strict validation.
func (p *pdfReview) countBookmarks(ctx context.Context, parent types.IndirectRef, depth int, seen map[types.Integer]bool) (int, error) {
	if err := p.doc.CheckRecursionDepth("outline tree", depth); err != nil {
		return 0, err
	}
	node, err := p.doc.DereferenceDict(parent)
	if err != nil || node == nil || seen[parent.ObjectNumber] {
		return 0, fail("PDF_STRUCTURE_UNVERIFIED")
	}
	seen[parent.ObjectNumber] = true
	total := 0
	var prev types.Object
	for next := node["First"]; next != nil; {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		ref, ok := next.(types.IndirectRef)
		if !ok {
			return 0, fail("PDF_STRUCTURE_UNVERIFIED")
		}
		child, err := p.doc.DereferenceDict(ref)
		if err != nil || child == nil || child["Prev"] != nil && child["Prev"] != prev {
			return 0, fail("PDF_STRUCTURE_UNVERIFIED")
		}
		// Follow First/Next through Last. A missing backlink cannot change this count, but a conflicting target can.
		if child["Parent"] != parent {
			target, err := p.doc.Dereference(child["Parent"])
			if err != nil || target != nil {
				return 0, fail("PDF_STRUCTURE_UNVERIFIED")
			}
			p.incompleteBacklinks = true
		}
		if prev != nil && child["Prev"] == nil {
			p.incompleteBacklinks = true
		}
		descendants, err := p.countBookmarks(ctx, ref, depth+1, seen)
		if err != nil {
			return 0, err
		}
		total++
		if descendants > 0 {
			count, present, err := p.doc.DereferenceIntegerEntry(child, "Count")
			if err != nil || present && count == nil {
				return 0, fail("PDF_STRUCTURE_UNVERIFIED")
			}
			if !present || *count == 0 {
				child["Count"] = types.Integer(descendants)
				p.recounted = true
			}
			if !present || *count >= 0 {
				total += descendants
			}
		}
		prev, next = ref, child["Next"]
	}
	if node["Last"] != prev {
		return 0, fail("PDF_STRUCTURE_UNVERIFIED")
	}
	if depth == 0 && total > 0 && node["Count"] == types.Integer(0) {
		node["Count"] = types.Integer(total)
		p.recounted = true
	}
	return total, nil
}

// Structural validation alone does not decode page content. Read it without rendering or executing it.
func (v *inspector) checkPDFStreams(doc *model.Context) error {
	var total int64
	for _, nr := range slices.Sorted(maps.Keys(doc.Table)) {
		e := doc.Table[nr]
		if err := v.ctx.Err(); err != nil {
			return err
		}
		sd, ok := e.Object.(types.StreamDict)
		if !ok || e.Free {
			continue
		}
		if len(sd.FilterPipeline) > 8 {
			return fail("LIMIT_EXCEEDED")
		}
		for _, f := range sd.FilterPipeline {
			switch f.Name {
			case filter.Flate, filter.ASCII85, filter.ASCIIHex, filter.RunLength, filter.LZW:
			case filter.DCT, filter.CCITTFax, filter.JPX, filter.JBIG2:
				if sd.Dict["Subtype"] != types.Name("Image") {
					return fail("PDF_STRUCTURE_UNVERIFIED")
				}
			default:
				return fail("PDF_STRUCTURE_UNVERIFIED")
			}
		}
		if err := doc.DecodeStream(&sd); err != nil {
			return pdfFailure(err)
		}
		total += int64(len(sd.Content))
		if total > TotalLimit {
			return fail("LIMIT_EXCEEDED")
		}
		if len(sd.Content) > 100*len(sd.Raw) {
			if err := v.verifyPDFImage(sd); err != nil {
				return err
			}
		}
	}
	return nil
}

// Highly compressible raster data shares one budget across all PDFs in the submission.
func (v *inspector) verifyPDFImage(sd types.StreamDict) error {
	size := int64(len(sd.Content))
	d := sd.Dict
	if size+v.pdfImageBytes > 32<<20 || d["Subtype"] != types.Name("Image") ||
		d["Type"] != nil && d["Type"] != types.Name("XObject") ||
		len(sd.FilterPipeline) != 1 || sd.FilterPipeline[0].Name != filter.Flate || d["DecodeParms"] != nil {
		return fail("LIMIT_EXCEEDED")
	}
	width, height := d.IntEntry("Width"), d.IntEntry("Height")
	if width == nil || height == nil || *width <= 0 || *height <= 0 || int64(*width) > size*8 || int64(*height) > size {
		return fail("PDF_STRUCTURE_UNVERIFIED")
	}
	bits, ok := d["BitsPerComponent"].(types.Integer)
	channels := 1
	if d["ImageMask"] == types.Boolean(true) {
		if d["ColorSpace"] != nil || d["BitsPerComponent"] != nil && bits != 1 {
			return fail("PDF_STRUCTURE_UNVERIFIED")
		}
		bits = 1
	} else {
		if !ok || !slices.Contains([]int{1, 2, 4, 8, 16}, int(bits)) || d["ImageMask"] != nil && d["ImageMask"] != types.Boolean(false) {
			return fail("PDF_STRUCTURE_UNVERIFIED")
		}
		switch d["ColorSpace"] {
		case types.Name("DeviceGray"):
		case types.Name("DeviceRGB"):
			channels = 3
		case types.Name("DeviceCMYK"):
			channels = 4
		default:
			return fail("LIMIT_EXCEEDED")
		}
	}
	rowBytes := (int64(*width)*int64(channels)*int64(bits) + 7) / 8
	if rowBytes*int64(*height) != size {
		return fail("PDF_STRUCTURE_UNVERIFIED")
	}
	// The document reader tolerates some truncated streams. Require a complete zlib stream here.
	raw := bytes.NewReader(sd.Raw)
	stream, err := zlib.NewReader(raw)
	if err != nil {
		return fail("PDF_STRUCTURE_UNVERIFIED")
	}
	n, err := copyContext(v.ctx, io.Discard, io.LimitReader(stream, size+1))
	closeErr := stream.Close()
	if v.ctx.Err() != nil {
		return v.ctx.Err()
	}
	if err != nil || closeErr != nil || n != size || raw.Len() != 0 {
		return fail("PDF_STRUCTURE_UNVERIFIED")
	}
	v.pdfImageBytes += size
	return nil
}

// Inspect direct PDF objects for actions, embedded streams and file references.
func (p *pdfReview) check(obj types.Object, n int) error {
	switch o := obj.(type) {
	case types.Array:
		for _, item := range o {
			if err := p.check(item, n); err != nil {
				return err
			}
		}
	case types.StreamDict:
		if o.Dict["F"] != nil {
			p.active = true
		}
		return p.check(o.Dict, n)
	case types.ObjectStreamDict:
		return p.check(o.Dict, n)
	case types.XRefStreamDict:
		return p.check(o.Dict, n)
	case types.Dict:
		for key, value := range o {
			switch key {
			case "AA", "JS", "JavaScript", "XFA", "AcroForm", "RichMediaContent", "RichMediaSettings", "3DD", "PresSteps", "Requirements":
				p.active = true
			case "OpenAction":
				// A destination array only selects a page and zoom. An action may run on open.
				dest, err := p.doc.Dereference(value)
				if err != nil {
					return err
				}
				if _, ok := dest.(types.Array); !ok {
					p.active = true
				}
			case "S", "Type", "Subtype":
				kind, err := p.doc.Dereference(value)
				if err != nil {
					return err
				}
				name, _ := kind.(types.Name)
				if key == "S" && name == "JavaScript" {
					p.javaScriptAction = true
				}
				switch name {
				case "JavaScript", "Launch", "GoToR", "GoToE", "GoToDp", "GoTo3DView", "SubmitForm", "ResetForm", "ImportData", "Hide", "Named", "SetOCGState", "Sound", "Movie", "Rendition", "RichMedia", "RichMediaExecute", "Screen", "3D", "PS":
					p.active = true
				case "URI":
					s, err := p.doc.DereferenceStringOrHexLiteral(o["URI"], model.V10, nil)
					if err != nil || !safePDFLink(s) {
						p.active = true
					}
				case "EmbeddedFile":
					p.embedded[n] = true
				case "Filespec", "FileAttachment":
					p.attachments = true
				}
			case "AF", "RF", "EmbeddedFiles", "Collection":
				p.attachments = true
			case "EF":
				p.attachments = true
				dict, err := p.doc.DereferenceDict(value)
				if err != nil {
					return err
				}
				for _, file := range dict {
					if ref, ok := file.(types.IndirectRef); ok {
						p.embedded[int(ref.ObjectNumber)] = true
					}
				}
			}
			if err := p.check(value, n); err != nil {
				return err
			}
		}
	}
	return nil
}

// Allow web and email links without resolving them.
func safePDFLink(s string) bool {
	u, err := url.Parse(s)
	return err == nil && ((u.Scheme == "https" || u.Scheme == "http") && u.Host != "" || u.Scheme == "mailto" && u.Opaque != "")
}

// Attachments are additional AV inputs only. Never resolve filenames, URLs or launch actions.
func (v *inspector) pdfFiles(p *pdfReview, parent string, depth int) error {
	if depth > 3 || len(p.embedded) > EntryLimit-v.result.ArchiveEntryCount {
		return fail("LIMIT_EXCEEDED")
	}
	v.result.ArchiveEntryCount += len(p.embedded)
	for _, n := range slices.Sorted(maps.Keys(p.embedded)) {
		if err := v.ctx.Err(); err != nil {
			return err
		}
		e := p.doc.Table[n]
		if e == nil || e.Free {
			continue
		}
		sd, ok := e.Object.(types.StreamDict)
		if !ok || sd.Dict["F"] != nil || len(sd.FilterPipeline) != 0 && !sd.HasSoleFilterNamed(filter.Flate) {
			continue
		}
		if err := p.doc.DecodeStream(&sd); err != nil {
			if errors.Is(err, filter.ErrDecodeLimitExceeded) {
				return fail("LIMIT_EXCEEDED")
			}
			continue
		}
		// Use the encoded attachment length as the expansion baseline.
		i, err := v.storeMember(parent, bytes.NewReader(sd.Content), FileLimit, func() int64 { return int64(len(sd.Raw)) }, nil)
		if err != nil {
			return err
		}
		if err = v.checkMember(i, "", depth+1); err != nil && !isFormatError(err) {
			return err
		}
	}
	return nil
}
