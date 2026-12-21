// Additional archive inspection shares one extraction budget and never uses member names as paths.
package inspect

import (
	"archive/tar"
	"bufio"
	"compress/flate"
	"compress/gzip"
	"crypto/sha256"
	"hash/crc32"
	"io"
	"os"
	"strings"
)

// Identify member failures that still allow inspection of the remaining entries.
func isFormatError(err error) bool {
	return formatErrorPriority(err) > 0
}

// Failed checks and unread entries take priority over release restrictions.
func formatErrorPriority(err error) int {
	switch err {
	case fail("UNSUPPORTED_FORMAT"):
		return 1
	case fail("SCAN_ONLY_FORMAT"):
		return 2
	case fail("DOCX_FIELD_REQUIRES_REVIEW"), fail("XLSX_FORMULA_OR_CONNECTION"), fail("ACTIVE_CONTENT_REQUIRES_REVIEW"):
		return 3
	case fail("ARCHIVE_ENTRY_TYPE_CONFLICT"):
		return 4
	case fail("ARCHIVE_SPECIAL_ENTRY"):
		return 5
	case fail("INVALID_JSON"),
		fail("ENCRYPTED_PDF"), fail("PDF_STRUCTURE_UNVERIFIED"), fail("PDF_ACTIVE_CONTENT"), fail("PDF_ATTACHMENTS"),
		fail("ARCHIVE_CORRUPT"), fail("ARCHIVE_PROFILE_UNSUPPORTED"), fail("ENCRYPTED_ARCHIVE"):
		return 6
	case fail("LIMIT_EXCEEDED"):
		return 7
	}
	return 0
}

// A report carries one reason for the entire archive, including nested members.
func preferFormatError(current, next error) error {
	if formatErrorPriority(next) > formatErrorPriority(current) {
		return next
	}
	return current
}

// Inspect a stored member using its original name only as metadata.
func (v *inspector) checkMember(index int, name string, depth int) error {
	f, err := v.work.Open(v.result.Manifest[index].Path)
	if err != nil {
		return err
	}
	err = v.check(f, Metadata{DisplayName: name}, index, depth)
	if closeErr := f.Close(); closeErr != nil {
		return closeErr
	}
	return err
}

// Record the verified directory and its exemption from scanning.
func (v *inspector) emptyDirectory(parent string) {
	v.result.Manifest = append(v.result.Manifest, Object{ID: v.id(), ParentID: parent, Kind: "verified_empty_directory", AVExclusionReason: "VERIFIED_EMPTY_DIRECTORY"})
}

// Count bytes consumed by the decoder, excluding any read-ahead past the DEFLATE stream.
func archiveInput(r io.ReaderAt, offset, size int64) *boundedReader {
	return &boundedReader{r: bufio.NewReader(io.NewSectionReader(r, offset, size))}
}

type boundedReader struct {
	r        *bufio.Reader
	consumed int64
}

// Charge only bytes delivered to the archive reader.
func (r *boundedReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.consumed += int64(n)
	return n, err
}

// Account for single bytes consumed by the gzip decoder.
func (r *boundedReader) ReadByte() (byte, error) {
	b, err := r.r.ReadByte()
	if err == nil {
		r.consumed++
	}
	return b, err
}

type budgetWriter struct {
	v          *inspector
	output     io.Writer
	limit      int64
	count      int64
	compressed func() int64
}

// Enforce the member, total and expansion limits before writing each chunk.
func (w *budgetWriter) Write(p []byte) (int, error) {
	n := int64(len(p))
	if n > w.limit-w.count || n > TotalLimit-w.v.result.ExtractedBytes || w.count+n > w.compressed()*100 {
		return 0, fail("LIMIT_EXCEEDED")
	}
	written, err := w.output.Write(p)
	w.count += int64(written)
	w.v.result.ExtractedBytes += int64(written)
	return written, err
}

// Register the extracted file only after verifying its stream and closing the copy.
func (v *inspector) storeMember(parent string, input io.Reader, limit int64, compressed func() int64, verify func(int64, uint32) bool) (int, error) {
	stored := v.id() + ".data"
	f, err := v.work.OpenFile(stored, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	checksum, digest := crc32.NewIEEE(), sha256.New()
	writer := &budgetWriter{v: v, output: io.MultiWriter(f, checksum, digest), limit: limit, compressed: compressed}
	if _, err = copyContext(v.ctx, writer, input); err != nil {
		if _, ok := err.(flate.CorruptInputError); ok || err == io.ErrUnexpectedEOF || err == gzip.ErrChecksum || err == tar.ErrHeader {
			return 0, fail("ARCHIVE_CORRUPT")
		}
		return 0, err
	}
	if verify != nil && !verify(writer.count, checksum.Sum32()) {
		return 0, fail("ARCHIVE_CORRUPT")
	}
	if err = f.Sync(); err != nil {
		return 0, err
	}
	if err = f.Close(); err != nil {
		return 0, err
	}
	v.result.ExtractedFileCount++
	return v.register(parent, stored, writer.count, digest.Sum(nil)), nil
}

// GZIP and TAR supply additional AV inputs only. Neither has a release profile.
func (v *inspector) streamArchive(r io.ReaderAt, container Object, depth int) error {
	source := archiveInput(r, 0, container.ByteSize)
	var archive *tar.Reader
	if container.Format == "tar" {
		archive = tar.NewReader(source)
	}
	incomplete := fail("SCAN_ONLY_FORMAT")
	for source.consumed < container.ByteSize {
		if err := v.ctx.Err(); err != nil {
			return err
		}
		var header *tar.Header
		if archive != nil {
			var err error
			header, err = archive.Next()
			if err == io.EOF {
				break
			}
			if err != nil && err != tar.ErrInsecurePath {
				return fail("ARCHIVE_CORRUPT")
			}
		}
		if v.result.ArchiveEntryCount >= EntryLimit {
			return fail("LIMIT_EXCEEDED")
		}
		v.result.ArchiveEntryCount++
		start := source.consumed
		var member io.Reader
		var stream *gzip.Reader
		var name string
		if archive == nil {
			var err error
			stream, err = gzip.NewReader(source)
			if err != nil {
				return fail("ARCHIVE_CORRUPT")
			}
			stream.Multistream(false)
			member = stream
		} else {
			if header.Size > AVInputLimit || len(header.Name) > 1024 {
				return fail("LIMIT_EXCEEDED")
			}
			if header.Typeflag == tar.TypeDir && header.Size == 0 {
				v.emptyDirectory(container.ID)
				continue
			}
			if header.Typeflag != tar.TypeReg {
				incomplete = preferFormatError(incomplete, fail("ARCHIVE_SPECIAL_ENTRY"))
				continue
			}
			e := entry{name: strings.TrimPrefix(header.Name, "./")}
			if err := e.path(); err != nil {
				if err == fail("UNSAFE_ARCHIVE_PATH") {
					v.result.ConfirmedRejections = append(v.result.ConfirmedRejections, Rejection{ObjectID: container.ID, ReasonCode: err.Error()})
				}
				return err
			}
			name, member = header.Name, archive
		}
		// Measure expansion against the bytes consumed by this member alone.
		index, err := v.storeMember(container.ID, member, AVInputLimit, func() int64 { return source.consumed - start }, nil)
		if stream != nil {
			stream.Close()
		}
		if err != nil {
			return err
		}
		if err := v.checkMember(index, name, depth+1); err != nil {
			if !isFormatError(err) {
				return err
			}
			incomplete = preferFormatError(incomplete, err)
		}
	}
	return incomplete
}
