// Inspection and trimming of runtime image contents.
package buildtools

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
)

type imageEntry struct {
	Path string `json:"path"`
	Mode uint32 `json:"mode"`
}

// pythonPath recognizes Python-related packages and paths excluded from the runtime image.
func pythonPath(name string) bool {
	for _, part := range strings.Split(strings.ToLower(name), "/") {
		if strings.Contains(part, "python") || strings.HasPrefix(part, "py3-") || strings.HasPrefix(part, "pydoc") || strings.HasPrefix(part, "idle3") || strings.HasPrefix(part, "2to3") {
			return true
		}
	}
	switch strings.ToLower(path.Ext(name)) {
	case ".py", ".pyc", ".pyo", ".pyw", ".pyz", ".whl":
		return true
	}
	return false
}

// imageInventory projects the image's detailed inode records to a path and mode inventory.
func imageInventory(ctx context.Context, debugfs, image string) ([]imageEntry, error) {
	records, err := imageRecords(ctx, debugfs, image)
	if err != nil {
		return nil, err
	}
	entries := []imageEntry{}
	for _, record := range records {
		if record.Path != "/" {
			entries = append(entries, imageEntry{Path: record.Path, Mode: record.Mode})
		}
	}
	return entries, nil
}

// imageRecord is one directory entry (and the root itself as "/") with the inode, owner and size that debugfs ls -p reports; directories have no size.
type imageRecord struct {
	Path  string
	Mode  uint32
	UID   string
	GID   string
	Size  string
	Inode string
}

// imageRecords enumerates and validates the inode records produced by debugfs.
func imageRecords(ctx context.Context, debugfs, image string) ([]imageRecord, error) {
	queue := []string{"/"}
	seen := map[string]bool{}
	entries := []imageRecord{}
	for len(queue) != 0 {
		directory := queue[0]
		queue = queue[1:]
		if seen[directory] {
			return nil, errors.New("duplicate image directory")
		}
		seen[directory] = true
		quoted, err := quoteDebugfs(directory)
		if err != nil {
			return nil, err
		}
		out, diagnostic, err := command(ctx, "", nil, debugfs, "-R", "ls -p "+quoted, image)
		if err != nil || strings.Contains(string(diagnostic), "File not found") {
			return nil, fmt.Errorf("image inventory failed: %s", directory)
		}
		self, parent := false, false
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			fields := strings.Split(line, "/")
			if len(fields) != 8 || fields[0] != "" || fields[7] != "" {
				return nil, errors.New("unexpected debugfs inventory record")
			}
			inode, e := strconv.ParseUint(fields[1], 10, 64)
			if e != nil {
				return nil, e
			}
			if inode != 0 && fields[5] == "." {
				self = true
				if directory == "/" {
					mode, e := strconv.ParseUint(fields[2], 8, 32)
					if e != nil || mode&0170000 != 0040000 {
						return nil, errors.New("invalid image root record")
					}
					entries = append(entries, imageRecord{Path: "/", Mode: uint32(mode), UID: fields[3], GID: fields[4], Size: fields[6], Inode: fields[1]})
				}
			}
			if inode != 0 && fields[5] == ".." {
				parent = true
			}
			if inode == 0 || fields[5] == "." || fields[5] == ".." {
				continue
			}
			mode, e := strconv.ParseUint(fields[2], 8, 32)
			if e != nil || fields[5] == "" || strings.ContainsAny(fields[5], "\x00\n\r") {
				return nil, errors.New("invalid image inode record")
			}
			name := path.Join(directory, fields[5])
			if len(name) > 4096 || strings.Count(name, "/") > 128 || len(entries) >= 100000 {
				return nil, errors.New("image inventory bounds exceeded")
			}
			entries = append(entries, imageRecord{Path: name, Mode: uint32(mode), UID: fields[3], GID: fields[4], Size: fields[6], Inode: fields[1]})
			if mode&0170000 == 0040000 {
				queue = append(queue, name)
			}
		}
		if !self || !parent {
			return nil, errors.New("image directory inventory incomplete")
		}
	}
	// Order the recorded image entries by path.
	slices.SortFunc(entries, func(a, b imageRecord) int { return cmp.Compare(a.Path, b.Path) })
	return entries, nil
}

// removeImagePython removes selected Python artifacts and verifies the remaining image contents.
func removeImagePython(ctx context.Context, debugfs, image string) (map[string]any, error) {
	before, err := imageInventory(ctx, debugfs, image)
	if err != nil {
		return nil, err
	}
	removed := []string{}
	selected := []imageEntry{}
	for _, entry := range before {
		if pythonPath(entry.Path) {
			selected = append(selected, entry)
		}
	}
	// Remove nested entries before their containing directories.
	slices.SortFunc(selected, func(a, b imageEntry) int {
		return cmp.Or(cmp.Compare(strings.Count(b.Path, "/"), strings.Count(a.Path, "/")), cmp.Compare(b.Path, a.Path))
	})
	for _, entry := range selected {
		quoted, err := quoteDebugfs(entry.Path)
		if err != nil {
			return nil, err
		}
		action := "rm "
		if entry.Mode&0170000 == 0040000 {
			action = "rmdir "
		}
		if _, _, err = command(ctx, "", nil, debugfs, "-w", "-R", action+quoted, image); err != nil {
			return nil, err
		}
		removed = append(removed, entry.Path)
	}
	after, err := imageInventory(ctx, debugfs, image)
	if err != nil {
		return nil, err
	}
	for _, entry := range after {
		if pythonPath(entry.Path) {
			return nil, fmt.Errorf("Python runtime artifact remains in image: %s", entry.Path)
		}
	}
	encoded, err := jsonBytes(after)
	if err != nil {
		return nil, err
	}
	slices.Sort(removed)
	return map[string]any{"method": "bounded_recursive_debugfs_inode_inventory", "removed_paths": removed, "remaining_python_paths": []string{}, "inspected_inodes": len(after), "inventory_sha256": digest(encoded)}, nil
}
