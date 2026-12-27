// Private local installation of a hash-verified FileGate binary.
package localinstall

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"filegate.local/filegate/internal/acceptance"
	"golang.org/x/sys/unix"
)

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// The accepted product digest is fixed when building the installer.
var acceptedBinarySHA256 string

// stage3Completed binds the acceptance flag to the approved product digest.
func stage3Completed(expected string) bool {
	return acceptance.Stage3Completed && expected == acceptedBinarySHA256
}

type Result struct {
	Schema                    int     `json:"schema"`
	Installed                 bool    `json:"installed"`
	BinarySHA256              string  `json:"binary_sha256"`
	PreviousSHA256            *string `json:"previous_sha256"`
	Stage3Completed           bool    `json:"stage3_completed"`
	RunningProcessesRestarted bool    `json:"running_processes_restarted"`
}

type manifest struct {
	Schema          int    `json:"schema"`
	BinarySHA256    string `json:"binary_sha256"`
	Distribution    string `json:"distribution"`
	Stage3Completed bool   `json:"stage3_completed"`
}

type installError string

// Error returns the installer failure code.
func (e installError) Error() string { return string(e) }

// ErrorCode returns the public code for an installer failure.
func ErrorCode(err error) string {
	if known, ok := errors.AsType[installError](err); ok {
		return string(known)
	}
	return "LOCAL_INSTALL_FAILED"
}

// openAt opens a child path without following links.
func openAt(directory int, name string, flags int, mode uint32) (*os.File, error) {
	fd, err := unix.Openat(directory, name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, mode)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

// privateAt opens a directory owned by the current user with private permissions.
func privateAt(directory int, name string) (*os.File, error) {
	file, err := openAt(directory, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, installError("PRIVATE_DIRECTORY_REQUIRED")
	}
	var info unix.Stat_t
	if unix.Fstat(int(file.Fd()), &info) != nil || info.Uid != uint32(os.Geteuid()) || info.Mode&07777 != 0700 {
		file.Close()
		return nil, installError("PRIVATE_DIRECTORY_REQUIRED")
	}
	return file, nil
}

// makePrivateAt creates or reopens a private installation directory.
func makePrivateAt(directory *os.File, name string) (*os.File, error) {
	err := unix.Mkdirat(int(directory.Fd()), name, 0700)
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, err
	}
	if err == nil {
		if err = directory.Sync(); err != nil {
			return nil, err
		}
	}
	return privateAt(int(directory.Fd()), name)
}

// regular checks that the descriptor refers to a regular file.
func regular(file *os.File) (unix.Stat_t, error) {
	var info unix.Stat_t
	if unix.Fstat(int(file.Fd()), &info) != nil || info.Mode&unix.S_IFMT != unix.S_IFREG || info.Size < 0 {
		return info, installError("REGULAR_BINARY_REQUIRED")
	}
	return info, nil
}

// hashFile returns the digest of the whole file.
func hashFile(file *os.File) (string, error) {
	hash := sha256.New()
	_, err := io.Copy(hash, file)
	return hex.EncodeToString(hash.Sum(nil)), err
}

// manifestBody encodes the record stored beside an installed binary.
func manifestBody(expected string, stage3 bool) []byte {
	body, _ := json.Marshal(manifest{Schema: 1, BinarySHA256: expected, Distribution: "local-development", Stage3Completed: stage3})
	return append(body, '\n')
}

// installedHash checks the owner, mode, and link count of an installed file and returns its digest.
func installedHash(directory *os.File, name string, mode uint32) (string, error) {
	file, err := openAt(int(directory.Fd()), name, unix.O_RDONLY, 0)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := regular(file)
	if err != nil || info.Uid != uint32(os.Geteuid()) || uint32(info.Mode)&07777 != mode || info.Nlink != 1 {
		return "", installError("INSTALLED_FILE_INVALID")
	}
	return hashFile(file)
}

// validateVersion checks the installed binary and its manifest.
func validateVersion(versions *os.File, expected string, newTarget bool) error {
	directory, err := privateAt(int(versions.Fd()), expected)
	if err != nil {
		return err
	}
	defer directory.Close()
	if sum, err := installedHash(directory, "filegate", 0500); err != nil || sum != expected {
		return installError("INSTALLED_BINARY_INVALID")
	}
	sum, err := installedHash(directory, "manifest.json", 0600)
	// A retained version keeps the acceptance flag recorded when it was installed.
	for _, stage3 := range []bool{true, false} {
		if known := sha256.Sum256(manifestBody(expected, stage3)); err == nil && sum == hex.EncodeToString(known[:]) && (!newTarget || stage3 == stage3Completed(expected)) {
			return nil
		}
	}
	return installError("INSTALLED_MANIFEST_INVALID")
}

// openParent checks the destination path and opens the installation parent.
func openParent(prefix string) (*os.File, string, error) {
	abs, err := filepath.Abs(prefix)
	if err != nil {
		return nil, "", err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return nil, "", err
	}
	canonical := filepath.Join(parent, filepath.Base(abs))
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, "", err
	}
	home, err = filepath.EvalSymlinks(home)
	if err != nil || canonical == "/" || canonical == home {
		return nil, "", installError("INVALID_INSTALL_PREFIX")
	}
	for at := canonical; ; at = filepath.Dir(at) {
		if _, err := os.Lstat(filepath.Join(at, ".git")); err == nil {
			return nil, "", installError("INVALID_INSTALL_PREFIX")
		} else if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, unix.ENOTDIR) {
			return nil, "", err
		}
		if at == "/" {
			break
		}
	}
	directory, err := os.OpenFile(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	return directory, filepath.Base(canonical), err
}

// randomName creates a random staging name with the supplied prefix.
func randomName(prefix string) string {
	var value [16]byte
	rand.Read(value[:])
	return prefix + hex.EncodeToString(value[:])
}

// stageFile writes a new file in the staging directory and flushes it to storage.
func stageFile(directory *os.File, name string, mode os.FileMode, content io.Reader) error {
	file, err := openAt(int(directory.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(file, content)
	return errors.Join(err, file.Chmod(mode), syncFile(file), file.Close())
}

// stageVersion writes and verifies a version before publishing its directory.
func stageVersion(source, versions *os.File, expected string) error {
	name := randomName(".install-")
	if err := unix.Mkdirat(int(versions.Fd()), name, 0700); err != nil {
		return err
	}
	directory, err := privateAt(int(versions.Fd()), name)
	if err != nil {
		return err
	}
	defer directory.Close()
	published := false
	// Remove this staging directory only if publication did not complete.
	defer func() {
		if !published {
			unix.Unlinkat(int(directory.Fd()), "filegate", 0)
			unix.Unlinkat(int(directory.Fd()), "manifest.json", 0)
			unix.Unlinkat(int(versions.Fd()), name, unix.AT_REMOVEDIR)
		}
	}()
	if _, err = source.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err = stageFile(directory, "filegate", 0500, source); err != nil {
		return err
	}
	if sum, err := installedHash(directory, "filegate", 0500); err != nil || sum != expected {
		return installError("SOURCE_CHANGED_DURING_COPY")
	}
	if err = stageFile(directory, "manifest.json", 0600, bytes.NewReader(manifestBody(expected, stage3Completed(expected)))); err != nil {
		return err
	}
	if err = directory.Sync(); err != nil {
		return err
	}
	if err = renameExclusive(int(versions.Fd()), name, expected); err != nil {
		return err
	}
	published = true
	return versions.Sync()
}

// Install verifies the source and atomically selects the installed version.
func Install(source, prefix, expected string) (Result, error) {
	var result Result
	if !digestPattern.MatchString(expected) {
		return result, installError("EXPECTED_SHA256_REQUIRED")
	}
	fd, err := unix.Open(source, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return result, installError("REGULAR_BINARY_REQUIRED")
		}
		return result, err
	}
	original := os.NewFile(uintptr(fd), "source")
	defer original.Close()
	if _, err = regular(original); err != nil {
		return result, err
	}
	actual, err := hashFile(original)
	if err != nil {
		return result, err
	}
	if actual != expected {
		return result, installError("SOURCE_HASH_MISMATCH")
	}
	parent, name, err := openParent(prefix)
	if err != nil {
		return result, err
	}
	defer parent.Close()
	root, err := makePrivateAt(parent, name)
	if err != nil {
		return result, err
	}
	defer root.Close()
	lock, err := openAt(int(root.Fd()), ".install.lock", unix.O_RDWR|unix.O_CREAT, 0600)
	if err != nil {
		return result, installError("INSTALL_LOCK_INVALID")
	}
	defer lock.Close()
	lockInfo, err := regular(lock)
	if err != nil || lockInfo.Uid != uint32(os.Geteuid()) || lockInfo.Mode&07777 != 0600 || lockInfo.Nlink != 1 {
		return result, installError("INSTALL_LOCK_INVALID")
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return result, err
	}
	versions, err := makePrivateAt(root, "versions")
	if err != nil {
		return result, err
	}
	defer versions.Close()
	var previous *string
	var link [256]byte
	n, err := unix.Readlinkat(int(root.Fd()), "current", link[:])
	if err == nil {
		hash, ok := strings.CutPrefix(string(link[:n]), "versions/")
		if n == len(link) || !ok || !digestPattern.MatchString(hash) {
			return result, installError("CURRENT_VERSION_INVALID")
		}
		if err = validateVersion(versions, hash, false); err != nil {
			return result, err
		}
		previous = &hash
	} else if !errors.Is(err, unix.ENOENT) {
		return result, installError("CURRENT_VERSION_INVALID")
	}
	var existing unix.Stat_t
	err = unix.Fstatat(int(versions.Fd()), expected, &existing, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		if err = stageVersion(original, versions, expected); err != nil {
			return result, err
		}
	} else if err != nil {
		return result, err
	}
	if err = validateVersion(versions, expected, true); err != nil {
		return result, err
	}
	pointer := randomName(".current-")
	if err = unix.Symlinkat("versions/"+expected, int(root.Fd()), pointer); err != nil {
		return result, err
	}
	defer unix.Unlinkat(int(root.Fd()), pointer, 0)
	if err = unix.Renameat(int(root.Fd()), pointer, int(root.Fd()), "current"); err != nil {
		return result, err
	}
	if err = root.Sync(); err != nil {
		return result, err
	}
	return Result{Schema: 1, Installed: true, BinarySHA256: expected, PreviousSHA256: previous, Stage3Completed: stage3Completed(expected)}, nil
}
