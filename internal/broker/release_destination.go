// Release destination registration and path identity checks.
package broker

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const releaseStagingName = ".filegate-staging"

// configureReleaseDestinations registers configured release destinations for the broker.
func (b *Broker) configureReleaseDestinations() error {
	configured := b.config.ReleaseDestinations
	if len(configured) == 0 {
		home, err := os.UserHomeDir()
		if err != nil {
			return failure("INVALID_CONFIGURATION", 400)
		}
		configured = map[string]string{"default": filepath.Join(home, "Downloads", "FileGate")}
	}
	for id, path := range configured {
		if !identifier(id) || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
			return failure("INVALID_CONFIGURATION", 400)
		}
		old, err := b.readReleaseDestination(context.Background(), id)
		if err == nil {
			if old.Path != path {
				return failure("DESTINATION_CONFIGURATION_CHANGED", 409)
			}
			continue
		}
		if e, ok := errors.AsType[*Error](err); !ok || e.Code != "DESTINATION_NOT_FOUND" {
			return err
		}
		d := releaseDestinationRecord{ID: id, Path: path}
		if _, err = b.db.Exec("INSERT INTO release_destinations(id,data) VALUES(?,?)", id, encode(d)); err != nil {
			return storageError()
		}
	}
	return nil
}

// readReleaseDestination loads one stored destination registration.
func (b *Broker) readReleaseDestination(ctx context.Context, id string) (releaseDestinationRecord, error) {
	var d releaseDestinationRecord
	var data []byte
	err := b.db.QueryRowContext(ctx, "SELECT data FROM release_destinations WHERE id=?", id).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return d, failure("DESTINATION_NOT_FOUND", 404)
	}
	if err != nil || json.Unmarshal(data, &d) != nil || d.ID != id || !filepath.IsAbs(d.Path) || filepath.Clean(d.Path) != d.Path {
		return d, storageError()
	}
	return d, nil
}

// ReleaseDestinations lists the current destination registrations.
func (b *Broker) ReleaseDestinations(ctx context.Context) ([]ReleaseDestination, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, failure("SERVICE_STOPPING", 503)
	}
	rows, err := b.db.QueryContext(ctx, "SELECT data FROM release_destinations ORDER BY id")
	if err != nil {
		return nil, storageError()
	}
	defer rows.Close()
	result := []ReleaseDestination{}
	for rows.Next() {
		var body []byte
		var d releaseDestinationRecord
		if rows.Scan(&body) != nil || json.Unmarshal(body, &d) != nil {
			return nil, storageError()
		}
		result = append(result, ReleaseDestination{ID: d.ID, Enabled: !d.Disabled, RegistrationSHA256: hashBytes(body)})
	}
	if rows.Err() != nil {
		return nil, storageError()
	}
	return result, nil
}

// DisableReleaseDestination disables a destination while retaining its recorded identity.
func (b *Broker) DisableReleaseDestination(ctx context.Context, id string) (ReleaseDestination, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return ReleaseDestination{}, failure("SERVICE_STOPPING", 503)
	}
	d, err := b.readReleaseDestination(ctx, id)
	if err != nil {
		return ReleaseDestination{}, err
	}
	ids, err := b.releaseIDs(ctx)
	if err != nil {
		return ReleaseDestination{}, err
	}
	d.Disabled = true
	// Disable the destination and request an abort of its open releases together.
	if err = b.inTx(ctx, func(tx *sql.Tx) error {
		for _, releaseID := range ids {
			r, err := readRelease(ctx, tx, releaseID)
			if err != nil {
				return err
			}
			if r.Receipt.DestinationID != id {
				continue
			}
			requestReleaseAbort(&r)
			if err = writeRelease(ctx, tx, r); err != nil {
				return err
			}
		}
		return execAll(ctx, tx, statement{"UPDATE release_destinations SET data=? WHERE id=?", []any{encode(d), id}})
	}); err != nil {
		return ReleaseDestination{}, err
	}
	for _, releaseID := range ids {
		r, err := readRelease(ctx, b.db, releaseID)
		if err != nil {
			return ReleaseDestination{}, err
		}
		if r.Receipt.DestinationID != id || r.terminal() {
			continue
		}
		if b.releaseActive != nil && b.releaseActive.id == releaseID {
			b.releaseActive.cancel()
		} else if err = b.reconcileReleaseLocked(ctx, &r); err != nil {
			return ReleaseDestination{}, err
		}
	}
	return ReleaseDestination{ID: id, Enabled: false}, nil
}

// RebindReleaseDestination explicitly accepts a new device number without changing any saved release binding.
func (b *Broker) RebindReleaseDestination(ctx context.Context, id, path, expected string) (ReleaseDestination, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return ReleaseDestination{}, failure("SERVICE_STOPPING", 503)
	}
	if !identifier(id) || !validDigest(expected) {
		return ReleaseDestination{}, failure("INVALID_ARGUMENT", 400)
	}
	if b.releaseActive != nil {
		return ReleaseDestination{}, failure("RESOURCE_BUSY", 409)
	}
	var d releaseDestinationRecord
	// Replace the registration only while no release is unsettled and only the device number differs.
	if err := b.inTx(ctx, func(tx *sql.Tx) error {
		if err := b.admission(tx, 0); err != nil {
			return err
		}
		var pending int
		if tx.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM releases WHERE finalized_at=0 OR state NOT IN ('COMMITTED','ABORTED','PUBLISHED_UNVERIFIED'))"+
			"+(SELECT count(*) FROM release_reservations)+(SELECT count(*) FROM release_publication_attempts WHERE state='INTENT')").Scan(&pending) != nil {
			return storageError()
		}
		if pending != 0 {
			return failure("RESOURCE_BUSY", 409)
		}
		var body []byte
		if err := tx.QueryRowContext(ctx, "SELECT data FROM release_destinations WHERE id=?", id).Scan(&body); errors.Is(err, sql.ErrNoRows) {
			return failure("DESTINATION_NOT_FOUND", 404)
		} else if err != nil {
			return storageError()
		}
		if strictJSON(body, &d) != nil || d.ID != id || d.Identity == nil || d.Staging == nil {
			return failure("RECOVERY_REQUIRED", 409)
		}
		if hashBytes(body) != expected {
			return failure("DESTINATION_REGISTRATION_CHANGED", 409)
		}
		if path != d.Path {
			return failure("DESTINATION_CONFIGURATION_CHANGED", 409)
		}
		if d.Disabled {
			return failure("DESTINATION_DISABLED", 409)
		}
		root, err := openReleaseDirectory(path)
		if err != nil {
			return err
		}
		defer root.Close()
		identity, err := releaseDirectoryIdentity(root)
		if err != nil || identity.Inode != d.Identity.Inode || identity.Birth != d.Identity.Birth {
			return failure("DESTINATION_IDENTITY_CHANGED", 409)
		}
		staging, stage, err := openReleaseStaging(root)
		if err != nil {
			return err
		}
		defer staging.Close()
		var st unix.Stat_t
		if unix.Fstat(int(staging.Fd()), &st) != nil || st.Mode&0777 != 0700 ||
			stage.Device != identity.Device || stage.Inode != d.Staging.Inode || stage.Birth != d.Staging.Birth {
			return failure("DESTINATION_IDENTITY_CHANGED", 409)
		}
		if names, err := staging.Readdirnames(1); len(names) != 0 || !errors.Is(err, io.EOF) {
			return failure("DESTINATION_STAGING_NOT_EMPTY", 409)
		}
		if root.Sync() != nil || staging.Sync() != nil {
			return failure("RECOVERY_REQUIRED", 409)
		}
		d.Identity, d.Staging = &identity, &stage
		return execAll(ctx, tx, statement{"UPDATE release_destinations SET data=? WHERE id=?", []any{encode(d), id}})
	}); err != nil {
		return ReleaseDestination{}, err
	}
	return ReleaseDestination{ID: id, Enabled: true, RegistrationSHA256: hashBytes(encode(d))}, nil
}

// 各path要素をfdから辿り、出力先へ到達する途中のsymlinkも追従しない。
func openReleaseDirectory(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, failure("DESTINATION_UNAVAILABLE", 409)
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, failure("DESTINATION_UNAVAILABLE", 409)
	}
	for part := range strings.SplitSeq(strings.TrimPrefix(path, "/"), "/") {
		if part == "" {
			continue
		}
		next, e := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if e != nil {
			return nil, failure("DESTINATION_UNAVAILABLE", 409)
		}
		fd = next
	}
	f := os.NewFile(uintptr(fd), "release-directory")
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 || !releaseFilesystemSupported(fd) {
		f.Close()
		return nil, failure("DESTINATION_UNSUPPORTED", 409)
	}
	return f, nil
}

// releaseDirectoryIdentity derives the persistent identity from an opened directory.
func releaseDirectoryIdentity(f *os.File) (releaseIdentity, error) {
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return releaseIdentity{}, failure("RECOVERY_REQUIRED", 409)
	}
	return releaseStatIdentity(st), nil
}

// openReleaseStaging opens the private staging directory inside a destination.
func openReleaseStaging(root *os.File) (*os.File, releaseIdentity, error) {
	fd, err := unix.Openat(int(root.Fd()), releaseStagingName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, releaseIdentity{}, failure("RECOVERY_REQUIRED", 409)
	}
	staging := os.NewFile(uintptr(fd), "release-staging")
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0077 != 0 {
		staging.Close()
		return nil, releaseIdentity{}, failure("DESTINATION_IDENTITY_CHANGED", 409)
	}
	return staging, releaseStatIdentity(st), nil
}

// openReleaseDirectories opens and checks the destination and staging directories.
func openReleaseDirectories(d releaseDestinationRecord) (*os.File, *os.File, error) {
	root, err := openReleaseDirectory(d.Path)
	if err != nil {
		return nil, nil, err
	}
	identity, err := releaseDirectoryIdentity(root)
	if err != nil || d.Identity == nil || identity != *d.Identity {
		root.Close()
		return nil, nil, failure("DESTINATION_IDENTITY_CHANGED", 409)
	}
	staging, stage, err := openReleaseStaging(root)
	if err != nil {
		root.Close()
		return nil, nil, err
	}
	if d.Staging == nil || stage != *d.Staging || stage.Device != identity.Device {
		staging.Close()
		root.Close()
		return nil, nil, failure("DESTINATION_IDENTITY_CHANGED", 409)
	}
	return root, staging, nil
}

// releaseIDs lists eligible release identifiers in lexical order.
func (b *Broker) releaseIDs(ctx context.Context) ([]string, error) {
	return b.queryIDs(ctx, "SELECT id FROM releases WHERE finalized_at=0 ORDER BY id")
}
