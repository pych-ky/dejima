// dejima queues private copies of AI downloads for asynchronous inspection.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"filegate.local/filegate/internal/broker"
	_ "github.com/mattn/go-sqlite3"
	"golang.org/x/sys/unix"
)

type trial struct {
	dir string
	db  *sql.DB
}

type entry struct {
	ID, Ext, Hash, Job, State, Detail string
	Size, Created, Finished           int64
	Probe, LegacyProbe                bool
	Inspection                        observation
	Delivery, Output                  string
	storedStamp, refreshedStamp       string
}

type observation struct {
	Process, Result string
	Scope           broker.ScanScope
	Eligible        bool
	ReleaseReason   string                  `json:",omitempty"`
	AttemptID       string                  `json:",omitempty"`
	EngineResult    string                  `json:",omitempty"`
	Versions        *broker.ScanVersions    `json:",omitempty"`
	Diagnostics     *broker.ScanDiagnostics `json:",omitempty"`
	StopFailure     string                  `json:",omitempty"`
	Retry           *broker.ScanRetry       `json:",omitempty"`
}

// These temporary denials can be rechecked by the broker's normal release authorization.
func (o observation) canRequestRelease() bool {
	return o.Eligible || o.ReleaseReason == "QUOTA_EXCEEDED" || o.ReleaseReason == "UPDATE_CLOCK_UNCERTAIN"
}

var keyPattern = regexp.MustCompile("^[0-9a-f]{32}$")
var suffix = regexp.MustCompile("^[a-z0-9]{1,12}$")

// main keeps local paths and database errors out of terminal and launchd logs.
func main() {
	unix.Umask(0077)
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "dejima_failed")
		os.Exit(1)
	}
}

// run separates the offline recorder and viewer from the collector.
func run(args []string) error {
	var limit unix.Rlimit
	if unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}) != nil || unix.Getrlimit(unix.RLIMIT_CORE, &limit) != nil || limit.Cur != 0 || limit.Max != 0 {
		return errors.New("core dump policy failed")
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(base, "FileGate", "trial")
	for _, p := range []string{dir, filepath.Join(dir, "pending")} {
		if err = os.MkdirAll(p, 0700); err != nil {
			return err
		}
		info, e := os.Lstat(p)
		if e != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
			return errors.New("unsafe trial folder")
		}
	}
	path := filepath.Join(dir, "history.db")
	for _, name := range []string{path, path + "-journal", path + "-wal", path + "-shm"} {
		info, err := os.Lstat(name)
		if !os.IsNotExist(err) && (err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0) {
			return errors.New("unsafe history file")
		}
	}
	dsn := (&url.URL{Scheme: "file", Path: path}).String()
	db, err := sql.Open("sqlite3", dsn+"?_busy_timeout=5000&_synchronous=FULL&_foreign_keys=on")
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err = db.Exec(`CREATE TABLE IF NOT EXISTS downloads(
 id TEXT PRIMARY KEY, ext TEXT NOT NULL, bytes INTEGER NOT NULL, digest TEXT NOT NULL,
 created INTEGER NOT NULL, job TEXT NOT NULL DEFAULT '', state TEXT NOT NULL,
 detail TEXT NOT NULL DEFAULT '', finished INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE IF NOT EXISTS probes(id TEXT PRIMARY KEY REFERENCES downloads(id) ON DELETE CASCADE, suite INTEGER NOT NULL DEFAULT 1);
 CREATE TABLE IF NOT EXISTS observations(id TEXT PRIMARY KEY REFERENCES downloads(id) ON DELETE CASCADE, data BLOB NOT NULL);
 CREATE TABLE IF NOT EXISTS deliveries(id TEXT PRIMARY KEY REFERENCES downloads(id) ON DELETE CASCADE,
 status TEXT NOT NULL, output TEXT NOT NULL DEFAULT '', stamp TEXT NOT NULL DEFAULT '')`); err != nil {
		return err
	}
	var hasSuite bool
	if err = db.QueryRow("SELECT EXISTS(SELECT 1 FROM pragma_table_info('probes') WHERE name='suite')").Scan(&hasSuite); err != nil {
		return err
	}
	if !hasSuite {
		// Concurrent recorders may open the old database together.
		if _, err = db.Exec("ALTER TABLE probes ADD COLUMN suite INTEGER NOT NULL DEFAULT 1"); err != nil {
			if _, check := db.Exec("SELECT suite FROM probes LIMIT 0"); check != nil {
				return err
			}
		}
	}
	t := trial{dir, db}
	switch {
	case len(args) == 1 && args[0] == "record":
		return t.record("other", os.Stdin, false)
	case len(args) == 2 && args[0] == "record":
		return t.record(args[1], os.Stdin, false)
	case (len(args) == 3 || len(args) == 4 && args[3] == "--deliver") && args[0] == "collect" && filepath.IsAbs(args[1]) && filepath.IsAbs(args[2]):
		return t.collect(args[1], args[2], len(args) == 4)
	case len(args) == 1 && args[0] == "history":
		return t.history(os.Stdout)
	case len(args) == 1 && args[0] == "weekly":
		return t.weekly(os.Stdout)
	default:
		fmt.Fprintln(os.Stderr, "usage: dejima record [EXT] < FILE | dejima history | dejima weekly")
		return errors.New("usage")
	}
}

// record snapshots src before the caller can replace or remove the downloaded file.
func (t trial) record(ext string, src *os.File, probe bool) error {
	info, err := src.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("regular file required")
	}
	ext = strings.ToLower(strings.TrimPrefix(ext, "."))
	if !suffix.MatchString(ext) {
		ext = "other"
	}
	var key [16]byte
	if _, err = rand.Read(key[:]); err != nil {
		return err
	}
	e := entry{ID: hex.EncodeToString(key[:]), Ext: ext, Size: info.Size(), Created: time.Now().Unix(), State: "QUEUED"}
	// Serialize space reservations for pending copies without holding a database write lock during I/O.
	pending := filepath.Join(t.dir, "pending")
	if e.Size > broker.MaxParallelBytes {
		e.Detail = "LIMIT_EXCEEDED"
	} else {
		dir, err := os.Open(pending)
		if err != nil {
			return err
		}
		defer dir.Close()
		if err = unix.Flock(int(dir.Fd()), unix.LOCK_EX); err != nil {
			return err
		}
		var room bool
		if err = t.db.QueryRow(`SELECT count(*)<1000 AND coalesce(sum(bytes),0)+?<=?
 FROM downloads WHERE finished=0 AND job=''`, e.Size, 20*broker.MaxInputBytes).Scan(&room); err != nil {
			return err
		}
		var stats unix.Statfs_t
		switch {
		case !room:
			e.Detail = "QUEUE_FULL"
		case unix.Fstatfs(int(dir.Fd()), &stats) != nil:
			e.Detail = "RESOURCE_MONITOR_FAILED"
		case uint64(stats.Bavail)*uint64(stats.Bsize) < uint64(e.Size+broker.SafetyMargin):
			e.Detail = "QUOTA_EXCEEDED"
		}
	}
	queued := false
	var out *os.File
	if e.Detail == "" {
		path := filepath.Join(pending, e.ID)
		out, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			e.Detail = "COPY_FAILED"
		} else {
			// Discard the copy if writing or queue admission fails.
			defer func() {
				if !queued {
					os.Remove(path)
				}
			}()
		}
	}
	// Fingerprint even an unadmitted file, without buffering it or treating a prefix as a scan.
	h := sha256.New()
	var dst io.Writer = h
	if out != nil {
		dst = io.MultiWriter(out, h)
	}
	n, copyErr := io.Copy(dst, io.NewSectionReader(src, 0, e.Size))
	if out != nil {
		copyErr = errors.Join(copyErr, out.Sync(), out.Close())
	}
	after, statErr := src.Stat()
	if copyErr != nil || statErr != nil || n != e.Size || after.Size() != n || !after.ModTime().Equal(info.ModTime()) {
		e.Detail = "COPY_FAILED"
	} else {
		e.Hash = hex.EncodeToString(h.Sum(nil))
	}
	if e.Detail != "" {
		e.State, e.Finished = "SKIPPED", time.Now().Unix()
		e.Inspection.Process = "not_started"
	}
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`INSERT INTO downloads(id,ext,bytes,digest,created,state,detail,finished)
 VALUES(?,?,?,?,?,?,?,?)`, e.ID, e.Ext, e.Size, e.Hash, e.Created, e.State, e.Detail, e.Finished); err != nil {
		return err
	}
	if e.Finished != 0 {
		if err = writeObservation(tx, e); err != nil {
			return err
		}
	}
	if probe {
		if _, err = tx.Exec("INSERT INTO probes(id,suite) VALUES(?,?)", e.ID, probeSuite); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	queued = e.State == "QUEUED"
	if !probe {
		fmt.Printf("%s %s %s %s\n", e.ID, e.State, e.Detail, e.Hash)
	}
	return nil
}

// entries lets the collector release the database before any service calls.
// verifySince restricts output file checks to entries created at or after the timestamp (0 verifies all).
func (t trial) entries(pending bool, verifySince int64) ([]entry, error) {
	query := `SELECT id,ext,bytes,digest,created,job,state,detail,finished,suite IS NOT NULL,coalesce(suite=1,0),observations.data,
 coalesce(status,''),coalesce(output,''),coalesce(stamp,'')
 FROM downloads LEFT JOIN probes USING(id) LEFT JOIN observations USING(id) LEFT JOIN deliveries USING(id)`
	if pending {
		query += " WHERE finished=0"
	}
	rows, err := t.db.Query(query + " ORDER BY created, downloads.rowid")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var results []entry
	for rows.Next() {
		var e entry
		var data []byte
		if err = rows.Scan(&e.ID, &e.Ext, &e.Size, &e.Hash, &e.Created, &e.Job, &e.State, &e.Detail, &e.Finished, &e.Probe, &e.LegacyProbe, &data, &e.Delivery, &e.Output, &e.storedStamp); err != nil {
			return nil, err
		}
		if data != nil && json.Unmarshal(data, &e.Inspection) != nil {
			return nil, errors.New("invalid observation")
		}
		if !keyPattern.MatchString(e.ID) {
			return nil, errors.New("invalid key")
		}
		results = append(results, e)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	// Release the database reader before hashing files whose metadata changed.
	for i := range results {
		e := &results[i]
		if e.Output == "" {
			continue
		}
		if verifySince > 0 && e.Created < verifySince {
			continue
		}
		var stamp string
		if e.Delivery == "READY" && !e.Probe && e.State == "PASS" && e.Inspection.canRequestRelease() && e.storedStamp != "" {
			stamp = t.verifyOutput(*e, e.Output, e.storedStamp)
		}
		if stamp == "" {
			e.Delivery, e.Output = "CHANGED", ""
		} else if stamp != e.storedStamp {
			e.refreshedStamp = stamp
		}
	}
	return results, nil
}
