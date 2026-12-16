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
	Probe                             bool
	Inspection                        observation
	Delivery, Output                  string
	storedStamp, refreshedStamp       string
}

type observation struct {
	Process, Result string
	Scope           broker.ScanScope
	Eligible        bool
	ReleaseReason   string `json:",omitempty"`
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
 CREATE TABLE IF NOT EXISTS probes(id TEXT PRIMARY KEY REFERENCES downloads(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS observations(id TEXT PRIMARY KEY REFERENCES downloads(id) ON DELETE CASCADE, data BLOB NOT NULL);
 CREATE TABLE IF NOT EXISTS deliveries(id TEXT PRIMARY KEY REFERENCES downloads(id) ON DELETE CASCADE,
 status TEXT NOT NULL, output TEXT NOT NULL DEFAULT '', stamp TEXT NOT NULL DEFAULT '')`); err != nil {
		return err
	}
	t := trial{dir, db}
	switch {
	case len(args) == 2 && args[0] == "record":
		return t.record(args[1], os.Stdin, false)
	case (len(args) == 3 || len(args) == 4 && args[3] == "--deliver") && args[0] == "collect" && filepath.IsAbs(args[1]) && filepath.IsAbs(args[2]):
		return t.collect(args[1], args[2], len(args) == 4)
	case len(args) == 1 && args[0] == "history":
		return t.history(os.Stdout)
	case len(args) == 1 && args[0] == "weekly":
		return t.weekly(os.Stdout)
	default:
		fmt.Fprintln(os.Stderr, "usage: dejima record EXT < FILE | dejima history | dejima weekly")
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
	queued := false
	if e.Size > broker.MaxInputBytes {
		e.State, e.Detail, e.Finished = "SKIPPED", "LIMIT_EXCEEDED", e.Created
	} else {
		path := filepath.Join(t.dir, "pending", e.ID)
		out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		// Discard the copy if writing or queue admission fails.
		defer func() {
			if !queued {
				os.Remove(path)
			}
		}()
		h := sha256.New()
		n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(src, e.Size+1))
		if err == nil {
			err = out.Sync()
		}
		closeErr := out.Close()
		after, statErr := src.Stat()
		if err != nil || closeErr != nil || statErr != nil || n != e.Size || after.Size() != n || !after.ModTime().Equal(info.ModTime()) {
			return errors.New("incomplete copy")
		}
		e.Hash = hex.EncodeToString(h.Sum(nil))
	}
	// A single admission statement bounds the backlog even during concurrent downloads.
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO downloads(id,ext,bytes,digest,created,state,detail,finished)
 SELECT ?,?,?,?,?,?,?,? WHERE ?!=0 OR (SELECT count(*)<1000 AND coalesce(sum(bytes),0)+?<=?
 FROM downloads WHERE finished=0 AND job='')`,
		e.ID, e.Ext, e.Size, e.Hash, e.Created, e.State, e.Detail, e.Finished, e.Finished, e.Size, 20*broker.MaxInputBytes)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		if _, err = tx.Exec(`INSERT INTO downloads(id,ext,bytes,digest,created,state,detail,finished) VALUES(?,?,?,?,?,'SKIPPED','QUEUE_FULL',?)`, e.ID, e.Ext, e.Size, e.Hash, e.Created, e.Created); err != nil {
			return err
		}
		e.State, e.Detail = "SKIPPED", "QUEUE_FULL"
	}
	if probe {
		if _, err = tx.Exec("INSERT INTO probes(id) VALUES(?)", e.ID); err != nil {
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
func (t trial) entries(pending bool) ([]entry, error) {
	query := `SELECT id,ext,bytes,digest,created,job,state,detail,finished,id IN (SELECT id FROM probes),observations.data,
 coalesce(status,''),coalesce(output,''),coalesce(stamp,'')
 FROM downloads LEFT JOIN observations USING(id) LEFT JOIN deliveries USING(id)`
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
		if err = rows.Scan(&e.ID, &e.Ext, &e.Size, &e.Hash, &e.Created, &e.Job, &e.State, &e.Detail, &e.Finished, &e.Probe, &data, &e.Delivery, &e.Output, &e.storedStamp); err != nil {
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
