// Host exchange of bounded fixture messages and progress records.
package fixturebridge

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"filegate.local/filegate/internal/hostvm"
	"filegate.local/filegate/internal/vmbridge"
	"golang.org/x/sys/unix"
)

var invalid = errors.New("UPDATE_FIXTURE_BRIDGE_INVALID")

var freshclamCheckpoints = [][2]string{
	{"apk", "started"}, {"apk", "completed"},
	{"library", "started"}, {"library", "completed"},
	{"fixture", "started"}, {"fixture", "completed"},
}

type object = map[string]any

// guestLink is the bounded exchange with one guest channel and the host process that watches it.
type guestLink struct {
	conn              net.Conn
	reader            *bufio.Reader
	output            io.Writer
	records           []object
	received, relayed int
}

// privateDirectory checks for a canonical directory that only this user can access.
func privateDirectory(path string) error {
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil || canonical != path || !filepath.IsAbs(path) {
		return invalid
	}
	_, err = hostvm.Owned(path, unix.S_IFDIR, 0700)
	return err
}

// connect waits for the owned guest socket, tightens its mode and connects.
func connect(run string, output io.Writer) (*guestLink, error) {
	channel := filepath.Join(run, "channel.sock")
	until := time.Now().Add(10 * time.Second)
	var socket unix.Stat_t
	for unix.Lstat(channel, &socket) != nil && time.Now().Before(until) {
		time.Sleep(100 * time.Millisecond)
	}
	if socket.Mode&unix.S_IFMT != unix.S_IFSOCK || socket.Uid != uint32(os.Getuid()) || socket.Nlink != 1 || os.Chmod(channel, 0600) != nil {
		return nil, invalid
	}
	conn, err := net.DialTimeout("unix", channel, 10*time.Second)
	if err != nil {
		return nil, err
	}
	return &guestLink{conn: conn, reader: bufio.NewReader(conn), output: output}, nil
}

// receive reads the next guest message before the deadline.
func (l *guestLink) receive() (object, error) {
	if l.conn.SetReadDeadline(time.Now().Add(60*time.Second)) != nil {
		return nil, invalid
	}
	body, err := line(l.reader, 2<<20)
	l.received += len(body)
	if err != nil || l.received > 4<<20 || len(l.records) >= 1024 {
		return nil, invalid
	}
	record, err := vmbridge.DecodeObject(body)
	if err == nil {
		l.records = append(l.records, record)
	}
	return record, err
}

// send writes bytes to the guest before the deadline.
func (l *guestLink) send(body []byte) error {
	if err := l.conn.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	_, err := l.conn.Write(body)
	return err
}

// relay passes a bounded observation to the host process.
func (l *guestLink) relay(value object) error {
	body, err := encoded(value)
	l.relayed += len(body)
	if err != nil || len(body) > 65536 || l.relayed > 1<<20 {
		return invalid
	}
	_, err = l.output.Write(body)
	return err
}

// relayWorkspace relays a workspace observation and reports whether it carries a stop reason.
func (l *guestLink) relayWorkspace(record object) (bool, error) {
	workspace, err := vmbridge.NormalizeWorkspace(record)
	if err != nil {
		return false, err
	}
	return workspace["reason"] != nil, l.relay(workspace)
}

// start checks guest readiness and waits for the host process to allow the input.
func (l *guestLink) start(input io.Reader) error {
	ready, err := l.receive()
	if err != nil || !vmbridge.ValidateFixturePreflight(ready) {
		return invalid
	}
	workspace, err := l.receive()
	if err != nil {
		return err
	}
	if stopped, err := l.relayWorkspace(workspace); err != nil || stopped || l.relay(object{"event": "validated_ready"}) != nil {
		return invalid
	}
	if ack, err := line(bufio.NewReader(input), 64); err != nil || string(ack) != "READY\n" {
		return invalid
	}
	return nil
}

// sendInput sends the synthetic input with a header that declares the given digest.
func (l *guestLink) sendInput(fixture, digest string, data []byte) error {
	header, err := encoded(object{"job_id": "probe-job", "attempt_id": "probe-attempt", "sha256": digest, "byte_size": len(data), "policy_digest": "stage0-synthetic-only", "fixture": fixture})
	if err != nil {
		return err
	}
	return l.send(append(header, data...))
}

// waitForWatchdog keeps the exchange open until the watchdog stops this process.
func waitForWatchdog() {
	for {
		time.Sleep(time.Minute)
	}
}

// freshclamProgress counts the ordered freshclam-adapter checkpoints.
type freshclamProgress struct {
	count   int
	elapsed int64
}

// accept checks the next checkpoint record.
func (p *freshclamProgress) accept(record object) bool {
	elapsed := hostvm.Int(record, "elapsed_ms")
	if !fields(record, "event", "fixture", "phase", "checkpoint", "sequence", "elapsed_ms") || record["fixture"] != "freshclam-adapter" || p.count >= len(freshclamCheckpoints) ||
		record["phase"] != freshclamCheckpoints[p.count][0] || record["checkpoint"] != freshclamCheckpoints[p.count][1] ||
		hostvm.Int(record, "sequence") != int64(p.count+1) || elapsed < p.elapsed || elapsed > 300000 {
		return false
	}
	p.count, p.elapsed = p.count+1, elapsed
	return true
}

// fields checks for exactly the expected message fields.
func fields(value object, names ...string) bool {
	for _, name := range names {
		if _, ok := value[name]; !ok {
			return false
		}
	}
	return len(value) == len(names)
}

// encoded encodes a newline-terminated fixture message.
func encoded(value any) ([]byte, error) {
	body, err := json.Marshal(value)
	return append(body, '\n'), err
}

// saveRecord replaces a bounded record through a synced pending file.
func saveRecord(path string, value object, limit int) error {
	body, err := encoded(value)
	if err != nil || len(body) > limit {
		return invalid
	}
	pending := path + ".pending"
	f, err := os.OpenFile(pending, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(body)
	if err = errors.Join(err, f.Sync(), f.Close()); err == nil {
		err = os.Rename(pending, path)
	}
	if err != nil {
		// A leftover pending file would block the next save.
		_ = os.Remove(pending)
		return err
	}
	return hostvm.SyncDirectory(filepath.Dir(path))
}

// saveObservation replaces the fixture's progress record in the run directory.
func saveObservation(run string, value object) error {
	return saveRecord(filepath.Join(run, "fixture-observation.json"), value, 65536)
}

// line reads a line subject to the fixture size limit.
func line(reader *bufio.Reader, limit int) ([]byte, error) {
	var result []byte
	for {
		part, err := reader.ReadSlice('\n')
		if len(result)+len(part) > limit {
			return nil, invalid
		}
		result = append(result, part...)
		if err == nil {
			return result, nil
		}
		if err != bufio.ErrBufferFull {
			return nil, invalid
		}
	}
}

// Run relays the update control fixture for the checked run directory.
func Run(run, expected string, input io.Reader, output io.Writer) error {
	if err := privateDirectory(run); err != nil {
		return err
	}
	config, body, err := hostvm.Read(filepath.Join(run, "update-bridge.json"), 65536)
	if err != nil || hostvm.HashBytes(body) != expected || config["fixture_only"] != true || config["mode"] != "first" {
		return invalid
	}
	library, request, out := hostvm.Str(config, "library_sha256"), hostvm.Map(config, "request"), hostvm.Str(config, "output_directory")
	if library == "" || request == nil {
		return invalid
	}
	if err = privateDirectory(out); err != nil {
		return err
	}
	guest, err := connect(run, output)
	if err != nil {
		return err
	}
	defer guest.conn.Close()
	receive, relay := guest.receive, guest.relay
	if err = guest.start(input); err != nil {
		return err
	}
	data := []byte(`{"filegate_control_mode":"first"}`)
	if err = guest.sendInput("freshclam-adapter", hostvm.HashBytes(data), data); err != nil {
		return err
	}
	var progress freshclamProgress
	var buildProgress []object
	issued, started := false, time.Now()
	for time.Since(started) < 300*time.Second {
		record, err := receive()
		if err != nil {
			return err
		}
		switch record["event"] {
		case "workspace":
			workspace, err := vmbridge.NormalizeWorkspace(record)
			if err != nil || relay(workspace) != nil || workspace["reason"] != nil {
				return invalid
			}
		case "freshclam_progress":
			if !progress.accept(record) {
				return invalid
			}
			record["host_elapsed_ms"] = time.Since(started).Milliseconds()
			buildProgress = append(buildProgress, record)
			if err = saveObservation(run, object{"schema": 1, "fixture": "freshclam-adapter", "build_progress": buildProgress}); err != nil {
				return err
			}
		case "freshclam_control_ready":
			if !fields(record, "event", "id", "library_sha256") || record["id"] != "429-delta" || record["library_sha256"] != library || progress.count != 5 || issued {
				return invalid
			}
			issued = true
			reply, err := encoded(object{"event": "freshclam_control_request", "id": "429-delta", "request": request})
			if err != nil {
				return err
			}
			if err = guest.send(reply); err != nil {
				return err
			}
		case "freshclam_control_final":
			report, ok := record["report"].(object)
			if !fields(record, "event", "id", "report") || record["id"] != "429-delta" || progress.count != 5 || !issued || !ok {
				return invalid
			}
			if _, err = hostvm.WriteNew(filepath.Join(out, "final.json"), report); err != nil {
				return err
			}
			waitForWatchdog()
		default:
			return invalid
		}
	}
	return invalid
}
