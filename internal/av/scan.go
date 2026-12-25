// Run the guest scanner against verified manifest entries.
package av

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"filegate.local/filegate/internal/inspect"
	"golang.org/x/sys/unix"
)

const work = "/job/adapter-tmp/filegate-av"

func environment() bool {
	if runtime.GOOS != "linux" || runtime.GOARCH != "arm64" || os.Geteuid() != 65534 || os.Getegid() != 65534 {
		return false
	}
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 1 || interfaces[0].Name != "lo" || interfaces[0].Flags&net.FlagLoopback == 0 {
		return false
	}
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return false
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, 16385))
	return err == nil && len(body) <= 16384 && strings.Contains(string(body), "NoNewPrivs:\t1\n") && strings.Contains(string(body), "CapEff:\t0000000000000000\n")
}

func inputs(format inspect.Result) ([]ObjectResult, []string, error) {
	if len(format.Manifest) == 0 || len(format.Manifest) > 10001 || format.RequiredAVInputCount < 1 || format.RequiredAVInputCount > 10001 {
		return nil, nil, invalid
	}
	objects := []ObjectResult{}
	paths := []string{}
	ids, names := map[string]bool{}, map[string]bool{}
	var extracted int64
	for index, object := range format.Manifest {
		if !objectID.MatchString(object.ID) || ids[object.ID] {
			return nil, nil, invalid
		}
		ids[object.ID] = true
		if !object.AVRequired {
			if index == 0 || object.Kind != "verified_empty_directory" || object.AVExclusionReason != "VERIFIED_EMPTY_DIRECTORY" || object.ByteSize != 0 || object.Path != "" || object.SHA256 != "" {
				return nil, nil, invalid
			}
			continue
		}
		if !validDigest(object.SHA256) || object.ByteSize < 0 || object.ByteSize > inspect.AVInputLimit || object.AVExclusionReason != "" {
			return nil, nil, invalid
		}
		path := "/job/input/object"
		if index == 0 {
			if object.ParentID != "" || object.Path != "" {
				return nil, nil, invalid
			}
		} else {
			if !storedName.MatchString(object.Path) || names[object.Path] || !inspect.ValidMemberSize(object.ByteSize, object.Format, format.StructureChecksComplete) {
				return nil, nil, invalid
			}
			names[object.Path] = true
			extracted += object.ByteSize
			path = "/job/extract/" + object.Path
		}
		objects = append(objects, ObjectResult{ObjectID: object.ID, SHA256: object.SHA256, ByteSize: object.ByteSize, Status: "pending", ReasonCode: "INCOMPLETE_REQUIRED_CHECKS"})
		paths = append(paths, path)
	}
	if len(objects) != format.RequiredAVInputCount || extracted > inspect.TotalLimit {
		return nil, nil, invalid
	}
	return objects, paths, nil
}

// Distinguish changed input bytes from a scanner failure.
func verificationReason(err error) string {
	if errors.Is(err, hashMismatch) {
		return "INPUT_HASH_MISMATCH"
	}
	return "SCANNER_ERROR"
}

// Run does not adopt definitions or authorize PASS; those are host decisions.
func Run(ctx context.Context, format inspect.Result) Result {
	pending := NotStarted("INCOMPLETE_REQUIRED_CHECKS")
	profile, binding, err := loadProfile()
	if err != nil {
		return pending
	}
	objects, paths, err := inputs(format)
	if err != nil {
		return pending
	}
	result := Result{SchemaVersion: 1, ProfileID: ProfileID, ProcessStatus: "failed", AVResult: "inconclusive", Binding: binding, RequiredInputCount: len(objects), Objects: objects, ReasonCodes: []string{}, ConfirmedDetections: []Detection{}}
	// Preserve a deadline failure even when the scanner has no exit code.
	beforeStart := func(err error) Result {
		if errors.Is(err, context.DeadlineExceeded) {
			result.ProcessStatus = "timed_out"
		}
		finalize(&result)
		return result
	}
	if !environment() || ctx.Err() != nil || verifyRuntime(ctx, profile, binding) != nil {
		return beforeStart(ctx.Err())
	}
	verified := make([]string, 0, len(paths))
	for index, object := range objects {
		if err := hashFile(ctx, paths[index], object.ByteSize, object.SHA256, false); err != nil {
			// Keep failed members in the report, never in the scanner's input list.
			objects[index].verificationFailure = verificationReason(err)
			if errors.Is(err, hashMismatch) {
				markError(&objects[index], "INPUT_HASH_MISMATCH")
			}
			if index == 0 || ctx.Err() != nil {
				return beforeStart(ctx.Err())
			}
			continue
		}
		verified = append(verified, paths[index])
	}
	if os.Mkdir(work, 0700) != nil {
		return beforeStart(ctx.Err())
	}
	defer func() { os.Remove(work + "/inputs.list"); os.Remove(work) }()
	list, err := os.OpenFile(work+"/inputs.list", os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return beforeStart(ctx.Err())
	}
	_, writeErr := io.WriteString(list, strings.Join(verified, "\n")+"\n")
	syncErr, closeErr := list.Sync(), list.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return beforeStart(ctx.Err())
	}
	// The VM's five-minute clock starts before the worker. Leave time to recheck inputs and send a partial report.
	limit := 4 * time.Minute
	if deadline, ok := ctx.Deadline(); ok {
		limit = min(limit, time.Until(deadline)-time.Minute)
	}
	execution, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	stdout, stderr := newCapture(StdoutLimit, cancel), newCapture(StderrLimit, cancel)
	command := exec.CommandContext(execution, scanner, arguments(profile, work)...)
	command.Dir = work
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "LANG=C", "HOME=" + work, "TMPDIR=" + work, "TMP=" + work, "TEMP=" + work}
	command.Stdout, command.Stderr = stdout, stderr
	command.WaitDelay = 2 * time.Second
	if err := command.Start(); err != nil {
		return beforeStart(err)
	}
	waitErr := command.Wait()
	exit := command.ProcessState.ExitCode()
	result.ExitCode = &exit
	if errors.Is(execution.Err(), context.DeadlineExceeded) {
		result.ProcessStatus = "timed_out"
	} else if (waitErr == nil && exit == 0) || (exit == 1 && !stdout.overflow && !stderr.overflow && ctx.Err() == nil) {
		result.ProcessStatus = "completed"
	}
	result.BindingVerified = verifyRuntime(ctx, profile, binding) == nil
	if result.BindingVerified {
		result.DefinitionVersions = definitionVersions(profile)
	}
	for index, object := range result.Objects {
		if object.verificationFailure != "" {
			continue
		}
		err := hashFile(ctx, paths[index], object.ByteSize, object.SHA256, false)
		result.Objects[index].InputVerified = err == nil
		if err != nil {
			result.Objects[index].verificationFailure = verificationReason(err)
		}
	}
	normalize(&result, paths, stdout, stderr)
	return result
}
