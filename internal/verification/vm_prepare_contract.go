// Verify the VM preparation contract with local fixtures.
package verification

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"filegate.local/filegate/internal/hostvm"
)

// The proof CLI exposes guard results without changing the product entry point.
const vmPrepareProofMain = `package main
import (
 "context"
 "fmt"
 "os"
 "path/filepath"
 "filegate.local/filegate/internal/hostvm"
 "golang.org/x/sys/unix"
)
func main() {
 unix.Umask(0077)
 if len(os.Args)!=3 || os.Args[1]!="--run-directory" { os.Exit(2) }
 executable,err:=os.Executable()
 if err!=nil { os.Exit(2) }
 executable,err=filepath.EvalSymlinks(executable)
 if err!=nil { os.Exit(2) }
 root:=filepath.Dir(filepath.Dir(executable))
 runtime,err:=hostvm.New(root)
 if err==nil { _,err=runtime.PrepareFixture(context.Background(),os.Args[2],"transfer") }
 if err==nil { fmt.Fprintln(os.Stderr,"UNEXPECTED_ALLOCATION");os.Exit(2) }
 code:=err.Error()
 if os.IsNotExist(err) {
  if _,missing:=os.Lstat(filepath.Join(root,"experiments/vm/evidence/build.json"));os.IsNotExist(missing) {
   code="PREPARATION_BUILD_RECEIPT_REQUIRED"
  }
 }
 switch code {
 case "PREPARATION_BUILD_RECEIPT_REQUIRED","PREPARATION_DIRECTORY_SCOPE_INVALID","PREPARATION_DIRECTORY_NOT_EMPTY","OWNED_PATH_INVALID":
  fmt.Fprintln(os.Stderr,code)
 default:
  fmt.Fprintln(os.Stderr,"PREPARATION_UNEXPECTED_FAILURE")
 }
 os.Exit(1)
}
`

// vmProofName generates a random name for a verification artifact.
func vmProofName(prefix string) string {
	path, err := hostvm.RandomPath(prefix)
	Must(err)
	return path
}

// runVMPrepareContract verifies preparation against the fixture runtime contract.
func runVMPrepareContract(h *Harness) {
	workspace := filepath.Join(h.Out, "prepare-workspace")
	Must(os.MkdirAll(filepath.Join(workspace, ".build"), 0700))
	binary := filepath.Join(workspace, ".build/filegate-vm")
	entry := filepath.Join(h.Out, "prepare-main.go")
	Write(entry, []byte(vmPrepareProofMain))
	overlay := filepath.Join(h.Out, "prepare-overlay.json")
	WriteJSON(overlay, Object{"Replace": Object{filepath.Join(h.Root, "cmd/filegate-vm/main.go"): entry}})
	h.goBuild(h.Root, binary, "./cmd/filegate-vm", "prepare-build.log", "prepare_proof_cli_build", 3*time.Minute, "-overlay", overlay)
	h.Record["prepare_cli_sha256"] = FileDigest(binary)
	h.Record["evidence_kind"] = "real_Go_prepare_CLI_guards_before_allocation_only"
	h.Record["allocation_executed"], h.Record["vm_started"] = false, false
	created := []string{}
	// Create an isolated preparation directory.
	directory := func(prefix string) string {
		path := vmProofName(prefix)
		Must(os.Mkdir(path, 0700))
		created = append(created, path)
		return path
	}
	// Write a preparation fixture file.
	file := func(path string, body []byte) {
		Write(path, body)
		created = append(created, path)
	}
	valid := directory("filegate-vm-")
	wrongMode := directory("filegate-vm-")
	Must(os.Chmod(wrongMode, 0755))
	container := directory("filegate-prepare-container-")
	link := vmProofName("filegate-vm-")
	Must(os.Symlink(valid, link))
	created = append(created, link)
	wrongParent := filepath.Join(container, filepath.Base(vmProofName("filegate-vm-")))
	Must(os.Mkdir(wrongParent, 0700))
	created = append(created, wrongParent)
	wrongPrefix := directory("filegate-prepare-other-")
	existingRaw := directory("filegate-vm-")
	raw := filepath.Join(existingRaw, "work.raw")
	file(raw, []byte("synthetic existing raw refusal fixture\n"))
	rawSHA := FileDigest(raw)
	nonempty := directory("filegate-vm-")
	file(filepath.Join(nonempty, "marker"), []byte("synthetic\n"))
	ordinary := vmProofName("filegate-vm-")
	file(ordinary, []byte("synthetic\n"))
	missing := vmProofName("filegate-vm-")
	h.Record["owned_fixture_paths"] = created
	rows := []Object{}
	for _, test := range []struct{ name, path, failure string }{
		{"owned_empty_0700", valid, "PREPARATION_BUILD_RECEIPT_REQUIRED"},
		{"tmp_parent_alias", filepath.Join("/tmp", filepath.Base(valid)), "PREPARATION_DIRECTORY_SCOPE_INVALID"},
		{"mode_0755", wrongMode, "OWNED_PATH_INVALID"},
		{"symlink", link, "PREPARATION_DIRECTORY_SCOPE_INVALID"},
		{"wrong_parent", wrongParent, "PREPARATION_DIRECTORY_SCOPE_INVALID"},
		{"wrong_prefix", wrongPrefix, "PREPARATION_DIRECTORY_SCOPE_INVALID"},
		{"existing_raw", existingRaw, "PREPARATION_DIRECTORY_NOT_EMPTY"},
		{"nonempty", nonempty, "PREPARATION_DIRECTORY_NOT_EMPTY"},
		{"regular_file", ordinary, "OWNED_PATH_INVALID"},
		{"missing", missing, "PREPARATION_DIRECTORY_SCOPE_INVALID"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		command := exec.CommandContext(ctx, binary, "--run-directory", test.path)
		command.Env = append(os.Environ(), "PATH=")
		var stdout, stderr bytes.Buffer
		command.Stdout, command.Stderr = &stdout, &stderr
		_ = command.Run()
		cancel()
		code := command.ProcessState.ExitCode()
		row := Object{"id": test.name, "argv": command.Args, "environment_override": Object{"PATH": ""}, "expected_exit": 1, "expected_stderr": test.failure + "\n", "exit_code": code, "stdout": stdout.String(), "stderr": stderr.String()}
		rows = append(rows, row)
		h.Record["cases"] = rows
		WriteJSON(filepath.Join(h.Out, "prepare-cases.json"), rows)
		h.Check(test.name, code == 1 && stdout.Len() == 0 && stderr.String() == test.failure+"\n", row)
	}
	h.Check("valid_directory_remains_empty", len(entryNames(valid)) == 0)
	h.Check("existing_raw_remains_unchanged", FileDigest(raw) == rawSHA)
	h.Record["unproven"] = []string{"different-owner refusal", "allocation and prepared.json publication", "directory replacement during allocation", "actual QEMU/HVF or guest execution"}
	for _, c := range slices.Backward(created) {
		Must(os.Remove(c))
	}
	h.Record["owned_fixture_paths_removed"] = true
}

// init registers the VM preparation contract suite.
func init() { Register("prepare-contract", runVMPrepareContract) }
