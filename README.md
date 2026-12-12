# dejima

This repository contains the source code for dejima, a macOS tool that inspects
files in an isolated virtual machine. Submit a file or a direct download URL
(up to 250 MiB), then review the results. You can retrieve the original file
if it passes inspection and meets the release requirements.

**For testing only.** Use harmless, synthetic files for manual checks.
Do not submit confidential information or customer data.

## Build

On a Mac with Apple silicon, use a patched Go release (1.27.5 or later)
and a C compiler for cgo. Run the following command from the repository root.

```sh
go build ./cmd/...
```

This checks that the tools compile. To run an inspection, you also need a
virtual machine image, a runner, and verification artifacts. This repository
does not include a ready-to-run virtual machine.

## Check the local service and Edge

Run service checks in a dedicated terminal in the logged-in macOS session.
For example, in Orca, use a separate terminal for this checkout. If a check
reports `RESOURCE_MONITOR_FAILED`, check that the session supports the macOS
memory pressure monitor. Keep the monitor and its saved state intact.

```sh
work=$(mktemp -d)
go run ./cmd/filegate-dev workspace --root "$work/source" sync
go run ./cmd/filegate-verify ui --root "$work/source" --out "$work/ui"
```

The `ui` suite checks the service over HTTP. To test the browser, start
Microsoft Edge and use a running service with a dedicated verification data
directory. Run `filegate --data-dir "$data" ui` in the same macOS session.
Use the tab it opens. Navigating to the loopback address alone does not
authenticate a session.

## Rebuild from a private backup

Stop dejima and its VMs before backing up `~/Library/Application Support/FileGate`
outside Git. Keep each data directory with its inputs, released files and
update history. Include the design in `project-archive/BASIC_DESIGN.md` and
the build inputs in `verification/inputs`.

Restore to an empty directory. Use the saved paths to locate the matching
files under the restored root.

- `application/dejima.command` identifies the scan workspace
  (`--vm-workspace`), monitor proof (`--vm-proof`) and data directory.
- Each data directory's `update-runtime.json` identifies the update
  workspace (`workspace`) and pins its dependencies, including Homebrew files.
- Each workspace's `experiments/vm/evidence/build.json` lists the sources
  and VM artifacts to keep with it.

Set `scan` and `update` to the absolute paths of the restored workspaces.
Use the Go version recorded in each workspace's `build.json` to reproduce
the Mac binaries in a temporary directory.

```sh
out=$(mktemp -d)
go -C "$scan" build -trimpath -buildvcs=false -o "$out/" ./cmd/filegate-vm
go -C "$update" build -trimpath -buildvcs=false -o "$out/" ./cmd/filegate-update
```

Compare the runners with their copies in each workspace's `.build` directory.
The installed `application/current/filegate` can come from a newer checkout.
Verify it against the recorded installation digest. Registrations use
absolute paths. A different Mac or OS build needs fresh verification.

## Review an interrupted first update

If the first update reports `UPDATE_STATE_UNKNOWN`, stop dejima. Keep the
original data directory, update registration and evidence intact. Before
replacing the registration, use the failed update ID to check whether
preparation failed before the networked VM started.

```sh
go run ./cmd/filegate-dev recover-preparation --data-dir "$data" --update-id "$id"
```

This only checks the evidence. Review the stop and cleanup records and the
provider's retry conditions. If the check succeeds and no additional wait
applies, repeat the command during the same boot with
`--reviewed-sha256` followed by the returned `evidence_sha256`. This preserves
the failed attempt, the original identity and at least one hour between
starts. If the check fails, keep the update blocked for investigation.

## Prepare a VM workspace

After a macOS, QEMU or linked library update, use the installed sources to
verify the same version even if the checkout has changed. A library upgrade
can redirect a symlink while leaving the previous file in place. If you see
`UPDATE_QEMU_UNAVAILABLE`, check the registered VM build and its dependencies
before retrying. A previous `UPDATE_STATE_UNKNOWN` still requires recovery
using the original update records.

Set `scan` and `update` to the installed workspace paths and `next` to an
empty directory outside the checkout. The builder runs Go with
`GOTOOLCHAIN=local`. In the build shell, select the matching compiler as well
as the Go command.

```sh
export GOROOT="$(GOTOOLCHAIN=go1.27.3 go env GOROOT)"
export PATH="$GOROOT/bin:$PATH"
go tool compile -V
go run ./cmd/filegate-dev --repo "$scan" workspace --root "$next/scan" from-build
go run ./cmd/filegate-dev --repo "$update" workspace --root "$next/update" from-build
```

`from-build` checks the sources against the saved hashes. Sync stops if the
destination already has a VM build record.

- For each `build-host` run, set `--repo` to the new workspace and
  `--baseline` to its installed counterpart. Pass the previous monitor proof
  via `--native-proof`. Only supply `--native-binary` and
  `--replacement-native-proof` together when replacing the monitor.
- Run `filegate-dev --repo "$next/update" build-update-host` with the
  existing `update-runtime.json` via `--parent-registration` and a new path
  outside the workspace via `--out`. It reads the monitor proof from the
  registration. Omit `--native-proof`. Only pass `--native-binary` and
  `--replacement-native-proof` together when replacing the monitor.
- Keep the external libraries listed in the update registration, including
  older versions. Startup and rebuilds check those files even after a
  Homebrew symlink has moved.
- Test both runtimes before switching the launcher and update registration.

To build from the checkout, run this from the repository root. It copies
the sources and `experiments/contracts/corpus-v1.*` into a fresh workspace.

```sh
work=$(mktemp -d) && go run ./cmd/filegate-dev workspace --root "$work" sync
```

`build-scan` also requires the original baseline (including
`experiments/av/observation-matrix.json`), its construction proof, the native
monitor proof and the matching FreshClam binary and build record.
