# Dejima

Dejima contains the source code for FileGate, a macOS tool that inspects
files in an isolated virtual machine. Submit a file or a direct download URL
(up to 250 MiB), then review the results. You can retrieve the original file
if it passes inspection and meets the release requirements.

**For testing only.** Use harmless, synthetic files that contain no confidential
information. Do not submit customer data.

## Build

On a Mac with Apple silicon, install Go 1.27.3 or later and a C compiler
for cgo. Run the following command from the repository root.

```sh
go build ./cmd/...
```

This checks that the tools compile. To run an inspection, you also need a
virtual machine image, a runner, and verification artifacts. This repository
does not include a ready-to-run virtual machine.
