// Offline database compaction and optional scan snapshot conversion.
package main

import (
	"encoding/json"
	"errors"
	"os"

	"filegate.local/filegate/internal/broker"
	"filegate.local/filegate/internal/update"
)

// compactState enables snapshot deduplication only on request.
func compactState(data string, args []string) int {
	var deduplicate update.SnapshotDeduplicator
	if len(args) == 1 && args[0] == "--deduplicate-snapshots" {
		deduplicate = broker.DeduplicateScanReleases
	} else if len(args) != 0 {
		return failure("INVALID_ARGUMENT")
	}
	result, err := update.CompactState(data, deduplicate)
	if err != nil {
		if code, ok := errors.AsType[update.Error](err); ok {
			return failure(string(code))
		}
		return failure("STATE_COMPACTION_FAILED")
	}
	if json.NewEncoder(os.Stdout).Encode(result) != nil {
		return failure("OUTPUT_FAILED")
	}
	return 0
}
