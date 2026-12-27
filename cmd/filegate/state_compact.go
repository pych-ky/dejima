// Offline database compaction.
package main

import (
	"errors"

	"filegate.local/filegate/internal/update"
)

// compactState compacts the stopped service's database and prints the result.
func compactState(data string, args []string) int {
	if len(args) != 0 {
		return failure("INVALID_ARGUMENT")
	}
	result, err := update.CompactState(data, nil)
	if err != nil {
		if code, ok := errors.AsType[update.Error](err); ok {
			return failure(string(code))
		}
		return failure("STATE_COMPACTION_FAILED")
	}
	return emitOffline(result)
}
