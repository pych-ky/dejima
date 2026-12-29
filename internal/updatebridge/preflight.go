// Verification of the update guest's mount and device configuration.
package updatebridge

import "filegate.local/filegate/internal/vmbridge"

// preflight checks the guest's readiness report.
func preflight(ready object) bool {
	blocks, ok := ready["blocks"].(object)
	if !ok {
		return false
	}
	vda, ok := blocks["vda"].(object)
	if !ok {
		return false
	}
	vdb, ok := blocks["vdb"].(object)
	if !ok {
		return false
	}
	return ready["event"] == "ready" && vda["read_only"] == "1" && vdb["read_only"] == "1" && same(blocks["vdc"], object{"sectors": "8388608", "read_only": "0"}) && same(ready["net_devices"], []string{"/sys/class/net/eth0", "/sys/class/net/lo"}) && ready["loopback_up"] == true && vmbridge.ValidateMounts(ready["mountinfo"])
}
