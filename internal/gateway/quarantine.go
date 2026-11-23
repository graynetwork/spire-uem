package gateway

import (
	"context"
	"encoding/json"
	"log"

	"github.com/spire-uem/spire-uem/internal/types"
)

// commandHeldByQuarantine reports whether a command must not be sent to the device now
// because the device is quarantined. Incident-response commands (types.CommandAllowedInQuarantine)
// are never held. A quarantine lookup error holds the command (fail closed); it stays QUEUED
// and the check-in claim applies the same rule later.
func (h *GatewayHub) commandHeldByQuarantine(ctx context.Context, deviceID, command string) bool {
	if types.CommandAllowedInQuarantine(command) {
		return false
	}
	q, err := h.repo.GetActiveQuarantine(ctx, deviceID)
	if err != nil {
		log.Printf("[gateway] read quarantine for device=%s failed: %v; holding command", deviceID, err)
		return true
	}
	if q != nil {
		log.Printf("[gateway] device=%s is quarantined; command held in queue until release", deviceID)
		return true
	}
	return false
}

// routedCommandHeldByQuarantine applies the same check to a command push routed from another
// instance, in case the sender ran an older build or the device was quarantined in between.
// An unparseable payload is held.
func (h *GatewayHub) routedCommandHeldByQuarantine(deviceID string, payload json.RawMessage) bool {
	var p types.CommandPushPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return true
	}
	return h.commandHeldByQuarantine(context.Background(), deviceID, p.Command)
}
