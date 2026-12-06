package core

import (
	"context"
	"strings"

	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

// SeenIMEI records a subscriber and device pairing from any interface
// (S6a, S13, GSUP or the 5G UDM); it never fails the procedure.
func (c *Core) SeenIMEI(ctx context.Context, imsi, imei, sv, source, status string) {
	if imei == "" || imsi == "" {
		return
	}
	prev := ""
	if h, err := c.Store.IMEIHistory(ctx, imsi, "", 1); err == nil && len(h) > 0 {
		prev = h[0].IMEI
	}
	if err := c.Store.SeenIMEI(ctx, store.IMEISighting{IMSI: imsi, IMEI: imei, SV: sv, Source: source, Status: status}); err != nil {
		c.Log.Debug("IMEI history not recorded", "imsi", imsi, "err", err)
	}
	if prev != "" && len(prev) >= 14 && len(imei) >= 14 && prev[:14] != imei[:14] {
		data := map[string]any{"imei": imei, "previous": prev, "source": source}
		if t, err := c.Store.LookupTAC(ctx, imei); err == nil {
			data["device"] = strings.TrimSpace(t.Make + " " + t.Model)
		}
		iface := map[string]string{"s6a": "S6a", "s13": "S13", "gsup": "GSUP", "5g": "Nudm", "5g-eir": "N5g-eir", "gx": "Gx"}[source]
		if iface == "" {
			iface = source
		}
		if status != "" {
			data["eir"] = status
		}
		c.Emit(ctx, model.Event{Type: "device.change", IMSI: imsi, Interface: iface, Data: data})
	}
}
