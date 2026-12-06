package core

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"lodestarnetworks.co.uk/hyperion/internal/auth"
)

// ErrSUCIScheme reports a protection scheme or key the HSS has no key for.
var ErrSUCIScheme = errors.New("no home network key for this SUCI protection scheme")

// ResolveSUPI turns "imsi-…", "suci-…" or a bare IMSI into an IMSI,
// de-concealing a SUCI with the configured home network keys
// (TS 33.501 §6.12, Annex C).
func (c *Core) ResolveSUPI(id string) (string, error) {
	switch {
	case strings.HasPrefix(id, "imsi-"):
		return strings.TrimPrefix(id, "imsi-"), nil
	case strings.HasPrefix(id, "suci-"):
	default:
		if id != "" && strings.Trim(id, "0123456789") == "" {
			return id, nil
		}
		return "", fmt.Errorf("unsupported subscriber identity %q", id)
	}
	su, err := auth.ParseSUCI(id)
	if err != nil {
		return "", err
	}
	if su.SUPIType != 0 {
		return "", fmt.Errorf("SUCI SUPI type %d is not an IMSI", su.SUPIType)
	}
	if su.Scheme == auth.SchemeNull {
		return su.MCC + su.MNC + su.NullSchemeMSIN, nil
	}
	for _, k := range c.Cfg.FiveG.HNKeys {
		if k.ID != su.HNKeyID || k.Scheme != su.Scheme {
			continue
		}
		raw, err := hex.DecodeString(k.PrivateKey)
		if err != nil {
			return "", fmt.Errorf("home network key %d: %w", k.ID, err)
		}
		hk, err := auth.NewHomeNetworkKey(k.ID, k.Scheme, raw)
		if err != nil {
			return "", err
		}
		msin, err := hk.Deconceal(su.SchemeOutput)
		if err != nil {
			return "", err
		}
		return su.MCC + su.MNC + msin, nil
	}
	return "", fmt.Errorf("%w (scheme %d, key %d)", ErrSUCIScheme, su.Scheme, su.HNKeyID)
}
