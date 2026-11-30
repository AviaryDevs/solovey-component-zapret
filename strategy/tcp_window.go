package strategy

import (
	"fmt"
	"strconv"
	"strings"
)

// validateTCPWindow accepts the parameters of the pinned wssize action.
// The installed TCP path supplies outgoing packets. Incoming capture is
// owned separately and is not implied by selecting a native action.
func (a LuaAction) validateTCPWindow() error {
	if a.Function != "wssize" || !a.valid() {
		return fmt.Errorf("%w: invalid native wssize action", ErrInvalidStrategy)
	}
	if a.Arguments == "" {
		return nil
	}
	seen := make(map[string]bool, 4)
	for arg := range strings.SplitSeq(a.Arguments, ":") {
		key, value, hasValue := strings.Cut(arg, "=")
		if !hasValue || value == "" || seen[key] {
			return fmt.Errorf("%w: malformed or repeated wssize parameter %q", ErrInvalidStrategy, key)
		}
		seen[key] = true
		switch key {
		case "wsize", "scale":
			bits := 16
			if key == "scale" {
				bits = 8
			}
			if _, err := strconv.ParseUint(value, 10, bits); err != nil {
				return fmt.Errorf("%w: wssize %s must fit the unsigned %d-bit TCP field", ErrInvalidStrategy, key, bits)
			}
		case "dir":
			if value != "out" && value != "any" {
				return fmt.Errorf("%w: wssize dir=%s requires incoming packets outside the admitted TCP path", ErrInvalidStrategy, value)
			}
		case "forced_cutoff":
			if !validNativeSelector(value, nativePayloadNames) {
				return fmt.Errorf("%w: wssize forced_cutoff requires native payload names", ErrInvalidStrategy)
			}
		default:
			return fmt.Errorf("%w: unknown native wssize parameter %q", ErrInvalidStrategy, key)
		}
	}
	return nil
}
