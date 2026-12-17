// Package engineinput owns the list envelope and admission accounting for
// prepared Zapret engine inputs. It does not authorize or start an engine.
package engineinput

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

var ErrMemoryBudget = errors.New("installed Zapret replacement memory headroom is insufficient")
var ErrListWorkspace = errors.New("insufficient Zapret list workspace")

const (
	// The pinned nfqws2 requests Q_RCVBUF=1 MiB. Linux doubles the
	// socket buffer for accounting. This is not a bound on queued skbs.
	zapretQueueBufferReserve = 2 * (1 << 20)
)

// Headroom describes capacity and the name of its observed limit. An empty
// source means there is no applicable limit.
type Headroom struct {
	Source string
	Bytes  uint64
}

// MemoryLimits preserves hard-limit and throttling capacity independently.
type MemoryLimits struct {
	Hard     Headroom
	Throttle Headroom
}

// ReserveListWorkspace charges each decoded list against half the tightest
// observed headroom. Observe lazily and reuse the budget only within this batch.
// The authenticated caller serializes calls and supplies its own observation.
func ReserveListWorkspace(ctx context.Context, observe func(context.Context) (MemoryLimits, error)) func(bytes, lines int) error {
	var budget Headroom
	var consumed uint64
	return func(bytes, lines int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if budget.Source == "" {
			limits, err := observe(ctx)
			if err != nil {
				return err
			}
			budget = limits.Hard
			if limits.Throttle.Source != "" && (budget.Source == "" || limits.Throttle.Bytes < budget.Bytes) {
				budget = limits.Throttle
			}
			if budget.Source == "" {
				return fmt.Errorf("%w: no observed headroom", ErrListWorkspace)
			}
		}
		// Decoded text, normalized entries and compiler copies may coexist.
		// Keep the other half for the broker, engine startup and rollback.
		remaining := Headroom{Source: budget.Source, Bytes: budget.Bytes/2 - consumed}
		charge, err := admitZapretListWorkspace(remaining, bytes, lines)
		if err != nil {
			return err
		}
		consumed += charge
		return nil
	}
}

func admitZapretListWorkspace(budget Headroom, bytes, lines int) (uint64, error) {
	const copyAllowance, entryAllowance = 8, 128
	charge := ^uint64(0)
	if bytes < 0 || lines < 0 {
		return 0, errors.New("invalid selected Zapret list charge")
	}
	if uint64(bytes) <= charge/copyAllowance {
		text := copyAllowance * uint64(bytes)
		if uint64(lines) <= (charge-text)/entryAllowance {
			charge = text + entryAllowance*uint64(lines)
		}
	}
	if charge > budget.Bytes {
		return 0, fmt.Errorf("%w: %s leaves %d bytes; need %d bytes", ErrListWorkspace, budget.Source, budget.Bytes, charge)
	}
	return charge, nil
}

// AdmitReplacement charges the engine image or measured working set plus the
// selected input. It is an admission bound, not a prediction of engine RSS.
func AdmitReplacement(limits MemoryLimits, workingSet uint64, args []string, lua string, listFiles []string) error {
	// Reserve the sealed Lua memfd and a source-sized loader allowance.
	// This does not predict Lua bytecode or callback allocations.
	reserve := zapretQueueBufferReserve + 2*uint64(len(lua))
	for _, arg := range args {
		reserve += uint64(len(arg)) + 1 + strconv.IntSize/8
	}
	for _, list := range listFiles {
		// Charge the staged text, its loader copy and per-entry native
		// hash/trie nodes and allocator overhead. Not a future RSS guarantee.
		reserve += 2*uint64(len(list)) + 128*uint64(strings.Count(list, "\n"))
	}
	for i, available := range []Headroom{limits.Hard, limits.Throttle} {
		// Compare without adding the working set to a potentially full uint64.
		if available.Source == "" || workingSet <= available.Bytes && reserve <= available.Bytes-workingSet {
			continue
		}
		detail := ""
		if i == 1 {
			detail = " before throttling"
		}
		required := workingSet + min(reserve, ^uint64(0)-workingSet)
		return fmt.Errorf("%w: %s leaves %d bytes%s; need %d bytes",
			ErrMemoryBudget, available.Source, available.Bytes, detail, required)
	}
	return nil
}
