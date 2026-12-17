package engineinput

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestZapretReplacementMemoryChargesSelectedLua(t *testing.T) {
	const workingSet = 3 << 20
	args := []string{"--lua-init=@/proc/self/fd/3"}
	var lua string
	limits := MemoryLimits{Hard: Headroom{Source: "broker cgroup v2 memory.max", Bytes: workingSet + zapretQueueBufferReserve + 4096}}
	if err := AdmitReplacement(limits, workingSet, args, lua, nil); err != nil {
		t.Fatalf("command without a bundle does not fit: %v", err)
	}
	lua = strings.Repeat("x", 4096)
	if err := AdmitReplacement(limits, workingSet, args, lua, nil); !errors.Is(err, ErrMemoryBudget) {
		t.Fatalf("the selected bundle was not charged: %v", err)
	}
	limits.Hard.Bytes += 2 * uint64(len(lua))
	if err := AdmitReplacement(limits, workingSet, args, lua, nil); err != nil {
		t.Fatalf("the same command does not fit with additional headroom: %v", err)
	}
}

func TestZapretReplacementMemoryChargesSelectedListEntries(t *testing.T) {
	const workingSet = 3 << 20
	args := []string{"--hostlist=/tmp/list-0"}
	var lists []string
	limits := MemoryLimits{Hard: Headroom{
		Source: "broker cgroup v2 memory.max", Bytes: workingSet + zapretQueueBufferReserve + (128 << 10),
	}}
	if err := AdmitReplacement(limits, workingSet, args, "", lists); err != nil {
		t.Fatalf("the fixed launch command should fit: %v", err)
	}
	lists = []string{strings.Repeat("example.test\n", 1500)}
	if err := AdmitReplacement(limits, workingSet, args, "", lists); !errors.Is(err, ErrMemoryBudget) {
		t.Fatalf("native list entries did not consume current headroom: %v", err)
	}
	limits.Hard.Bytes += 256 << 10
	if err := AdmitReplacement(limits, workingSet, args, "", lists); err != nil {
		t.Fatalf("same list did not fit with more headroom: %v", err)
	}
}

func TestReplacementNamesTheTightHardOrThrottleLimit(t *testing.T) {
	const mib = 1 << 20
	const sourceHard = "broker cgroup v2 memory.max"
	const sourceHigh = "broker cgroup v2 memory.high"
	for _, test := range []struct {
		limits       MemoryLimits
		wantSource   string
		wantThrottle bool
	}{
		{MemoryLimits{Hard: Headroom{sourceHard, 48 * mib}, Throttle: Headroom{sourceHigh, 3 * mib}}, sourceHigh, true},
		{MemoryLimits{Hard: Headroom{sourceHard, 48 * mib}}, "", false},
		{MemoryLimits{Hard: Headroom{"Host MemAvailable", 4 * mib}}, "Host MemAvailable", false},
		{MemoryLimits{Hard: Headroom{sourceHard, 0}, Throttle: Headroom{sourceHigh, 0}}, sourceHard, false},
	} {
		err := AdmitReplacement(test.limits, 3*mib, []string{"--filter-l3=ipv4", "--filter-tcp=443"}, "", nil)
		if test.wantSource == "" {
			if err != nil {
				t.Fatalf("available replacement refused: %v", err)
			}
		} else if !errors.Is(err, ErrMemoryBudget) || !strings.Contains(err.Error(), test.wantSource) ||
			strings.Contains(err.Error(), "before throttling") != test.wantThrottle {
			t.Fatalf("limiting capacity: %v; want %s, throttling %t", err, test.wantSource, test.wantThrottle)
		}
	}
}

func TestReserveListWorkspaceChargesCumulativeBatches(t *testing.T) {
	const textBytes, entries = 1_110_026, 30_002
	const charge = 12_720_464
	limits := MemoryLimits{Hard: Headroom{"hard", 64 << 20}, Throttle: Headroom{"high", 2 * charge}}
	calls := 0
	reserve := ReserveListWorkspace(t.Context(), func(context.Context) (MemoryLimits, error) { calls++; return limits, nil })
	if got, err := admitZapretListWorkspace(Headroom{"high", charge}, textBytes, entries); got != charge || err != nil {
		t.Fatalf("list workspace charge = %d, refusal = %v", got, err)
	}
	if err := reserve(textBytes, entries); err != nil {
		t.Fatal(err)
	}
	if err := reserve(2, 1); !errors.Is(err, ErrListWorkspace) || !strings.Contains(err.Error(), "high leaves 0 bytes") {
		t.Fatalf("cumulative workspace: %v", err)
	}
	if calls != 1 {
		t.Fatalf("observations = %d, want 1", calls)
	}
}
