//go:build linux && !minimal

package nftables

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestZapretQueueInventoryRequiresOnePacketConsumer(t *testing.T) {
	const port uint32 = 4000002751
	const bound = " 27 4000002751 0 2 65531 0 0 36 1\n"
	const other = " 91 90 0 2 65531 0 0 0 1\n"
	if got, err := zapretQueuePort(other+bound, 27); err != nil || got != port {
		t.Fatalf("queue port=%d: %v", got, err)
	}
	for _, bad := range []string{other, bound + bound, "27 0 0 2 1024 0 0 0 1", "27 1 0 1 0 0 0 0 1", "27 1"} {
		if _, err := zapretQueuePort(bad, 27); err == nil {
			t.Fatalf("accepted invalid queue inventory %q", bad)
		}
	}
	const socket = "0000000000000000 12 4000002751 00000000 0 0 0 2 0 235678\n"
	const samePortWrongProtocol = "0000000000000000 0 4000002751 00000000 0 0 0 2 0 235677\n"
	if got, err := zapretQueueSocketInode(samePortWrongProtocol+socket, port); err != nil || got != 235678 {
		t.Fatalf("queue socket inode=%d: %v", got, err)
	}
	for _, bad := range []string{samePortWrongProtocol, socket + socket, "000 12 4000002751 00 0 0 0 0 0 0"} {
		if _, err := zapretQueueSocketInode(bad, port); err == nil {
			t.Fatalf("accepted invalid netlink inventory %q", bad)
		}
	}
}

func TestZapretEngineLivenessRetriesOnlyInterruptedPoll(t *testing.T) {
	type pollResult struct {
		count  int
		events int16
		err    error
	}
	interrupt := pollResult{count: -1, events: unix.POLLIN, err: unix.EINTR}
	for _, tc := range []struct {
		name  string
		polls []pollResult
		want  string
		cause error
	}{
		{"alive after interruption", []pollResult{interrupt, interrupt, {}}, "", nil},
		{"exit after interruption", []pollResult{interrupt, {count: 1, events: unix.POLLIN}}, "engine exited", nil},
		{"already reaped", []pollResult{{count: 1, events: unix.POLLIN | unix.POLLHUP}}, "engine exited", nil},
		{"retry limit", []pollResult{interrupt, interrupt, interrupt}, "poll Zapret engine pidfd", unix.EINTR},
		{"syscall error", []pollResult{{count: -1, err: unix.EINVAL}}, "poll Zapret engine pidfd", unix.EINVAL},
		{"invalid descriptor event", []pollResult{{count: 1, events: unix.POLLNVAL}}, "invalid Zapret engine pidfd observation", nil},
		{"inconsistent event count", []pollResult{{count: 0, events: unix.POLLIN}}, "invalid Zapret engine pidfd observation", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const fd = 127
			calls := 0
			err := checkZapretEngineLiveness(fd, func(fds []unix.PollFd, timeout int) (int, error) {
				if timeout != 0 || len(fds) != 1 || fds[0] != (unix.PollFd{Fd: fd, Events: unix.POLLIN}) {
					t.Fatalf("changed poll target, events or timeout: %+v timeout=%d", fds, timeout)
				}
				if calls >= len(tc.polls) {
					t.Fatal("unexpected poll retry")
				}
				result := tc.polls[calls]
				calls++
				fds[0].Revents = result.events
				return result.count, result.err
			})
			if calls != len(tc.polls) {
				t.Fatalf("poll calls=%d want %d", calls, len(tc.polls))
			}
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) || tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Fatalf("poll error=%v want %q (cause %v)", err, tc.want, tc.cause)
			}
		})
	}
}

func TestZapretQueueRecheckDiagnosesLossWithoutRetry(t *testing.T) {
	const queue, port, inode = 27, 4000002751, 235678
	for _, tc := range []struct {
		name      string
		inventory string
		inode     uint64
		want      string
	}{
		{"same binding despite traffic", "27 4000002751 12 2 65531 1 0 82995 1\n", inode, ""},
		{"port changed", "27 4000002752 0 2 65531 0 0 0 1\n", inode + 1, "queue netlink port changed"},
		{"inode changed", "27 4000002751 0 2 65531 0 0 0 1\n", inode + 1, "queue socket inode changed"},
		{"queue absent", "91 90 0 2 65531 0 0 0 1\n", 0, "reobserve Zapret queue binding: queue for Zapret is not bound"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			err := recheckZapretQueueBinding(queue, port, inode, func(got uint16) (uint32, uint64, error) {
				if got != queue {
					t.Fatalf("observed queue %d, want %d", got, queue)
				}
				calls++
				observedPort, err := zapretQueuePort(tc.inventory, got)
				return observedPort, tc.inode, err
			})
			if calls != 1 {
				t.Fatalf("queue observation calls=%d want 1", calls)
			}
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("queue recheck error=%v want %q", err, tc.want)
			}
		})
	}
}
