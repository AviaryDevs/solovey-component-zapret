package strategy

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPinnedEngineAppliesNativeTCPWindow(t *testing.T) {
	root, parent := os.Getenv("SOLOVEY_TEST_ENGINE_ROOT"), os.Getenv("SOLOVEY_TEST_PARENT_NETNS")
	if root == "" || parent == "" {
		t.Skip("requires the pinned engine and a disposable network namespace")
	}
	current, err := os.Readlink("/proc/self/ns/net")
	initNS, initErr := os.Readlink("/proc/1/ns/net")
	links, linkErr := net.Interfaces()
	if err != nil || initErr != nil || current == parent || current == initNS || linkErr != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("refusing to install a TCP window test queue outside a disposable loopback-only namespace")
	}

	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	const queue, mark, loop, window = 325, 0x120000, 0x40000000, 257
	port := listener.Addr().(*net.TCPAddr).Port
	text := fmt.Sprintf("--filter-tcp=%d --payload=empty --lua-desync=wssize:wsize=%d:scale=0", port, window)
	value, err := ParseNative("window-fixture", text)
	if err != nil {
		t.Fatal(err)
	}
	args, err := value.Compile(root, queue, mark, loop)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	engine := exec.CommandContext(t.Context(), filepath.Join(root, "nfqws2"), append([]string{"--debug", "--uid=65534:65534"}, args...)...)
	engine.Dir, engine.Stdout, engine.Stderr = root, &output, &output
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = engine.Process.Kill()
		_ = engine.Wait()
		if t.Failed() {
			t.Log(output.String())
		}
	})
	waitForQueueCondition(t, func() bool { _, bound := queueDrops(t, queue); return bound })
	nft := exec.CommandContext(t.Context(), "nft", "-f", "-")
	nft.Stdin = strings.NewReader(fmt.Sprintf("add table inet zapret_window_fixture\n"+
		"add chain inet zapret_window_fixture output { type filter hook output priority 0; policy accept; }\n"+
		"add rule inet zapret_window_fixture output oifname lo ip daddr 127.0.0.1 tcp dport %d meta mark 0x%x queue num %d\n", port, mark, queue))
	if output, err := nft.CombinedOutput(); err != nil {
		t.Fatalf("install isolated TCP fixture queue: %v\n%s", err, output)
	}
	t.Cleanup(func() { _ = exec.Command("nft", "delete", "table", "inet", "zapret_window_fixture").Run() })

	for _, socketMark := range []int{0, mark} {
		dial := net.Dialer{Timeout: 3 * time.Second, Control: func(_, _ string, raw syscall.RawConn) error {
			var setErr error
			if err := raw.Control(func(fd uintptr) { setErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, socketMark) }); err != nil {
				return err
			}
			return setErr
		}}
		client, err := dial.DialContext(t.Context(), "tcp4", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		if err := listener.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		peer, err := listener.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		var info *unix.TCPInfo
		var infoErr error
		raw, err := peer.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		if err := raw.Control(func(fd uintptr) {
			info, infoErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		}); err != nil || infoErr != nil {
			t.Fatalf("peer TCP_INFO: %v, %v", err, infoErr)
		}
		if info.Snd_wnd == 0 || (info.Snd_wnd == window) != (socketMark == mark) {
			t.Fatalf("peer send window for mark %#x: %d bytes", socketMark, info.Snd_wnd)
		}
		t.Logf("peer send window for mark %#x: %d bytes", socketMark, info.Snd_wnd)
	}
}
