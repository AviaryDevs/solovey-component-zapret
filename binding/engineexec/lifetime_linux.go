//go:build linux

package engineexec

import (
	"bytes"
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	EngineUID      = 65534
	zapretStopMode = "--internal-stop-zapret-engine"
	zapretGuardEnv = "SOLOVEY_NFQ_BROKER_GUARD_FD"
)

var ErrLifetime = errors.New("installed nfqws2 requires the matching Solovey engine package with broker lifetime support")

// HasLifetimeABI checks the already digest-verified executable. The real
// handshake is still required: an ELF note alone cannot authorize admission.
func HasLifetimeABI(image []byte) bool {
	f, err := elf.NewFile(bytes.NewReader(image))
	if err != nil {
		return false
	}
	defer f.Close()
	section := f.Section(".note.solovey.lifetime")
	if section == nil || section.Type != elf.SHT_NOTE || section.Size != 24 {
		return false
	}
	note, err := section.Data()
	return err == nil && len(note) == 24 && f.ByteOrder.Uint32(note[0:4]) == 8 &&
		f.ByteOrder.Uint32(note[4:8]) == 4 && f.ByteOrder.Uint32(note[8:12]) == 1 &&
		string(note[12:20]) == "Solovey\x00" && f.ByteOrder.Uint32(note[20:24]) == 1
}

// RunStop is the broker's one-shot child mode. The broker invokes
// it with the engine's credentials and a single inherited pidfd.
func RunStop(args []string) (bool, error) {
	if len(args) != 1 || args[0] != zapretStopMode {
		return false, nil
	}
	if os.Getuid() != EngineUID || os.Geteuid() != EngineUID || os.Getegid() != EngineUID {
		return true, errors.New("unexpected Zapret engine stop credentials")
	}
	err := unix.PidfdSendSignal(3, unix.SIGKILL, nil, 0)
	if errors.Is(err, unix.ESRCH) {
		return true, nil
	}
	return true, err
}

// Process is the lifetime handle of an admitted installed engine.
type Process struct {
	process *os.Process
	pidfd   *os.File
	done    chan struct{}
	waitErr error // published by closing done
}

// Start stages the compiled inputs and starts nfqws2 at the caller's admitted
// engine root. The caller still verifies the executable digest, peer and queue.
func Start(ctx context.Context, engineRoot string, command Inputs, trace io.Writer) (*Process, error) {
	cmd := exec.Command(engineRoot+"/nfqws2", command.Args...)
	cmd.Dir = engineRoot
	cmd.Env = []string{"LANG=C", "LC_ALL=C"}
	if command.Lua != "" {
		bundle, err := openZapretLuaBundle(command.Lua)
		if err != nil {
			return nil, err
		}
		defer bundle.Close()
		cmd.ExtraFiles = []*os.File{bundle}
	}
	if trace != nil {
		cmd.Stdout = trace
		cmd.WaitDelay = 250 * time.Millisecond
	}
	cleanup, err := stageZapretLists(command)
	if err != nil {
		return nil, err
	}
	return launchZapretEngineProcess(ctx, cmd, cleanup)
}

func (e *Process) PID() int { return e.process.Pid }

func (e *Process) HasPIDFD() bool { return e.pidfd != nil }

func (e *Process) Done() <-chan struct{} { return e.done }

// WaitErr returns the final process error after the engine has exited.
func (e *Process) WaitErr() error {
	<-e.done
	return e.waitErr
}

func launchZapretEngineProcess(ctx context.Context, cmd *exec.Cmd, retireLists func() error) (*Process, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, errors.Join(err, retireLists())
	}
	parent := os.NewFile(uintptr(fds[0]), "zapret-guard-parent")
	child := os.NewFile(uintptr(fds[1]), "zapret-guard-child")
	watch, err := net.FileConn(parent)
	_ = parent.Close()
	if err != nil {
		return nil, errors.Join(err, child.Close(), retireLists())
	}
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(err, watch.Close(), child.Close(), retireLists())
	}
	// Only the engine inherits its socket endpoint. The broker's endpoint
	// is close-on-exec; an unexpected broker exit closes it in the kernel.
	cmd.Env = append(cmd.Env, zapretGuardEnv+"="+strconv.Itoa(3+len(cmd.ExtraFiles)))
	cmd.ExtraFiles = append(cmd.ExtraFiles, child)
	pidfd := -1
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential:  &syscall.Credential{Uid: EngineUID, Gid: EngineUID},
		AmbientCaps: []uintptr{unix.CAP_NET_ADMIN, unix.CAP_NET_RAW},
		PidFD:       &pidfd,
	}
	err = cmd.Start()
	_ = child.Close()
	if err != nil {
		return nil, errors.Join(err, watch.Close(), retireLists())
	}
	engine := &Process{process: cmd.Process, done: make(chan struct{})}
	if pidfd >= 0 {
		engine.pidfd = os.NewFile(uintptr(pidfd), "nfqws2")
	}
	go func() {
		engine.waitErr = cmd.Wait()
		_ = watch.Close()
		if err := retireLists(); err != nil {
			fmt.Fprintln(os.Stderr, "installed Zapret list retirement:", err)
		}
		close(engine.done)
	}()
	deadline := time.Now().Add(time.Second)
	if stop, ok := ctx.Deadline(); ok && stop.Before(deadline) {
		deadline = stop
	}
	err = watch.SetReadDeadline(deadline)
	var ack [1]byte
	if err == nil {
		_, err = io.ReadFull(watch, ack[:])
	}
	if err != nil || ack[0] != 'R' || ctx.Err() != nil {
		return nil, errors.Join(errors.New("installed nfqws2 did not confirm the broker lifetime guard"), err, ctx.Err(), watch.Close(), engine.Stop())
	}
	return engine, nil
}

func (e *Process) Stop() error {
	if e.pidfd != nil {
		defer e.pidfd.Close()
	}
	select {
	case <-e.done:
		return nil
	default:
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// A broker without CAP_KILL uses the engine's own UID and the pidfd.
	if err := e.process.Kill(); errors.Is(err, unix.EPERM) && e.pidfd != nil {
		stop := exec.Command("/proc/self/exe", zapretStopMode)
		stop.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: EngineUID, Gid: EngineUID}}
		stop.ExtraFiles = []*os.File{e.pidfd}
		if err := stop.Start(); err != nil {
			return fmt.Errorf("start Zapret engine retirement: %w", err)
		}
		finished := make(chan error, 1)
		go func() { finished <- stop.Wait() }()
		select {
		case err := <-finished:
			if err != nil {
				return fmt.Errorf("signal the Zapret engine via pidfd: %w", err)
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	} else if err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	select {
	case <-e.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
