package selftest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"skills-mngr/internal/policy"
)

// absentEnv lists, comma separated, the names that must not occur anywhere in
// the data a listing returns - not as a record, not as leftover bytes inside
// one. The probe counts them.
const absentEnv = "SKILLS_MNGR_PROBE_ABSENT"

// probeResult is what one probe found.
type probeResult struct {
	Names []string   `json:"names"`
	Stale int        `json:"stale"`
	Calls int        `json:"calls"`
	Bytes []int      `json:"bytes"`             // what each call returned
	Leaks int        `json:"leaks"`             // occurrences of names that must be gone
	Recs  []probeRec `json:"records,omitempty"` // the records of the first call
}

type probeRec struct {
	Off    int    `json:"off"`
	Reclen int    `json:"reclen"`
	Type   uint8  `json:"type"`
	Name   string `json:"name"`
}

// Entries is the listing without "." and "..", which are always there.
func (p probeResult) Entries() []string {
	var out []string
	for _, n := range p.Names {
		if n != "." && n != ".." {
			out = append(out, n)
		}
	}
	return out
}

// HasDots reports whether a listing keeps the directory and its parent.
func (p probeResult) HasDots() bool {
	var dot, dotdot bool
	for _, n := range p.Names {
		dot = dot || n == "."
		dotdot = dotdot || n == ".."
	}
	return dot && dotdot
}

// ProbeListing reads a directory with one getdents(2) variant through a large
// buffer pre-filled with a byte pattern. It reports the names seen and how
// many bytes beyond the returned length differ from the pattern: the kernel
// writes whole entries into the user buffer, so anything left there after a
// rewrite is information a process could read.
func ProbeListing(kind, dir string, out io.Writer) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	const (
		bufSize = 64 * 1024
		pattern = 0xA5
	)
	// Header of struct linux_dirent64: u64 d_ino, s64 d_off, u16 d_reclen,
	// u8 d_type, then the name. The legacy layout has the name one byte
	// earlier and the type byte at the end of the record.
	reclenOff, nameOff, typeOff := 16, 19, 18
	if kind == "getdents" {
		reclenOff = 2 * int(unsafe.Sizeof(uintptr(0)))
		nameOff, typeOff = reclenOff+2, -1
	}

	// Names are looked for as the NUL-terminated string a record holds, so
	// that "beta" does not match "alphabet".
	var absent [][]byte
	for _, n := range strings.Split(os.Getenv(absentEnv), ",") {
		if n = strings.TrimSpace(n); n != "" {
			absent = append(absent, []byte(n+"\x00"))
		}
	}

	buf := make([]byte, bufSize)
	r := probeResult{Names: []string{}}
	for {
		for i := range buf {
			buf[i] = pattern
		}
		n, err := readDirents(kind, fd, buf)
		if err != nil {
			return err
		}
		r.Calls++
		r.Bytes = append(r.Bytes, n)
		if n == 0 {
			break
		}
		data := buf[:n]
		for _, b := range buf[n:] {
			if b != pattern {
				r.Stale++
			}
		}
		for _, a := range absent {
			r.Leaks += bytes.Count(data, a)
		}
		for off := 0; off+nameOff <= n; {
			reclen := int(buf[off+reclenOff]) | int(buf[off+reclenOff+1])<<8
			if reclen < nameOff+1 || off+reclen > n {
				return fmt.Errorf("目录记录损坏：off=%d reclen=%d n=%d", off, reclen, n)
			}
			name := buf[off+nameOff : off+reclen]
			end := bytes.IndexByte(name, 0)
			if end < 0 {
				return fmt.Errorf("目录记录里没有结尾的 NUL：off=%d", off)
			}
			r.Names = append(r.Names, string(name[:end]))
			if r.Calls == 1 {
				t := typeOff
				if t < 0 {
					t = reclen - 1
				}
				r.Recs = append(r.Recs, probeRec{off, reclen, buf[off+t], string(name[:end])})
			}
			off += reclen
		}
	}
	return json.NewEncoder(out).Encode(r)
}

func readDirents(kind string, fd int, buf []byte) (int, error) {
	var (
		nr    uintptr
		errno syscall.Errno
		ptr   = uintptr(unsafe.Pointer(&buf[0]))
	)
	switch kind {
	case "getdents64":
		nr, _, errno = unix.Syscall(unix.SYS_GETDENTS64, uintptr(fd), ptr, uintptr(len(buf)))
	case "getdents":
		nr, _, errno = unix.Syscall(unix.SYS_GETDENTS, uintptr(fd), ptr, uintptr(len(buf)))
	default:
		return 0, fmt.Errorf("未知的系统调用 %q", kind)
	}
	if errno != 0 {
		return 0, errno
	}
	return int(nr), nil
}

// ---------------------------------------------------------------- REPL flow

// syncBuffer is an exec output buffer the scenario reads while the child is
// still running.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// replScenario drives the real daemon process: terminal REPL on stdin and
// the socket at the same time.
func (h *harness) replScenario() {
	if len(h.cfg.Self) == 0 {
		h.skip("完整进程场景", "没有可执行的 skills-mngr")
		return
	}
	fmt.Fprintln(h.out, "\n[11] 完整进程：sudo skills-mngr daemon（终端 REPL + socket）")

	sock := filepath.Join(h.sandbox, "ipc.sock")
	policyPath := filepath.Join(h.sandbox, "policy.json")
	args := append(append([]string{}, h.cfg.Self[1:]...),
		"daemon", "--dir", h.skills, "--policy", policyPath, "--socket", "--socket-path", sock)
	cmd := exec.Command(h.cfg.Self[0], args...)
	cmd.Env = []string{
		"PATH=/usr/bin:/bin",
		"HOME=/root",
		"SUDO_UID=" + strconv.FormatUint(uint64(h.cfg.Owner.UID), 10),
		"SUDO_GID=" + strconv.FormatUint(uint64(h.cfg.Owner.GID), 10),
	}

	var stdout, stderr syncBuffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		h.check("启动 daemon", false, "%v", err)
		return
	}
	if err := cmd.Start(); err != nil {
		h.check("启动 daemon", false, "%v", err)
		return
	}
	exited := make(chan struct{})
	var exitErr error
	go func() {
		exitErr = cmd.Wait()
		close(exited)
	}()
	// Never leave a root daemon behind, whatever the checks below find.
	defer func() {
		stdin.Close()
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			cmd.Process.Kill()
			<-exited
		}
	}()

	ready := waitFor(func() bool {
		c, err := net.Dial("unix", sock)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}, 30*time.Second)
	h.check("daemon 启动并开始保护目录", ready, "30 秒内 socket 没有出现。stderr: %s", stderr.String())
	if !ready {
		return
	}

	var want []string
	for i := 0; i < bulkCount; i += 2 {
		want = append(want, fmt.Sprintf("bulk-%03d", i))
	}
	want = append(want, "delta", "gamma")
	sort.Strings(want)
	h.checkEq("daemon 按策略文件恢复之前的可见性", h.listing(), want)

	out, err := h.self("status", "--socket", sock)
	h.check("CLI 通过 daemon 的 socket 查询状态", err == nil && strings.Contains(out, "守护进程 PID"), "err=%v", err)

	fmt.Fprint(stdin, "list\n")
	ok := waitFor(func() bool {
		out := stdout.String()
		return strings.Contains(out, "[待审] alpha") && strings.Contains(out, "[拒绝] beta")
	}, 10*time.Second)
	h.check("REPL 的 list 显示条目及其状态", ok, "输出：\n%s", tail(stdout.String(), 400))

	fmt.Fprint(stdin, "allow bulk-001\n")
	ok = waitFor(func() bool { return h.contains(h.listing(), "bulk-001") }, 10*time.Second)
	h.check("REPL 的 allow 立即生效", ok, "bulk-001 不可见")

	fmt.Fprint(stdin, "deny gamma\n")
	ok = waitFor(func() bool { return !h.contains(h.listing(), "gamma") }, 10*time.Second)
	h.check("REPL 的 deny 立即生效", ok, "gamma 仍然可见")

	fmt.Fprint(stdin, "review\n")
	ok = waitFor(func() bool { return strings.Contains(stdout.String(), "［1/") }, 10*time.Second)
	h.check("REPL 的 review 列出第一个待审条目", ok && strings.Contains(stdout.String(), "名称：alpha"),
		"输出：\n%s", tail(stdout.String(), 400))
	fmt.Fprint(stdin, "y\nq\n")
	ok = waitFor(func() bool { return h.contains(h.listing(), "alpha") }, 10*time.Second)
	h.check("在 review 里允许 alpha 后它可见", ok && strings.Contains(stdout.String(), "alpha 现在对其他进程可见"),
		"输出：\n%s", tail(stdout.String(), 400))

	fmt.Fprint(stdin, "status\nlog 5\nquit\n")
	stdin.Close()
	select {
	case <-exited:
		h.check("quit 让 daemon 干净退出", exitErr == nil, "err=%v stderr=%s", exitErr, stderr.String())
	case <-time.After(30 * time.Second):
		h.check("quit 让 daemon 干净退出", false, "30 秒内没有退出")
		return
	}
	h.check("退出后 socket 被清理", !fileExists(sock), "%s 还在", sock)
	h.checkEq("退出后所有条目恢复可见", h.listing(), allScenarioNames())

	var saved struct {
		Entries map[string]struct {
			State string `json:"state"`
		} `json:"entries"`
	}
	data, err := os.ReadFile(policyPath)
	if err == nil {
		err = json.Unmarshal(data, &saved)
	}
	h.check("决定被写入策略文件", err == nil &&
		saved.Entries["bulk-001"].State == string(policy.Allowed) &&
		saved.Entries["gamma"].State == string(policy.Denied) &&
		saved.Entries["alpha"].State == string(policy.Allowed),
		"err=%v", err)
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func tail(s string, n int) string {
	if len(s) > n {
		return "…" + s[len(s)-n:]
	}
	return s
}
