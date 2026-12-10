// Package manager ties the eBPF programs to the user's decisions: it loads
// the programs, keeps the approval map in sync with the policy and reports
// access attempts.
package manager

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"skills-mngr/internal/bpf"
	"skills-mngr/internal/policy"
)

// Options configures a Manager.
type Options struct {
	// Dir is the directory whose top-level entries are filtered.
	Dir string
	// PolicyPath is the root-only file the decisions live in.
	PolicyPath string
	// OwnerUID and OwnerGID identify the user on whose behalf the manager
	// runs. The start-up self-check runs as that user.
	OwnerUID uint32
	OwnerGID uint32

	// SelfCheckCmd, when set, is executed instead of the manager's own
	// executable to verify enforcement from a separate process.
	SelfCheckCmd []string
	// LogPath is an optional JSON-lines file access attempts are appended to.
	LogPath string
	// SkipSelfCheck disables the start-up verification.
	SkipSelfCheck bool
}

// Entry is one top-level entry of the watched directory.
type Entry struct {
	Name        string       `json:"name"`
	State       policy.State `json:"state"`
	Kind        string       `json:"kind"`
	Files       int          `json:"files"`
	Size        int64        `json:"size"`
	ModTime     time.Time    `json:"mod_time"`
	Description string       `json:"description"`
	DecidedAt   *time.Time   `json:"decided_at,omitempty"`
}

// Event is one access to a hidden entry.
type Event struct {
	Time  time.Time `json:"time"`
	Pid   uint32    `json:"pid"`
	Tgid  uint32    `json:"tgid"`
	Uid   uint32    `json:"uid"`
	Comm  string    `json:"comm"`
	Op    string    `json:"op"`
	Count uint32    `json:"count,omitempty"`
	Name  string    `json:"name"`
}

// Status describes the running manager.
type Status struct {
	Pid         int              `json:"pid"`
	Dir         string           `json:"dir"`
	PolicyPath  string           `json:"policy_path"`
	Enforcing   bool             `json:"enforcing"`
	SelfChecked bool             `json:"self_checked"`
	StartedAt   time.Time        `json:"started_at"`
	Counts      map[string]int   `json:"counts"`
	Hooks       []bpf.HookStatus `json:"hooks"`
}

// Entry kinds.
const (
	kindDir     = "dir"
	kindFile    = "file"
	kindSymlink = "symlink"
)

const (
	maxKeptEvents = 500
	maxWalkFiles  = 5000 // per entry, while counting files
)

type dirIdentity struct {
	dev uint32
	ino uint64
}

type Manager struct {
	opts     Options
	log      *slog.Logger
	policy   *policy.Store
	sys      *bpf.System
	identity dirIdentity
	started  time.Time
	verified bool

	mu             sync.Mutex // serialises decisions and guards the event ring
	decidedEntries map[string]os.FileInfo
	events         []Event
	eventFile      *os.File

	stop     chan struct{}
	stopOnce sync.Once
	done     sync.WaitGroup
}

// New loads the programs and starts enforcing. On error nothing stays
// attached.
func New(opts Options, log *slog.Logger) (*Manager, error) {
	if log == nil {
		log = slog.Default()
	}

	dir, err := filepath.Abs(opts.Dir)
	if err != nil {
		return nil, err
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, fmt.Errorf("watched directory: %w", err)
	}
	id, err := statDir(dir)
	if err != nil {
		return nil, fmt.Errorf("watched directory: %w", err)
	}
	opts.Dir = dir

	pol, err := policy.Load(opts.PolicyPath, dir)
	if err != nil {
		return nil, err
	}

	m := &Manager{
		opts:           opts,
		log:            log,
		policy:         pol,
		identity:       id,
		started:        time.Now(),
		decidedEntries: make(map[string]os.FileInfo),
		events:         make([]Event, 0, maxKeptEvents),
		stop:           make(chan struct{}),
	}
	for name := range pol.Snapshot() {
		if info, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			m.decidedEntries[name] = info
		}
	}

	// Enforcement is off until the approval map is populated and verified.
	m.sys, err = bpf.Load(bpf.Config{TrustedTgid: uint32(os.Getpid()), WatchDev: id.dev, WatchIno: id.ino},
		pol.Allowed())
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			m.sys.Close()
		}
	}()

	if err := m.sys.Enable(); err != nil {
		return nil, err
	}

	if opts.LogPath != "" {
		f, err := os.OpenFile(opts.LogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("opening audit log: %w", err)
		}
		m.eventFile = f
	}

	if !opts.SkipSelfCheck {
		if err := m.selfCheck(); err != nil {
			return nil, fmt.Errorf("enforcement does not work on %s: %w", dir, err)
		}
		m.verified = true
	}

	if err := m.start(); err != nil {
		return nil, err
	}

	ok = true
	return m, nil
}

// Close stops enforcing and releases everything.
func (m *Manager) Close() error {
	m.stopOnce.Do(func() { close(m.stop) })
	m.done.Wait()

	var firstErr error
	if m.eventFile != nil {
		if err := m.eventFile.Close(); err != nil {
			firstErr = err
		}
		m.eventFile = nil
	}
	if err := m.sys.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// Dir returns the resolved watched directory.
func (m *Manager) Dir() string { return m.opts.Dir }

// ---------------------------------------------------------------- start-up

// selfCheck verifies enforcement from a separate, unprivileged process: an
// entry that was never approved must be invisible to it, while an approved
// one stays visible. It turns a silently ineffective filter (for example an
// inode number the kernel reports differently) into a start-up error.
func (m *Manager) selfCheck() error {
	hidden := ".skills-mngr-probe-hidden-" + randomSuffix()
	visible := ".skills-mngr-probe-visible-" + randomSuffix()
	dir := m.opts.Dir

	for _, name := range []string{hidden, visible} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			return fmt.Errorf("cannot create a probe entry: %w", err)
		}
	}
	defer func() {
		for _, name := range []string{hidden, visible} {
			os.RemoveAll(filepath.Join(dir, name))
		}
	}()

	if err := m.sys.Approve(visible); err != nil {
		return fmt.Errorf("approving probe: %w", err)
	}
	defer m.sys.Revoke(visible)

	// The probe runs as a plain process of the owner: not trusted, and
	// without root's credentials.
	args := []string{"selfcheck", "--dir", dir, "--hidden", hidden, "--visible", visible}
	name := m.selfCheckBinary()
	if len(m.opts.SelfCheckCmd) > 0 {
		name = m.opts.SelfCheckCmd[0]
		args = append(m.opts.SelfCheckCmd[1:], args...)
	}
	cmd := exec.Command(name, args...)
	if m.opts.OwnerUID != 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{Uid: m.opts.OwnerUID, Gid: m.opts.OwnerGID},
		}
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("probe process failed: %v\n%s", err, bytes.TrimSpace(out))
	}
	return nil
}

func (m *Manager) selfCheckBinary() string {
	if exe, err := os.Executable(); err == nil {
		return exe
	}
	return "/proc/self/exe"
}

// RunSelfCheck is the body of the probe process started by selfCheck. It runs
// as a different process than the manager and is therefore subject to the
// filter.
func RunSelfCheck(dir, hidden, visible string) error {
	problems := runSelfCheck(dir, hidden, visible)
	if len(problems) == 0 {
		return nil
	}
	return errors.New("unexpected visibility probe results:\n  " + strings.Join(problems, "\n  "))
}

func runSelfCheck(dir, hidden, visible string) []string {
	var problems []string

	// A listing, the way every directory scanner does it.
	seen := map[string]bool{}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return []string{fmt.Sprintf("reading %s: %v", dir, err)}
	}
	for _, e := range ents {
		seen[e.Name()] = true
	}
	if seen[hidden] {
		problems = append(problems, fmt.Sprintf("the listing contains %q", hidden))
	}
	if !seen[visible] {
		problems = append(problems, fmt.Sprintf("approved entry %q is missing from the listing", visible))
	}

	// The same listing through an open dirfd.
	if f, err := os.Open(dir); err != nil {
		problems = append(problems, fmt.Sprintf("open(%s) returned %v", dir, err))
	} else {
		names, err := f.ReadDir(-1)
		if err != nil {
			problems = append(problems, fmt.Sprintf("listing %s: %v", dir, err))
		}
		for _, e := range names {
			if e.Name() == hidden {
				problems = append(problems, fmt.Sprintf("the listing through a dirfd contains %q", hidden))
			}
		}
		f.Close()
	}

	// Require ordinary access to behave like a missing file. O_PATH can
	// return a handle, but metadata access through it must still fail.
	hiddenPath := filepath.Join(dir, hidden)
	hiddenCalls := []struct {
		what string
		call func(string) error
	}{
		{"lstat", func(p string) error { _, err := os.Lstat(p); return err }},
		{"stat", func(p string) error { _, err := os.Stat(p); return err }},
		{"open", func(p string) error {
			f, err := os.Open(p)
			if err == nil {
				f.Close()
			}
			return err
		}},
		{"fstat after open(O_PATH)", func(p string) error {
			fd, err := unix.Open(p, unix.O_PATH|unix.O_CLOEXEC, 0)
			if err != nil {
				return err
			}
			defer unix.Close(fd)
			var st unix.Stat_t
			return unix.Fstat(fd, &st)
		}},
		{"openat", func(p string) error {
			dirfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				return err
			}
			defer unix.Close(dirfd)
			fd, err := unix.Openat(dirfd, filepath.Base(p), unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if err == nil {
				unix.Close(fd)
			}
			return err
		}},
		{"statfs", func(p string) error {
			var st unix.Statfs_t
			return unix.Statfs(p, &st)
		}},
		{"listxattr", func(p string) error {
			buf := make([]byte, 256)
			_, err := unix.Listxattr(p, buf)
			return err
		}},
	}
	for _, c := range hiddenCalls {
		if err := c.call(hiddenPath); !errors.Is(err, fs.ErrNotExist) {
			problems = append(problems, fmt.Sprintf("%s(%s) returned %v, want ENOENT", c.what, hiddenPath, err))
		}
	}

	visiblePath := filepath.Join(dir, visible)
	if f, err := os.Open(visiblePath); err != nil {
		problems = append(problems, fmt.Sprintf("open(%s) returned %v, want success", visiblePath, err))
	} else {
		f.Close()
	}
	return problems
}

func randomSuffix() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}
