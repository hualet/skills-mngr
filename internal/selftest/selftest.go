// Package selftest runs the whole system against a simulated skills
// directory. It is the end-to-end test of the eBPF programs, the manager and
// both management interfaces.
package selftest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

// Identity is a uid/gid pair.
type Identity struct {
	UID uint32
	GID uint32
}

// Config controls a selftest run.
type Config struct {
	// Sandbox is created from scratch and removed afterwards.
	Sandbox string
	// Owner is the unprivileged user the observing processes run as.
	Owner Identity
	// Keep leaves the sandbox in place for inspection.
	Keep bool
	// Out receives the progress output.
	Out io.Writer
	// Self is the skills-mngr binary, started as a separate process for
	// probes and for the REPL scenario.
	Self []string
}

type harness struct {
	cfg     Config
	sandbox string
	skills  string // the watched directory
	tmp     string // for things that must stay outside the watched directory
	out     io.Writer
	via     string   // recorded on decisions this scenario makes
	absent  []string // names the next child process must not find in a listing
	passed  int
	skipped int
	failed  []string
}

// Run executes the scenario. It returns an error when any check failed.
func Run(cfg Config) error {
	h := &harness{cfg: cfg, out: cfg.Out, via: "selftest"}

	sandbox, err := filepath.Abs(cfg.Sandbox)
	if err != nil {
		return err
	}
	// The tree is wiped at the start, so insist on a name that says sandbox.
	if sandbox == string(filepath.Separator) ||
		!strings.Contains(strings.ToLower(filepath.Base(sandbox)), "sandbox") {
		return fmt.Errorf("模拟目录的名字需要包含 sandbox（现在是 %q），以免误删真实数据", filepath.Base(sandbox))
	}
	h.sandbox = sandbox
	h.skills = filepath.Join(sandbox, "skills")
	h.tmp = filepath.Join(sandbox, "tmp")

	if err := os.RemoveAll(sandbox); err != nil {
		return fmt.Errorf("清理旧的模拟目录: %w", err)
	}
	if !cfg.Keep {
		defer os.RemoveAll(sandbox)
	}
	for _, d := range []string{h.skills, h.tmp} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
		if err := os.Chown(d, int(cfg.Owner.UID), int(cfg.Owner.GID)); err != nil {
			return err
		}
	}
	fmt.Fprintf(h.out, "模拟目录：%s\n", h.skills)

	h.seed()
	h.scenario()
	h.replScenario()

	fmt.Fprintf(h.out, "\n结果：%d 项通过", h.passed)
	if h.skipped > 0 {
		fmt.Fprintf(h.out, "，%d 项跳过", h.skipped)
	}
	if len(h.failed) > 0 {
		fmt.Fprintf(h.out, "，%d 项失败\n", len(h.failed))
		return fmt.Errorf("selftest 未通过")
	}
	fmt.Fprintln(h.out)
	return nil
}

// seed creates a few plausible skills.
func (h *harness) seed() {
	write := func(rel, content string) {
		p := filepath.Join(h.skills, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			panic(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			panic(err)
		}
	}
	write("alpha/SKILL.md", "---\nname: alpha\ndescription: Alpha skill, used by the selftest.\n---\n\n# Alpha\n\nDo alpha things.\n")
	write("alpha/reference.md", "# Reference\n\nmore text\n")
	write("beta/SKILL.md", "---\nname: beta\ndescription: >-\n  A skill whose description\n  is wrapped over several lines.\n---\n\n# Beta\n")
	write("gamma/SKILL.md", "---\nname: gamma\n---\n\n# Gamma\n")
	write("notes.md", "a loose file, not a skill\n")
	if err := os.Symlink("alpha", filepath.Join(h.skills, "link-alpha")); err != nil {
		panic(err)
	}
}

// ---------------------------------------------------------------- checking

func (h *harness) check(name string, ok bool, detail string, args ...any) {
	if ok {
		h.passed++
		fmt.Fprintf(h.out, "  PASS  %s\n", name)
		return
	}
	h.failed = append(h.failed, name)
	fmt.Fprintf(h.out, "  FAIL  %s\n", name)
	fmt.Fprintf(h.out, "        "+detail+"\n", args...)
}

// checkEq compares two name lists and reports both when they differ.
func (h *harness) checkEq(name string, got, want []string) {
	h.check(name, h.equal(got, want), "得到 %v，期望 %v", got, want)
}

func (h *harness) skip(name, why string) {
	h.skipped++
	fmt.Fprintf(h.out, "  SKIP  %s（%s）\n", name, why)
}

func (h *harness) equal(a, b []string) bool {
	return strings.Join(a, "\x00") == strings.Join(b, "\x00")
}

func (h *harness) contains(list []string, name string) bool {
	for _, n := range list {
		if n == name {
			return true
		}
	}
	return false
}

// waitFor polls cond until it holds or the timeout passes.
func waitFor(cond func() bool, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return cond()
}

func sortedLines(s string) []string {
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------- children

// asOwner runs a program as the unprivileged owner: a process the filter has
// no reason to trust. With a root owner the process keeps root, which is
// still filtered - only the manager itself is exempt.
func (h *harness) asOwner(bin string, arg ...string) (stdout, stderr string, err error) {
	cmd := exec.Command(bin, arg...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "LANG=C", "HOME=/nonexistent"}
	if len(h.absent) != 0 {
		cmd.Env = append(cmd.Env, absentEnv+"="+strings.Join(h.absent, ","))
	}
	if h.cfg.Owner.UID != 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{Uid: h.cfg.Owner.UID, Gid: h.cfg.Owner.GID},
		}
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &outBuf, &errBuf
	err = cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

// self runs the skills-mngr binary with a probe subcommand, as the owner.
func (h *harness) self(arg ...string) (string, error) {
	if len(h.cfg.Self) == 0 {
		return "", errors.New("没有可执行的 skills-mngr")
	}
	stdout, stderr, err := h.asOwner(h.cfg.Self[0], append(h.cfg.Self[1:], arg...)...)
	if err != nil {
		return stdout, fmt.Errorf("%s %s: %w: %s", filepath.Base(h.cfg.Self[0]),
			strings.Join(arg, " "), err, strings.TrimSpace(stderr))
	}
	return stdout, nil
}

// tool returns the absolute path of a program the scenario depends on.
func tool(name string) (string, bool) {
	p, err := exec.LookPath(name)
	if err != nil {
		return "", false
	}
	return p, true
}

// listing is what `ls -A` shows to the owner.
func (h *harness) listing() []string {
	ls, ok := tool("ls")
	if !ok {
		return []string{"<no ls>"}
	}
	stdout, stderr, err := h.asOwner(ls, "-A", h.skills)
	if err != nil {
		return []string{"<ls failed: " + strings.TrimSpace(stderr) + ">"}
	}
	return sortedLines(stdout)
}

// pathIsGone runs path based commands against a hidden entry. Every one of
// them has to fail the way it would for a file that does not exist.
func (h *harness) pathIsGone(path string) (problem string, ok bool) {
	for _, p := range []string{"stat", "cat", "ls"} {
		bin, ok := tool(p)
		if !ok {
			continue
		}
		stdout, stderr, err := h.asOwner(bin, path)
		if err == nil {
			return fmt.Sprintf("%s %s 成功了，输出: %q", p, filepath.Base(path), strings.TrimSpace(stdout)), false
		}
		if !strings.Contains(stderr, "No such file or directory") {
			return fmt.Sprintf("%s 报的不是 ENOENT: %s", p, strings.TrimSpace(stderr)), false
		}
	}
	return "", true
}

// probe lists the watched directory with one getdents variant through a
// large pre-filled buffer, from a separate process. The names given must not
// occur anywhere in what the listing returns.
func (h *harness) probe(kind string, absent ...string) (probeResult, error) {
	h.absent = absent
	defer func() { h.absent = nil }()
	out, err := h.self("probe", kind, h.skills)
	if err != nil {
		return probeResult{}, err
	}
	var r probeResult
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		return probeResult{}, fmt.Errorf("解析探测输出: %w: %q", err, out)
	}
	sort.Strings(r.Names)
	return r, nil
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}
