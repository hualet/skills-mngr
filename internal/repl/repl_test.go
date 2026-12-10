package repl

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"skills-mngr/internal/manager"
	"skills-mngr/internal/policy"
)

type fakeBackend struct {
	entries []manager.Entry
	events  []manager.Event
	allowed [][]string
	denied  [][]string
	failOn  string
}

func (f *fakeBackend) List() ([]manager.Entry, error) { return f.entries, nil }

func (f *fakeBackend) Allow(names []string, via string) error {
	if f.failOn == "allow" {
		return errors.New("目录里没有这些条目: nope")
	}
	f.allowed = append(f.allowed, names)
	return nil
}

func (f *fakeBackend) Deny(names []string, via string) error {
	f.denied = append(f.denied, names)
	return nil
}

func (f *fakeBackend) Log(n int) []manager.Event { return f.events }

func (f *fakeBackend) Status() (manager.Status, error) {
	return manager.Status{Pid: 4242, Dir: "/home/u/.agents/skills", StartedAt: time.Unix(0, 0).UTC(),
		Counts: map[string]int{"allowed": 1, "denied": 1, "pending": 1}}, nil
}

func sample() *fakeBackend {
	return &fakeBackend{
		entries: []manager.Entry{
			{Name: "pdf", State: policy.Allowed, Kind: "dir", Files: 2},
			{Name: "secret", State: policy.Pending, Kind: "dir", Files: 1},
			{Name: "old", State: policy.Denied, Kind: "file"},
		},
		events: []manager.Event{{Time: time.Unix(0, 0).UTC(), Comm: "cat", Tgid: 99, Uid: 1000, Op: "open", Name: "secret"}},
	}
}

func run(t *testing.T, input string, f *fakeBackend) (string, bool) {
	t.Helper()
	var out bytes.Buffer
	// A pipe, not a terminal: no prompts and no banner.
	quit := New(f, strings.NewReader(input), &out).Serve()
	return out.String(), quit
}

func TestQuitStopsTheManager(t *testing.T) {
	out, quit := run(t, "quit\nlist\n", sample())
	if !quit {
		t.Error("Serve returned false after quit")
	}
	if strings.Contains(out, "pdf") {
		t.Errorf("a command after quit was executed:\n%s", out)
	}
}

func TestEndOfInputKeepsManagerRunning(t *testing.T) {
	_, quit := run(t, "status\n", sample())
	if quit {
		t.Error("end of input must not stop the manager")
	}
}

func TestCommands(t *testing.T) {
	f := sample()
	out, _ := run(t, "list\npending\nallow secret extra\ndeny old\nlog\nstatus\n", f)

	// list: pending first, then denied, then allowed, with fixed-width tags.
	wantOrder := []string{"[待审] secret", "[拒绝] old", "[可见] pdf"}
	at := 0
	for _, want := range wantOrder {
		i := strings.Index(out[at:], want)
		if i < 0 {
			t.Errorf("list output lacks %q in the expected order:\n%s", want, out)
			break
		}
		at += i
	}
	if !strings.Contains(out, "共 3 项") {
		t.Errorf("list output lacks the summary:\n%s", out)
	}

	// pending lists only what needs a decision.
	out2, _ := run(t, "pending\n", sample())
	if strings.Contains(out2, "[可见]") || strings.Contains(out2, "[拒绝]") || !strings.Contains(out2, "[待审] secret") {
		t.Errorf("pending listed decided entries:\n%s", out2)
	}

	if len(f.allowed) != 1 || strings.Join(f.allowed[0], ",") != "secret,extra" {
		t.Errorf("allow calls = %v", f.allowed)
	}
	if strings.Contains(out, "已允许：secret，extra") == false {
		t.Errorf("allow was not confirmed:\n%s", out)
	}
	if len(f.denied) != 1 || f.denied[0][0] != "old" {
		t.Errorf("deny calls = %v", f.denied)
	}

	if !strings.Contains(out, "cat(99)") || !strings.Contains(out, "secret") {
		t.Errorf("log output lacks the event:\n%s", out)
	}
	if !strings.Contains(out, "守护进程 PID：4242") || !strings.Contains(out, "/home/u/.agents/skills") {
		t.Errorf("status output incomplete:\n%s", out)
	}
}

func TestReviewIsDrivenFromTheSameInput(t *testing.T) {
	f := sample()
	out, _ := run(t, "review\ny\n", f)

	if !strings.Contains(out, "名称：secret") || !strings.Contains(out, "secret 现在对其他进程可见") {
		t.Errorf("review did not run over stdin:\n%s", out)
	}
	if len(f.allowed) != 1 || f.allowed[0][0] != "secret" {
		t.Errorf("allow calls = %v", f.allowed)
	}
}

func TestErrorsAreReported(t *testing.T) {
	f := sample()
	f.failOn = "allow"
	out, _ := run(t, "allow nope\n", f)
	if !strings.Contains(out, "错误：目录里没有这些条目: nope") {
		t.Errorf("the manager's error was not shown:\n%s", out)
	}

	out, _ = run(t, "allow\nfrobnicate\n# comment\n\n", f)
	if !strings.Contains(out, "用法：allow") || !strings.Contains(out, `未知命令 "frobnicate"`) {
		t.Errorf("usage and unknown-command messages missing:\n%s", out)
	}
}

func TestHelpListsCommands(t *testing.T) {
	out, _ := run(t, "help\n", sample())
	for _, want := range []string{"list", "pending", "allow", "deny", "review", "log", "status", "quit"} {
		if !strings.Contains(out, want) {
			t.Errorf("help lacks %q:\n%s", want, out)
		}
	}
}
