package ui

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"skills-mngr/internal/bpf"
	"skills-mngr/internal/manager"
	"skills-mngr/internal/policy"
)

func TestDisplayWidth(t *testing.T) {
	cases := map[string]int{"": 0, "abc": 3, "可见": 4, "[待审]": 6, "a中b": 4, "日本語": 6, "é": 1}
	for in, want := range cases {
		if got := DisplayWidth(in); got != want {
			t.Errorf("DisplayWidth(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestPad(t *testing.T) {
	if got := Pad("可见", 8); got != "可见    " {
		t.Errorf("Pad = %q, want four trailing spaces", got)
	}
	if got := Pad("toolongvalue", 4); got != "toolongvalue " {
		t.Errorf("Pad = %q, want one separating space when too long", got)
	}
}

// The state column only lines up if every tag is as wide as the others.
func TestTagsHaveEqualWidth(t *testing.T) {
	widths := map[policy.State]int{
		policy.Allowed: DisplayWidth(Tag(policy.Allowed)),
		policy.Denied:  DisplayWidth(Tag(policy.Denied)),
		policy.Pending: DisplayWidth(Tag(policy.Pending)),
	}
	if widths[policy.Allowed] != widths[policy.Denied] || widths[policy.Allowed] != widths[policy.Pending] {
		t.Errorf("tags have different widths: %v", widths)
	}
}

func TestEntriesAreGroupedWithPendingFirst(t *testing.T) {
	entries := []manager.Entry{
		{Name: "z-allowed", State: policy.Allowed, Kind: "dir"},
		{Name: "a-allowed", State: policy.Allowed, Kind: "file", Size: 10},
		{Name: "m-pending", State: policy.Pending, Kind: "symlink"},
		{Name: "b-denied", State: policy.Denied, Kind: "dir", Files: 7, Size: 1536},
	}
	var out bytes.Buffer
	PrintEntries(&out, entries)

	want := []string{"[待审] m-pending", "[拒绝] b-denied", "[可见] a-allowed", "[可见] z-allowed"}
	at := 0
	for _, w := range want {
		i := strings.Index(out.String()[at:], w)
		if i < 0 {
			t.Fatalf("output lacks %q:\n%s", w, out.String())
		}
		at += i
	}
	for _, want := range []string{"共 4 项", "待审 1", "拒绝 1", "可见 2", "符号链接", "7 个文件 1.5 KB", "10 B"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestPendingOnlyListsPending(t *testing.T) {
	entries := []manager.Entry{
		{Name: "a", State: policy.Pending, Kind: "dir"},
		{Name: "b", State: policy.Allowed, Kind: "dir"},
	}
	var out bytes.Buffer
	PrintPending(&out, entries)
	if strings.Contains(out.String(), "[可见]") || !strings.Contains(out.String(), "a") {
		t.Errorf("PrintPending = %q", out.String())
	}

	out.Reset()
	PrintPending(&out, entries[1:])
	if !strings.Contains(out.String(), "没有待审的条目") {
		t.Errorf("PrintPending without pending = %q", out.String())
	}
}

func TestPrintEvents(t *testing.T) {
	var out bytes.Buffer
	PrintEvents(&out, nil)
	if !strings.Contains(out.String(), "还没有进程访问过") {
		t.Errorf("empty log = %q", out.String())
	}

	out.Reset()
	PrintEvents(&out, []manager.Event{
		{Time: time.Date(2026, 12, 10, 15, 4, 5, 0, time.UTC), Comm: "python3", Tgid: 4321, Uid: 1000, Op: "list", Count: 3, Name: "secret"},
	})
	for _, want := range []string{"python3(4321)", "1000", "列目录", "secret", "本次共隐藏 3 项"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("event output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestPrintStatusReportsMissingHooks(t *testing.T) {
	var out bytes.Buffer
	PrintStatus(&out, manager.Status{
		Pid: 7, Dir: "/d", PolicyPath: "/p", SelfChecked: true,
		Counts: map[string]int{string(policy.Allowed): 1},
		Hooks: []bpf.HookStatus{
			{Target: "security_file_open", Attached: true},
			{Target: "security_path_notify", Error: "not found"},
		},
	})
	got := out.String()
	for _, want := range []string{"守护进程 PID：7", "启动自检：已通过", "1 个未生效", "security_path_notify（not found）"} {
		if !strings.Contains(got, want) {
			t.Errorf("status lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "全部生效") {
		t.Errorf("status claims all hooks are active:\n%s", got)
	}

	out.Reset()
	PrintStatus(&out, manager.Status{Hooks: []bpf.HookStatus{{Attached: true}}})
	if !strings.Contains(out.String(), "全部生效") {
		t.Errorf("status should say all hooks are active:\n%s", out.String())
	}
}
