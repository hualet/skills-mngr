// Package ui renders manager state as text for terminals.
package ui

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"

	"skills-mngr/internal/manager"
	"skills-mngr/internal/policy"
)

// Tag is the fixed-width marker shown in front of an entry.
func Tag(s policy.State) string {
	switch s {
	case policy.Allowed:
		return "[可见]"
	case policy.Denied:
		return "[拒绝]"
	}
	return "[待审]"
}

// Order lists the states in the order they are shown: what needs a decision
// comes first.
var Order = []policy.State{policy.Pending, policy.Denied, policy.Allowed}

// PrintEntries lists entries grouped by state: what needs a decision first.
func PrintEntries(w io.Writer, entries []manager.Entry) {
	if len(entries) == 0 {
		fmt.Fprintln(w, "目录是空的")
		return
	}

	counts := map[policy.State]int{}
	sorted := make([]manager.Entry, len(entries))
	copy(sorted, entries)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	for _, e := range sorted {
		counts[e.State]++
	}

	fmt.Fprintln(w, Pad("状态", 8)+Pad("名称", 28)+Pad("类型", 8)+Pad("内容", 18)+"修改时间")
	for _, state := range Order {
		for _, e := range sorted {
			if e.State != state {
				continue
			}
			fmt.Fprintln(w, entryLine(e))
		}
	}
	var summary []string
	for _, state := range Order {
		if counts[state] > 0 {
			summary = append(summary, fmt.Sprintf("%s %d", strings.Trim(Tag(state), "[]"), counts[state]))
		}
	}
	fmt.Fprintf(w, "共 %d 项：%s\n", len(entries), strings.Join(summary, "，"))
}

// PrintPending lists only the entries that still need a decision.
func PrintPending(w io.Writer, entries []manager.Entry) {
	var pending []manager.Entry
	for _, e := range entries {
		if e.State == policy.Pending {
			pending = append(pending, e)
		}
	}
	if len(pending) == 0 {
		fmt.Fprintln(w, "没有待审的条目。")
		return
	}
	PrintEntries(w, pending)
}

func entryLine(e manager.Entry) string {
	return Tag(e.State) + " " + Pad(e.Name, 28) + Pad(kindLabel(e), 8) +
		Pad(contentLabel(e), 18) + e.ModTime.Local().Format("2006-01-02 15:04")
}

// PrintEntryDetail shows what there is to know about one entry, for review.
func PrintEntryDetail(w io.Writer, e manager.Entry) {
	fmt.Fprintf(w, "  名称：%s\n", e.Name)
	fmt.Fprintf(w, "  类型：%s\n", kindLabel(e))
	switch e.Kind {
	case "dir", "symlink":
		fmt.Fprintf(w, "  内容：%s\n", contentLabel(e))
	}
	fmt.Fprintf(w, "  修改时间：%s\n", e.ModTime.Local().Format("2006-01-02 15:04:05"))
	if e.DecidedAt != nil {
		fmt.Fprintf(w, "  决定时间：%s\n", e.DecidedAt.Local().Format("2006-01-02 15:04:05"))
	}
	if e.Description != "" {
		fmt.Fprintf(w, "  描述：%s\n", e.Description)
	} else if e.Kind == "dir" {
		fmt.Fprintln(w, "  描述：（没有 SKILL.md，或其中没有 description）")
	}
}

func kindLabel(e manager.Entry) string {
	switch e.Kind {
	case "dir":
		return "目录"
	case "file":
		return "文件"
	}
	return "符号链接"
}

func contentLabel(e manager.Entry) string {
	if e.Kind == "symlink" {
		return "-"
	}
	if e.Kind == "file" {
		return HumanSize(e.Size)
	}
	if e.Files >= 5000 {
		return fmt.Sprintf("≥%d 个文件", e.Files)
	}
	return fmt.Sprintf("%d 个文件 %s", e.Files, HumanSize(e.Size))
}

// HumanSize formats a byte count.
func HumanSize(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	default:
		return fmt.Sprintf("%.1f MB", float64(n)/(1024*1024))
	}
}

// PrintEvents shows access attempts, newest first.
func PrintEvents(w io.Writer, events []manager.Event) {
	if len(events) == 0 {
		fmt.Fprintln(w, "还没有进程访问过被隐藏的条目。")
		return
	}
	fmt.Fprintln(w, Pad("时间", 10)+Pad("进程", 20)+Pad("uid", 7)+Pad("操作", 10)+"目标")
	for _, ev := range events {
		target := ev.Name
		if ev.Op == "list" && ev.Count > 1 {
			target = fmt.Sprintf("%s（本次共隐藏 %d 项）", ev.Name, ev.Count)
		}
		fmt.Fprintln(w, Pad(ev.Time.Local().Format("15:04:05"), 10)+
			Pad(fmt.Sprintf("%s(%d)", ev.Comm, ev.Tgid), 20)+
			Pad(fmt.Sprintf("%d", ev.Uid), 7)+Pad(opLabel(ev.Op), 10)+target)
	}
}

func opLabel(op string) string {
	switch op {
	case "list":
		return "列目录"
	case "open":
		return "打开"
	case "stat":
		return "stat"
	case "readlink":
		return "readlink"
	case "xattr":
		return "xattr"
	case "statfs":
		return "statfs"
	case "notify":
		return "inotify"
	case "link":
		return "硬链接"
	case "rename":
		return "改名"
	}
	return op
}

// PrintStatus shows what is being enforced.
func PrintStatus(w io.Writer, st manager.Status) {
	fmt.Fprintf(w, "守护进程 PID：%d（启动于 %s）\n", st.Pid, st.StartedAt.Local().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(w, "监视目录：%s\n", st.Dir)
	fmt.Fprintf(w, "策略文件：%s\n", st.PolicyPath)
	selfCheck := "已通过"
	if !st.SelfChecked {
		selfCheck = "已跳过"
	}
	fmt.Fprintf(w, "启动自检：%s\n", selfCheck)

	var parts []string
	for _, state := range Order {
		parts = append(parts, fmt.Sprintf("%s %d", strings.Trim(Tag(state), "[]"), st.Counts[string(state)]))
	}
	fmt.Fprintf(w, "条目：%s\n", strings.Join(parts, "，"))

	fmt.Fprintf(w, "内核钩子：共 %d 个", len(st.Hooks))
	var missing []string
	for _, h := range st.Hooks {
		if !h.Attached {
			missing = append(missing, fmt.Sprintf("%s（%s）", h.Target, h.Error))
		}
	}
	if len(missing) == 0 {
		fmt.Fprintln(w, "，全部生效")
		return
	}
	sort.Strings(missing)
	fmt.Fprintf(w, "，%d 个未生效：\n", len(missing))
	for _, m := range missing {
		fmt.Fprintf(w, "  - %s\n", m)
	}
}

// Pad pads s with spaces to width display columns.
func Pad(s string, width int) string {
	if n := DisplayWidth(s); n < width {
		return s + strings.Repeat(" ", width-n)
	}
	return s + " "
}

// DisplayWidth approximates the number of terminal columns s occupies,
// counting East Asian wide characters as two.
func DisplayWidth(s string) int {
	n := 0
	for _, r := range s {
		n += runeWidth(r)
	}
	return n
}

func runeWidth(r rune) int {
	switch {
	case r == 0:
		return 0
	case r < 0x20:
		return 0
	case unicode.Is(unicode.Mn, r), unicode.Is(unicode.Me, r), unicode.Is(unicode.Cf, r):
		return 0
	case r >= 0x1100 && (r <= 0x115F ||
		r >= 0x2E80 && r <= 0xA4CF ||
		r >= 0xAC00 && r <= 0xD7A3 ||
		r >= 0xF900 && r <= 0xFAFF ||
		r >= 0xFE30 && r <= 0xFE6F ||
		r >= 0xFF00 && r <= 0xFF60 ||
		r >= 0xFFE0 && r <= 0xFFE6 ||
		r >= 0x1F300 && r <= 0x1F64F ||
		r >= 0x1F900 && r <= 0x1F9FF ||
		r >= 0x20000 && r <= 0x3FFFD):
		return 2
	}
	return 1
}
