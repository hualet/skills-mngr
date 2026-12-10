// Package review is the consent flow: the user looks at each pending entry
// and decides whether it becomes visible to other processes.
package review

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"skills-mngr/internal/manager"
	"skills-mngr/internal/policy"
	"skills-mngr/internal/ui"
)

// Decider applies decisions as the user makes them.
type Decider struct {
	Allow func(names []string) error
	Deny  func(names []string) error
}

// Stats counts what was decided in one run.
type Stats struct {
	Allowed int
	Denied  int
}

const prompt = "  允许对其他进程可见？[y=允许  n=拒绝  a=允许其余全部  s=跳过  q=退出] "

// Run walks through the pending entries in order and applies a decision for
// each one the user answers.
func Run(in *bufio.Reader, out io.Writer, entries []manager.Entry, d Decider) (Stats, error) {
	var pending []manager.Entry
	for _, e := range entries {
		if e.State == policy.Pending {
			pending = append(pending, e)
		}
	}
	if len(pending) == 0 {
		fmt.Fprintln(out, "没有待审的条目。")
		return Stats{}, nil
	}

	fmt.Fprintf(out, "共 %d 项待审。只有你允许的才对其他进程可见，其余保持隐藏。\n\n", len(pending))

	var st Stats
	for i, e := range pending {
		fmt.Fprintf(out, "［%d/%d］\n", i+1, len(pending))
		ui.PrintEntryDetail(out, e)

		for {
			fmt.Fprint(out, prompt)
			answer, err := readAnswer(in)
			if err != nil {
				return st, err
			}
			switch answer {
			case "y", "yes":
				if err := d.Allow([]string{e.Name}); err != nil {
					return st, err
				}
				fmt.Fprintf(out, "  → %s 现在对其他进程可见\n\n", e.Name)
				st.Allowed++
			case "n", "no":
				if err := d.Deny([]string{e.Name}); err != nil {
					return st, err
				}
				fmt.Fprintf(out, "  → %s 保持隐藏，review 不再询问\n\n", e.Name)
				st.Denied++
			case "a":
				names := make([]string, 0, len(pending)-i)
				for _, rest := range pending[i:] {
					names = append(names, rest.Name)
				}
				if err := d.Allow(names); err != nil {
					return st, err
				}
				fmt.Fprintf(out, "  → 其余 %d 项现在对其他进程可见\n\n", len(names))
				st.Allowed += len(names)
				return st, nil
			case "s", "":
				fmt.Fprintln(out, "  → 跳过，保持待审")
			case "q":
				return st, nil
			default:
				fmt.Fprintln(out, "  请输入 y、n、a、s 或 q。")
				continue
			}
			break
		}
	}
	return st, nil
}

func readAnswer(in *bufio.Reader) (string, error) {
	line, err := in.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.ToLower(strings.TrimSpace(line)), nil
}
