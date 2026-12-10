// Package repl is the management console on the manager's own terminal.
//
// It is the default way to change visibility because nothing else can type
// into it: a process that wants an entry approved cannot answer the user's
// prompts here.
package repl

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"skills-mngr/internal/manager"
	"skills-mngr/internal/review"
	"skills-mngr/internal/ui"
)

const via = "repl"

// Backend is what the console needs from the manager.
type Backend interface {
	List() ([]manager.Entry, error)
	Allow(names []string, via string) error
	Deny(names []string, via string) error
	Log(n int) []manager.Event
	Status() (manager.Status, error)
}

// REPL reads commands from in and writes to out.
type REPL struct {
	m           Backend
	in          *bufio.Reader
	out         io.Writer
	interactive bool
}

// New creates a console for m. Prompts are only printed when in is a
// terminal, so commands can also be piped in.
func New(m Backend, in io.Reader, out io.Writer) *REPL {
	r := &REPL{m: m, in: bufio.NewReader(in), out: out}
	// A terminal, not just any character device: /dev/null is one too.
	if f, ok := in.(*os.File); ok {
		if _, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS); err == nil {
			r.interactive = true
		}
	}
	return r
}

// Serve runs commands until "quit" or end of input. It reports whether the
// user asked to stop the manager.
func (r *REPL) Serve() (quit bool) {
	if r.interactive {
		r.banner()
	}
	for {
		if r.interactive {
			fmt.Fprint(r.out, "skills-mngr> ")
		}
		line, err := r.in.ReadString('\n')
		if err != nil && strings.TrimSpace(line) == "" {
			return false // end of input: keep enforcing
		}
		if r.execute(strings.TrimSpace(line)) {
			return true
		}
	}
}

func (r *REPL) banner() {
	st, err := r.m.Status()
	if err != nil {
		fmt.Fprintf(r.out, "读取状态失败：%v\n", err)
		return
	}
	fmt.Fprintf(r.out, "skills-mngr 正在保护 %s\n", st.Dir)
	fmt.Fprintf(r.out, "输入 help 查看命令，review 逐个审批待审的 skill。\n\n")
}

// execute runs one command line and reports whether the manager should stop.
func (r *REPL) execute(line string) bool {
	if line == "" || strings.HasPrefix(line, "#") {
		return false
	}
	cmd, rest := splitFirst(line)

	switch cmd {
	case "quit", "exit", "q":
		fmt.Fprintln(r.out, "停止守护进程，所有 skill 恢复可见。")
		return true

	case "help", "h", "?":
		r.help()

	case "list", "ls", "l":
		entries, err := r.m.List()
		if err != nil {
			fmt.Fprintf(r.out, "错误：%v\n", err)
			return false
		}
		ui.PrintEntries(r.out, entries)

	case "pending":
		entries, err := r.m.List()
		if err != nil {
			fmt.Fprintf(r.out, "错误：%v\n", err)
			return false
		}
		ui.PrintPending(r.out, entries)

	case "allow", "deny":
		if rest == "" {
			fmt.Fprintf(r.out, "用法：%s <名称>...\n", cmd)
			return false
		}
		names := strings.Fields(rest)
		var err error
		if cmd == "allow" {
			err = r.m.Allow(names, via)
		} else {
			err = r.m.Deny(names, via)
		}
		if err != nil {
			fmt.Fprintf(r.out, "错误：%v\n", err)
			return false
		}
		verb := "拒绝"
		if cmd == "allow" {
			verb = "允许"
		}
		fmt.Fprintf(r.out, "已%s：%s\n", verb, strings.Join(names, "，"))

	case "review":
		entries, err := r.m.List()
		if err != nil {
			fmt.Fprintf(r.out, "错误：%v\n", err)
			return false
		}
		_, err = review.Run(r.in, r.out, entries, review.Decider{
			Allow: func(names []string) error { return r.m.Allow(names, via) },
			Deny:  func(names []string) error { return r.m.Deny(names, via) },
		})
		if err != nil {
			fmt.Fprintf(r.out, "\n审批中断：%v\n", err)
		}

	case "log":
		limit := 20
		if rest != "" {
			n, err := strconv.Atoi(rest)
			if err != nil || n <= 0 {
				fmt.Fprintln(r.out, "用法：log [条数]")
				return false
			}
			limit = n
		}
		ui.PrintEvents(r.out, r.m.Log(limit))

	case "status":
		st, err := r.m.Status()
		if err != nil {
			fmt.Fprintf(r.out, "错误：%v\n", err)
			return false
		}
		ui.PrintStatus(r.out, st)

	default:
		fmt.Fprintf(r.out, "未知命令 %q，输入 help 查看可用命令。\n", cmd)
	}
	return false
}

func (r *REPL) help() {
	fmt.Fprintln(r.out, `命令：
  list                 列出监视目录里的条目及其可见性
  pending              只列出待审的条目
  allow <名称>...      允许条目对其他进程可见
  deny <名称>...       拒绝条目，保持隐藏
  review               逐个审批待审的条目
  log [条数]           显示其他进程访问被隐藏条目的记录
  status               显示守护状态和生效的内核钩子
  help                 显示本帮助
  quit                 停止守护进程（所有条目恢复可见）`)
}

func splitFirst(line string) (cmd, rest string) {
	cmd, rest, _ = strings.Cut(line, " ")
	return cmd, strings.TrimSpace(rest)
}
