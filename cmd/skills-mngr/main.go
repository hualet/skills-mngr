// Command skills-mngr decides which skills under a directory (by default
// ~/.agents/skills) other processes can see.
//
// An entry is hidden from every process until the user approves it. The
// manager itself (run as root) loads eBPF programs that enforce this in the
// kernel; everything else - the list, the decisions, the access log - goes
// through the manager.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"skills-mngr/internal/ipc"
	"skills-mngr/internal/manager"
	"skills-mngr/internal/repl"
	"skills-mngr/internal/review"
	"skills-mngr/internal/selftest"
	"skills-mngr/internal/ui"
)

const (
	defaultStateDir  = "/var/lib/skills-mngr"
	defaultSocketDir = "/run/skills-mngr"
	defaultSkillsDir = ".agents/skills"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stdout)
		return 2
	}
	cmd, rest := args[0], args[1:]

	switch cmd {
	case "daemon":
		return runDaemon(rest, stdin, stdout, stderr)
	case "selfcheck":
		return runSelfCheck(rest, stderr)
	case "probe":
		return runProbe(rest, stdout, stderr)
	case "selftest":
		return runSelfTest(rest, stdout, stderr)
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	case "list", "allow", "deny", "review", "log", "status":
		return runClient(cmd, rest, stdin, stdout, stderr)
	}
	fmt.Fprintf(stderr, "未知命令 %q\n\n", cmd)
	usage(stderr)
	return 2
}

func usage(w io.Writer) {
	fmt.Fprint(w, `skills-mngr 控制 ~/.agents/skills 里的 skill 对其他进程的可见性。
用户批准的 skill 才可见，其余（包括新安装的）一律隐藏。

用法：
  sudo skills-mngr daemon             启动管理守护进程，在自己的终端上管理
  sudo skills-mngr selftest            在 ./.sandbox 里模拟一个 skills 目录做端到端测试

守护进程启动后，在它的终端里输入命令：
  list / pending / allow <名称> / deny <名称> / review / log / status / quit

守护进程带 --socket 启动时，还可以在别的终端用 CLI：
  skills-mngr list | allow <名称>... | deny <名称>... | review | log | status

其他命令：
  skills-mngr help                     显示本帮助
  skills-mngr daemon --help            显示守护进程的选项
`)
}

// ------------------------------------------------------------------ daemon

type identity struct {
	uid uint32
	gid uint32
}

func runDaemon(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, `用法：sudo skills-mngr daemon [选项]

选项：
`)
		fs.PrintDefaults()
	}
	dirFlag := fs.String("dir", os.Getenv("SKILLS_MNGR_DIR"), "要保护的目录（默认：<用户主目录>/"+defaultSkillsDir+"）")
	policyFlag := fs.String("policy", "", "策略文件（默认："+defaultStateDir+"/policy-<uid>.json）")
	socketFlag := fs.Bool("socket", false, "同时监听 Unix socket，让其他终端里的 CLI 可以连接")
	socketPathFlag := fs.String("socket-path", "", "socket 路径（默认："+defaultSocketDir+"/<uid>.sock）")
	roFlag := fs.Bool("socket-read-only", false, "socket 只允许查询，不允许修改可见性")
	logFlag := fs.String("log", "", "把访问记录追加到该文件（JSON lines）")
	skipCheck := fs.Bool("skip-self-check", false, "跳过启动自检（不建议）")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "daemon 不接受位置参数：%v\n", fs.Args())
		return 2
	}

	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "加载 eBPF 需要 root 权限，请用 sudo 运行：sudo skills-mngr daemon")
		return 1
	}

	owner, err := invokingUser()
	if err != nil {
		fmt.Fprintf(stderr, "确定用户失败：%v\n", err)
		return 1
	}

	dir := *dirFlag
	if dir == "" {
		home, err := homeOf(owner.uid)
		if err != nil {
			fmt.Fprintf(stderr, "找不到用户 %d 的主目录：%v\n", owner.uid, err)
			return 1
		}
		dir = filepath.Join(home, defaultSkillsDir)
	}
	if owner.uid == 0 {
		// Started from a root shell rather than via sudo: treat the
		// directory's owner as the user on whose behalf we run.
		if st, err := os.Stat(dir); err == nil {
			if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Uid != 0 {
				owner = identity{uid: sys.Uid, gid: sys.Gid}
			}
		}
	}

	policyPath := *policyFlag
	if policyPath == "" {
		policyPath = filepath.Join(defaultStateDir, fmt.Sprintf("policy-%d.json", owner.uid))
	}
	socketPath := *socketPathFlag
	if socketPath == "" {
		socketPath = filepath.Join(defaultSocketDir, fmt.Sprintf("%d.sock", owner.uid))
	}

	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	m, err := manager.New(manager.Options{
		Dir:           dir,
		PolicyPath:    policyPath,
		OwnerUID:      owner.uid,
		OwnerGID:      owner.gid,
		SelfCheckCmd:  selfCheckCommand(),
		LogPath:       *logFlag,
		SkipSelfCheck: *skipCheck,
	}, logger)
	if err != nil {
		fmt.Fprintf(stderr, "启动失败：%v\n", err)
		return 1
	}

	var srv *ipc.Server
	if *socketFlag {
		srv, err = ipc.Listen(socketPath, owner.uid, owner.gid)
		if err != nil {
			m.Close()
			fmt.Fprintf(stderr, "启动失败：%v\n", err)
			return 1
		}
		go srv.Serve(func(req manager.Request) manager.Response {
			resp := m.Handle(req, "ipc", *roFlag)
			logger.Info("处理 CLI 请求", "cmd", req.Cmd, "ok", resp.OK)
			return resp
		})
	}

	var once sync.Once
	shutdown := func() {
		once.Do(func() {
			if srv != nil {
				srv.Close()
			}
			m.Close()
		})
	}

	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigc
		fmt.Fprintf(stderr, "\n收到 %v，停止守护进程，所有条目恢复可见。\n", sig)
		shutdown()
		os.Exit(0)
	}()

	fmt.Fprintf(stderr, "正在保护 %s\n", m.Dir())
	fmt.Fprintln(stderr, "在这个终端里管理可见性；Ctrl-C 或 quit 停止后所有条目恢复可见。")
	quit := repl.New(m, stdin, stdout).Serve()
	if quit {
		shutdown()
		fmt.Fprintln(stderr, "已停止。")
		return 0
	}
	// End of input without a quit: started without a terminal. Enforcement
	// goes on until a signal stops it, which is what the handler above does.
	fmt.Fprintln(stderr, "输入结束，继续保护目录；发送 SIGINT 或 SIGTERM 停止。")
	select {}
}

// selfCheckCommand lets the start-up probe run this binary as a subcommand.
func selfCheckCommand() []string {
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	return []string{exe}
}

// invokingUser returns the user behind an sudo run, or root itself.
func invokingUser() (identity, error) {
	if v := os.Getenv("SUDO_UID"); v != "" {
		uid64, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return identity{}, fmt.Errorf("SUDO_UID=%q: %w", v, err)
		}
		gid := uint32(0)
		if g := os.Getenv("SUDO_GID"); g != "" {
			if gid64, err := strconv.ParseUint(g, 10, 32); err == nil {
				gid = uint32(gid64)
			}
		}
		if gid == 0 && uid64 != 0 {
			u, err := user.LookupId(strconv.FormatUint(uid64, 10))
			if err != nil {
				return identity{}, err
			}
			gid64, _ := strconv.ParseUint(u.Gid, 10, 32)
			gid = uint32(gid64)
		}
		return identity{uid: uint32(uid64), gid: gid}, nil
	}
	return identity{uid: 0, gid: 0}, nil
}

func homeOf(uid uint32) (string, error) {
	if uid == 0 {
		return "/root", nil
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return "", err
	}
	return u.HomeDir, nil
}

// ------------------------------------------------------------- probe tools

func runSelfCheck(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("selfcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "")
	hidden := fs.String("hidden", "", "")
	visible := fs.String("visible", "", "")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *hidden == "" || *visible == "" {
		fmt.Fprintln(stderr, "selfcheck 是守护进程内部使用的探测命令")
		return 2
	}
	if err := manager.RunSelfCheck(*dir, *hidden, *visible); err != nil {
		fmt.Fprintf(stderr, "自检失败：%v\n", err)
		return 1
	}
	return 0
}

// runProbe lists a directory with a raw getdents(2) variant. It exists so
// the selftest can look at the buffer a separate process received.
func runProbe(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 || (args[0] != "getdents64" && args[0] != "getdents") {
		fmt.Fprintln(stderr, "用法：skills-mngr probe <getdents64|getdents> <目录>")
		return 2
	}
	if err := selftest.ProbeListing(args[0], args[1], stdout); err != nil {
		fmt.Fprintf(stderr, "探测失败：%v\n", err)
		return 1
	}
	return 0
}

// ------------------------------------------------------------------- selftest

func runSelfTest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("selftest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sandbox := fs.String("sandbox", ".sandbox", "模拟目录的位置（会被清空重建）")
	keep := fs.Bool("keep", false, "结束后保留模拟目录")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "selftest 需要加载 eBPF，请用 sudo 运行：sudo skills-mngr selftest")
		return 1
	}
	owner, err := invokingUser()
	if err != nil {
		fmt.Fprintf(stderr, "确定用户失败：%v\n", err)
		return 1
	}
	if err := selftest.Run(selftest.Config{
		Sandbox: *sandbox,
		Owner:   selftest.Identity{UID: owner.uid, GID: owner.gid},
		Keep:    *keep,
		Out:     stdout,
		Self:    selfCheckCommand(),
	}); err != nil {
		fmt.Fprintf(stderr, "\nselftest 失败：%v\n", err)
		return 1
	}
	return 0
}

// ------------------------------------------------------------------ CLI client

func runClient(cmd string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	socket := fs.String("socket", defaultSocketPath(), "守护进程的 socket 路径")
	limit := fs.Int("n", 20, "显示的条数")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	names := fs.Args()

	call := func(req manager.Request) manager.Response {
		resp, err := ipc.Call(*socket, req)
		if err != nil {
			fmt.Fprintf(stderr, "%v\n", err)
			fmt.Fprintln(stderr, "守护进程没有带 --socket 启动时，只能在它的终端上管理。")
			os.Exit(1)
		}
		if !resp.OK {
			fmt.Fprintf(stderr, "错误：%s\n", resp.Error)
			os.Exit(1)
		}
		return resp
	}

	switch cmd {
	case "list":
		ui.PrintEntries(stdout, call(manager.Request{Cmd: "list"}).Entries)
	case "allow", "deny":
		if len(names) == 0 {
			fmt.Fprintf(stderr, "用法：skills-mngr %s <名称>...\n", cmd)
			return 2
		}
		resp := call(manager.Request{Cmd: cmd, Names: names})
		verb := "拒绝"
		if cmd == "allow" {
			verb = "允许"
		}
		fmt.Fprintf(stdout, "已%s：%s\n", verb, strings.Join(resp.Changed, "，"))
	case "log":
		ui.PrintEvents(stdout, call(manager.Request{Cmd: "log", Limit: *limit}).Events)
	case "status":
		ui.PrintStatus(stdout, *call(manager.Request{Cmd: "status"}).Status)
	case "review":
		entries := call(manager.Request{Cmd: "list"}).Entries
		st, err := review.Run(bufio.NewReader(stdin), stdout, entries, review.Decider{
			Allow: func(names []string) error { call(manager.Request{Cmd: "allow", Names: names}); return nil },
			Deny:  func(names []string) error { call(manager.Request{Cmd: "deny", Names: names}); return nil },
		})
		if err != nil && !errors.Is(err, io.EOF) {
			fmt.Fprintf(stderr, "\n审批中断：%v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "本次允许 %d 项，拒绝 %d 项。\n", st.Allowed, st.Denied)
	}
	return 0
}

func defaultSocketPath() string {
	return filepath.Join(defaultSocketDir, fmt.Sprintf("%d.sock", os.Getuid()))
}
