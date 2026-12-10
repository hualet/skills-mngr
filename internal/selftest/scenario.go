package selftest

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"skills-mngr/internal/ipc"
	"skills-mngr/internal/manager"
	"skills-mngr/internal/policy"
)

const bulkCount = 400

var seedNames = []string{"alpha", "beta", "gamma", "link-alpha", "notes.md"}

func allScenarioNames() []string {
	names := append([]string{"delta"}, seedNames...)
	for i := 0; i < bulkCount; i++ {
		names = append(names, fmt.Sprintf("bulk-%03d", i))
	}
	sort.Strings(names)
	return names
}

// scenario runs the manager inside this process - which is trusted - and
// looks at the directory from separate, untrusted processes.
func (h *harness) scenario() {
	policyPath := filepath.Join(h.sandbox, "policy.json")
	logPath := filepath.Join(h.sandbox, "daemon.log")

	logFile, err := os.Create(logPath)
	if err != nil {
		panic(err)
	}
	defer func() {
		logFile.Close()
		if len(h.failed) > 0 {
			if data, err := os.ReadFile(logPath); err == nil {
				fmt.Fprintf(h.out, "\n--- 守护进程日志 ---\n%s\n-------------------\n", data)
			}
		}
	}()
	logger := slog.New(slog.NewTextHandler(logFile, nil))

	fmt.Fprintln(h.out, "\n[1] 启动守护进程（包含启动自检）")
	m, err := manager.New(manager.Options{
		Dir:          h.skills,
		PolicyPath:   policyPath,
		OwnerUID:     h.cfg.Owner.UID,
		OwnerGID:     h.cfg.Owner.GID,
		SelfCheckCmd: h.cfg.Self,
		LogPath:      filepath.Join(h.sandbox, "events.jsonl"),
	}, logger)
	if err != nil {
		h.check("启动并通过对目录的自检", false, "%v", err)
		return
	}
	h.check("启动并通过对目录的自检", true, "")

	st, err := m.Status()
	attached := 0
	for _, hk := range st.Hooks {
		if hk.Attached {
			attached++
		}
	}
	h.check(fmt.Sprintf("%d 个内核钩子全部生效", len(st.Hooks)),
		err == nil && attached == len(st.Hooks) && len(st.Hooks) > 0, "生效 %d / %d", attached, len(st.Hooks))

	list := func() []manager.Entry {
		entries, err := m.List()
		if err != nil {
			h.check("管理端读取目录", false, "%v", err)
		}
		return entries
	}

	fmt.Fprintln(h.out, "\n[2] 未经批准的条目对其他进程不可见")
	h.checkEq("ls -A 看不到任何条目", h.listing(), nil)
	if py, ok := tool("python3"); ok {
		out, _, err := h.asOwner(py, "-c", "import os, sys; print(sorted(os.listdir(sys.argv[1])))", h.skills)
		h.check("python os.listdir 得到空列表", err == nil && strings.TrimSpace(out) == "[]",
			"err=%v 输出 %q", err, strings.TrimSpace(out))
	} else {
		h.skip("python os.listdir", "没有 python3")
	}
	if p, err := h.probe("getdents64", seedNames...); err == nil {
		h.check("getdents64：只剩目录自身和父目录，缓冲区里没有隐藏的名字",
			p.HasDots() && len(p.Entries()) == 0 && p.Stale == 0 && p.Leaks == 0,
			"条目 %v，%d 字节残留，%d 处隐藏名字", p.Names, p.Stale, p.Leaks)
	} else {
		h.check("getdents64 探测", false, "%v", err)
	}
	if p, err := h.probe("getdents", seedNames...); err == nil {
		h.check("旧式 getdents：同样如此",
			p.HasDots() && len(p.Entries()) == 0 && p.Stale == 0 && p.Leaks == 0,
			"条目 %v，%d 字节残留，%d 处隐藏名字", p.Names, p.Stale, p.Leaks)
	} else {
		h.check("旧式 getdents 探测", false, "%v", err)
	}
	problem, ok := h.pathIsGone(filepath.Join(h.skills, "alpha", "SKILL.md"))
	h.check("stat / cat / ls 一个隐藏文件：全部 ENOENT", ok, "%s", problem)
	problem, ok = h.pathIsGone(filepath.Join(h.skills, "beta"))
	h.check("对一个隐藏目录同样如此", ok, "%s", problem)
	if find, ok := tool("find"); ok {
		out, _, _ := h.asOwner(find, h.skills, "-mindepth", "1")
		h.checkEq("find 找不到任何条目", sortedLines(out), nil)
	} else {
		h.skip("find", "没有 find")
	}

	entries := list()
	h.checkEq("管理端看到全部条目，均为待审", manager.NamesInState(entries, policy.Pending),
		[]string{"alpha", "beta", "gamma", "link-alpha", "notes.md"})
	var alphaDesc, betaDesc string
	for _, e := range entries {
		switch e.Name {
		case "alpha":
			alphaDesc = e.Description
		case "beta":
			betaDesc = e.Description
		}
	}
	h.check("管理端读到 SKILL.md 里的 description", alphaDesc == "Alpha skill, used by the selftest.",
		"得到 %q", alphaDesc)
	h.check("折成多行的 description 被拼接起来", betaDesc == "A skill whose description is wrapped over several lines.",
		"得到 %q", betaDesc)

	fmt.Fprintln(h.out, "\n[3] 允许 alpha")
	if err := m.Allow([]string{"alpha"}, h.via); err != nil {
		h.check("allow alpha", false, "%v", err)
		return
	}
	h.checkEq("ls -A 只看到 alpha", h.listing(), []string{"alpha"})
	if cat, ok := tool("cat"); ok {
		out, _, err := h.asOwner(cat, filepath.Join(h.skills, "alpha", "SKILL.md"))
		h.check("alpha/SKILL.md 可以读取", err == nil && strings.Contains(out, "Do alpha things."), "err=%v", err)
	}
	if ls, ok := tool("ls"); ok {
		out, _, err := h.asOwner(ls, filepath.Join(h.skills, "alpha"))
		h.checkEq("alpha 目录里的文件可见", sortedLines(out), []string{"SKILL.md", "reference.md"})
		_ = err
	}
	if find, ok := tool("find"); ok {
		out, _, _ := h.asOwner(find, h.skills, "-mindepth", "1")
		want := []string{
			filepath.Join(h.skills, "alpha"),
			filepath.Join(h.skills, "alpha", "SKILL.md"),
			filepath.Join(h.skills, "alpha", "reference.md"),
		}
		h.checkEq("find 只遍历到 alpha 及其文件", sortedLines(out), want)
	}
	problem, ok = h.pathIsGone(filepath.Join(h.skills, "beta", "SKILL.md"))
	h.check("beta 仍然不可见", ok, "%s", problem)
	problem, ok = h.pathIsGone(filepath.Join(h.skills, "link-alpha"))
	h.check("指向 alpha 的符号链接本身未经批准，也不可见", ok, "%s", problem)
	if readlink, ok := tool("readlink"); ok {
		out, stderr, err := h.asOwner(readlink, filepath.Join(h.skills, "link-alpha"))
		h.check("readlink 读不到未批准的真实符号链接的目标", err != nil && out == "",
			"err=%v stdout=%q stderr=%q", err, out, stderr)
	}
	if h.cfg.Owner.UID != 0 {
		if ls, ok := tool("ls"); ok {
			out, _, err := execAsRoot(ls, "-A", h.skills)
			h.checkEq("root 进程（不是管理端）同样只看到 alpha", sortedLines(out), []string{"alpha"})
			_ = err
		}
	}
	ops := map[string]bool{}
	comms := map[string]bool{}
	for _, ev := range m.Log(500) {
		if ev.Name == "alpha" {
			ops[ev.Op] = true
			comms[ev.Comm] = true
		}
	}
	h.check("之前对 alpha 的访问尝试都被记了下来", ops["open"] && ops["stat"] && len(comms) >= 2,
		"操作 %v，进程 %v", ops, comms)

	fmt.Fprintln(h.out, "\n[4] 新出现的条目默认隐藏")
	h.writeSkill("delta", "# Delta\n")
	ok = waitFor(func() bool {
		st, err := m.Status()
		return err == nil && st.Counts[string(policy.Pending)] == 5
	}, 5*time.Second)
	h.check("新目录 delta 处于待审状态", ok, "状态里待审数量不是 5")
	h.checkEq("delta 不会自动对其他进程可见", h.listing(), []string{"alpha"})
	if err := m.Allow([]string{"delta"}, h.via); err != nil {
		h.check("allow delta", false, "%v", err)
		return
	}
	h.checkEq("批准后 delta 可见", h.listing(), []string{"alpha", "delta"})

	fmt.Fprintln(h.out, "\n[5] 拒绝")
	if err := m.Deny([]string{"beta"}, h.via); err != nil {
		h.check("deny beta", false, "%v", err)
		return
	}
	entries = list()
	h.checkEq("beta 进入已拒绝状态", manager.NamesInState(entries, policy.Denied), []string{"beta"})
	h.checkEq("待审列表里不再有 beta", manager.NamesInState(entries, policy.Pending),
		[]string{"gamma", "link-alpha", "notes.md"})
	h.checkEq("已拒绝的条目仍然隐藏", h.listing(), []string{"alpha", "delta"})

	fmt.Fprintln(h.out, "\n[6] 大目录：一次返回多个缓冲区块的列表")
	bulk := make([]string, 0, bulkCount/2)
	for i := 0; i < bulkCount; i++ {
		name := fmt.Sprintf("bulk-%03d", i)
		if err := os.Mkdir(filepath.Join(h.skills, name), 0o755); err != nil {
			panic(err)
		}
		if i%2 == 0 {
			bulk = append(bulk, name)
		}
	}
	if err := m.Allow(bulk, h.via); err != nil {
		h.check("批量批准 200 项", false, "%v", err)
		return
	}
	want := append([]string{"alpha", "delta"}, bulk...)
	sort.Strings(want)
	h.checkEq("ls -A 恰好列出已批准的 202 项", h.listing(), want)
	var hiddenBulk []string
	for i := 1; i < bulkCount; i += 2 {
		hiddenBulk = append(hiddenBulk, fmt.Sprintf("bulk-%03d", i))
	}
	for _, kind := range []string{"getdents64", "getdents"} {
		p, err := h.probe(kind, hiddenBulk...)
		h.check(kind+"：大目录的重写正确，无残留字节，无隐藏的名字",
			err == nil && p.HasDots() && h.equal(p.Entries(), want) && p.Stale == 0 && p.Leaks == 0,
			"err=%v 条目 %d（期望 %d），残留 %d 字节，%d 处隐藏名字",
			err, len(p.Entries()), len(want), p.Stale, p.Leaks)
	}
	if py, ok := tool("python3"); ok {
		out, _, err := h.asOwner(py, "-c", "import os, sys; print(len(os.listdir(sys.argv[1])))", h.skills)
		h.check("python 看到的条目数是 202", err == nil && strings.TrimSpace(out) == "202", "输出 %q", strings.TrimSpace(out))
	}

	fmt.Fprintln(h.out, "\n[7] 条目被替换后，原来的决定不再有效")
	alphaDir := filepath.Join(h.skills, "alpha")
	os.RemoveAll(alphaDir)
	h.writeSkill("alpha", "# Alpha, replaced\n")
	ok = waitFor(func() bool {
		for _, e := range list() {
			if e.Name == "alpha" {
				return e.State == policy.Pending
			}
		}
		return false
	}, 5*time.Second)
	h.check("删除后重建的 alpha 回到待审", ok, "alpha 的状态没有回到待审")
	h.check("替换后的 alpha 不再出现在目录里", !h.contains(h.listing(), "alpha"), "alpha 仍然可见")

	if err := m.Allow([]string{"notes.md"}, h.via); err != nil {
		h.check("allow notes.md", false, "%v", err)
		return
	}
	h.check("批准后 notes.md 可见", h.contains(h.listing(), "notes.md"), "notes.md 不可见")
	replacement := filepath.Join(h.tmp, "notes-new")
	if err := os.WriteFile(replacement, []byte("replaced\n"), 0o644); err != nil {
		panic(err)
	}
	if err := os.Rename(replacement, filepath.Join(h.skills, "notes.md")); err != nil {
		panic(err)
	}
	ok = waitFor(func() bool {
		for _, e := range list() {
			if e.Name == "notes.md" {
				return e.State == policy.Pending
			}
		}
		return false
	}, 5*time.Second)
	h.check("被改名覆盖的 notes.md 重新需要审批", ok, "notes.md 的状态没有回到待审")

	fmt.Fprintln(h.out, "\n[8] 隐藏的内容挪不出去")
	if cp, ok := tool("cp"); ok {
		_, stderr, err := h.asOwner(cp, "-r", filepath.Join(h.skills, "beta"), filepath.Join(h.tmp, "copy-beta"))
		_, statErr := os.Stat(filepath.Join(h.tmp, "copy-beta"))
		h.check("cp -r 一个隐藏的 skill 失败", err != nil && statErr != nil, "err=%v stderr=%s", err, strings.TrimSpace(stderr))
	}
	if mv, ok := tool("mv"); ok {
		_, stderr, err := h.asOwner(mv, filepath.Join(h.skills, "gamma"), filepath.Join(h.tmp, "gamma-moved"))
		_, statErr := os.Stat(filepath.Join(h.tmp, "gamma-moved"))
		h.check("mv 一个隐藏的 skill 失败", err != nil && statErr != nil, "err=%v stderr=%s", err, strings.TrimSpace(stderr))
	}
	if ln, ok := tool("ln"); ok {
		_, stderr, err := h.asOwner(ln, filepath.Join(h.skills, "beta", "SKILL.md"), filepath.Join(h.tmp, "hardlink"))
		_, statErr := os.Stat(filepath.Join(h.tmp, "hardlink"))
		h.check("硬链接一个隐藏的文件失败", err != nil && statErr != nil, "err=%v stderr=%s", err, strings.TrimSpace(stderr))
	}
	if cp, ok := tool("cp"); ok {
		_, stderr, err := h.asOwner(cp, "-r", filepath.Join(h.skills, "delta"), filepath.Join(h.tmp, "copy-delta"))
		_, statErr := os.Stat(filepath.Join(h.tmp, "copy-delta", "SKILL.md"))
		h.check("对照：已批准的 delta 可以正常复制", err == nil && statErr == nil, "err=%v stderr=%s", err, strings.TrimSpace(stderr))
	}

	fmt.Fprintln(h.out, "\n[9] Unix socket 上的 CLI")
	sock := filepath.Join(h.sandbox, "ipc.sock")
	serve := func(readOnly bool) (*ipc.Server, chan struct{}) {
		srv, err := ipc.Listen(sock, h.cfg.Owner.UID, h.cfg.Owner.GID)
		if err != nil {
			h.check("监听 socket", false, "%v", err)
			return nil, nil
		}
		stopped := make(chan struct{})
		go func() {
			srv.Serve(func(req manager.Request) manager.Response { return m.Handle(req, "ipc", readOnly) })
			close(stopped)
		}()
		return srv, stopped
	}
	srv, stopped := serve(false)
	if srv != nil {
		out, err := h.self("list", "--socket", sock)
		h.check("CLI 能列出条目（包括待审的）",
			err == nil && strings.Contains(out, "gamma") && strings.Contains(out, "beta") && strings.Contains(out, "[待审]"),
			"err=%v 输出 %q", err, out)
		_, err = h.self("allow", "--socket", sock, "gamma")
		h.check("CLI 批准 gamma 后它可见", err == nil && h.contains(h.listing(), "gamma"), "err=%v", err)
		srv.Close()
		<-stopped

		srv, stopped = serve(true)
		_, err = h.self("allow", "--socket", sock, "bulk-001")
		h.check("只读 socket 拒绝修改", err != nil && strings.Contains(err.Error(), "只读"), "err=%v", err)
		h.check("被拒绝的修改没有生效", !h.contains(h.listing(), "bulk-001"), "bulk-001 可见了")
		srv.Close()
		<-stopped
	}

	fmt.Fprintln(h.out, "\n[10] 停止守护进程")
	if err := m.Close(); err != nil {
		h.check("停止守护进程", false, "%v", err)
	}
	all := allScenarioNames()
	h.checkEq("停止后所有条目恢复可见", h.listing(), all)
	if p, err := h.probe("getdents64"); err == nil {
		h.checkEq("停止后 getdents64 返回完整列表", p.Entries(), all)
	} else {
		h.check("停止后 getdents64 返回完整列表", false, "%v", err)
	}
}

func (h *harness) writeSkill(name, body string) {
	p := filepath.Join(h.skills, name)
	if err := os.MkdirAll(p, 0o755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(p, "SKILL.md"), []byte(body), 0o644); err != nil {
		panic(err)
	}
}

// execAsRoot runs a program with the caller's credentials.
func execAsRoot(bin string, arg ...string) (string, string, error) {
	cmd := exec.Command(bin, arg...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "LANG=C"}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &outBuf, &errBuf
	err := cmd.Run()
	return outBuf.String(), errBuf.String(), err
}
