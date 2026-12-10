package manager

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"skills-mngr/internal/bpf"
	"skills-mngr/internal/policy"
)

// List returns the top-level entries of the watched directory together with
// the state of each one.
func (m *Manager) List() ([]Entry, error) {
	m.mu.Lock()
	decisions := m.policy.Snapshot()
	m.mu.Unlock()

	dir := m.opts.Dir
	dirents, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("读取目录 %s: %w", dir, err)
	}

	out := make([]Entry, 0, len(dirents))
	for _, de := range dirents {
		info, err := de.Info()
		if err != nil {
			continue // removed while we were looking
		}
		e := Entry{Name: de.Name(), ModTime: info.ModTime()}
		path := filepath.Join(dir, de.Name())
		switch {
		case de.Type()&fs.ModeSymlink != 0:
			e.Kind = kindSymlink
		case de.IsDir():
			e.Kind = kindDir
			e.Files, e.Size = countFiles(path)
			e.Description = readDescription(path)
		default:
			e.Kind = kindFile
			e.Size = info.Size()
		}
		if d, ok := decisions[e.Name]; ok {
			e.State = d.State
			t := d.DecidedAt
			e.DecidedAt = &t
		} else {
			e.State = policy.Pending
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// NamesInState lists the names of the entries in a given state, sorted.
func NamesInState(entries []Entry, state policy.State) []string {
	var out []string
	for _, e := range entries {
		if e.State == state {
			out = append(out, e.Name)
		}
	}
	sort.Strings(out)
	return out
}

// Allow approves entries: they become visible to every process.
func (m *Manager) Allow(names []string, via string) error {
	return m.setStates(names, policy.Allowed, via)
}

// Deny rejects entries: they stay hidden and are not offered for review.
func (m *Manager) Deny(names []string, via string) error {
	return m.setStates(names, policy.Denied, via)
}

func (m *Manager) setStates(names []string, state policy.State, via string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	before := m.policy.Snapshot()
	states := make(map[string]policy.State, len(names))
	entries := make(map[string]os.FileInfo, len(names))
	var invalid []string
	for _, name := range names {
		if err := checkName(name); err != nil {
			return err
		}
		info, err := os.Lstat(filepath.Join(m.opts.Dir, name))
		if err != nil {
			invalid = append(invalid, name)
			continue
		}
		states[name] = state
		entries[name] = info
	}
	if len(invalid) > 0 {
		return fmt.Errorf("目录里没有这些条目: %s", strings.Join(invalid, ", "))
	}
	if len(states) == 0 {
		return nil
	}

	// The file is written first: if the kernel update fails below, the store
	// is put back to what the kernel actually enforces.
	if err := m.policy.SetMany(states, via); err != nil {
		return err
	}

	var failed []string
	for name := range states {
		var err error
		if state == policy.Allowed {
			err = m.sys.Approve(name)
		} else {
			err = m.sys.Revoke(name)
		}
		if err != nil {
			failed = append(failed, name)
		} else {
			m.decidedEntries[name] = entries[name]
		}
	}
	if len(failed) == 0 {
		return nil
	}

	rollback := make(map[string]policy.State, len(failed))
	for _, name := range failed {
		rollback[name] = before[name].State // Pending when there was no decision
	}
	if err := m.policy.SetMany(rollback, via); err != nil {
		return errors.Join(fmt.Errorf("更新内核映射失败: %s", strings.Join(failed, ", ")), err)
	}
	return fmt.Errorf("更新内核映射失败: %s", strings.Join(failed, ", "))
}

func checkName(name string) error {
	switch {
	case name == "", name == ".", name == "..":
		return fmt.Errorf("无效的条目名 %q", name)
	case len(name) > bpf.NameMax:
		return fmt.Errorf("条目名 %q 超过 %d 字节", name, bpf.NameMax)
	case strings.ContainsAny(name, "/\x00"):
		return fmt.Errorf("条目名 %q 不能包含 / 或 NUL", name)
	}
	return nil
}

// Log returns up to n most recent access attempts, newest first.
func (m *Manager) Log(n int) []Event {
	m.mu.Lock()
	defer m.mu.Unlock()

	if n <= 0 || n > len(m.events) {
		n = len(m.events)
	}
	out := make([]Event, 0, n)
	for i := len(m.events) - 1; i >= len(m.events)-n; i-- {
		out = append(out, m.events[i])
	}
	return out
}

// Status summarises what is being enforced.
func (m *Manager) Status() (Status, error) {
	entries, err := m.List()
	if err != nil {
		return Status{}, err
	}
	counts := map[string]int{
		string(policy.Allowed): 0,
		string(policy.Denied):  0,
		string(policy.Pending): 0,
	}
	for _, e := range entries {
		counts[string(e.State)]++
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	return Status{
		Pid:         os.Getpid(),
		Dir:         m.opts.Dir,
		PolicyPath:  m.opts.PolicyPath,
		Enforcing:   true,
		SelfChecked: m.verified,
		StartedAt:   m.started,
		Counts:      counts,
		Hooks:       m.sys.Hooks,
	}, nil
}

// countFiles counts the regular files below dir without following symlinks.
func countFiles(dir string) (files int, size int64) {
	enough := errors.New("enough")
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" && path != dir {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		files++
		size += info.Size()
		if files >= maxWalkFiles {
			return enough
		}
		return nil
	})
	_ = err
	return files, size
}

const (
	descriptionReadLimit = 16 * 1024
	descriptionMaxRunes  = 200
)

// readDescription extracts the description from the YAML front matter of a
// skill's SKILL.md.
func readDescription(dir string) string {
	data, err := os.ReadFile(filepath.Join(dir, "SKILL.md"))
	if err != nil {
		return ""
	}
	if len(data) > descriptionReadLimit {
		data = data[:descriptionReadLimit]
	}
	desc := frontMatterDescription(string(data))
	if utf8.RuneCountInString(desc) > descriptionMaxRunes {
		runes := []rune(desc)
		desc = strings.TrimSpace(string(runes[:descriptionMaxRunes])) + "…"
	}
	return desc
}

func frontMatterDescription(text string) string {
	lines := strings.Split(text, "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "---" {
		return ""
	}
	end := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" || strings.TrimSpace(lines[i]) == "..." {
			end = i
			break
		}
	}
	if end < 0 {
		return ""
	}

	for i := 1; i < end; i++ {
		line := lines[i]
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue // continuation of the previous key
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(key) != "description" {
			continue
		}
		value = strings.TrimSpace(value)

		// A block scalar: the value is the indented lines that follow.
		if value == ">" || value == "|" || value == ">-" || value == "|-" || value == ">+" || value == "|+" {
			var parts []string
			for j := i + 1; j < end; j++ {
				l := lines[j]
				if strings.TrimSpace(l) == "" {
					parts = append(parts, "")
					continue
				}
				if !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "\t") {
					break
				}
				parts = append(parts, strings.TrimSpace(l))
			}
			return collapseLines(parts)
		}

		// A plain scalar, possibly quoted or wrapped onto indented lines.
		var parts []string
		if value != "" {
			parts = append(parts, unquote(value))
		}
		for j := i + 1; j < end; j++ {
			l := lines[j]
			if strings.TrimSpace(l) == "" {
				break
			}
			if !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "\t") {
				break
			}
			parts = append(parts, strings.TrimSpace(l))
		}
		return collapseLines(parts)
	}
	return ""
}

func unquote(s string) string {
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func collapseLines(parts []string) string {
	for i, p := range parts {
		parts[i] = strings.TrimSpace(p)
	}
	return strings.TrimSpace(strings.Join(parts, " "))
}

// statDir returns the (dev, ino) pair the eBPF programs compare against.
func statDir(path string) (dirIdentity, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return dirIdentity{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return dirIdentity{}, fmt.Errorf("%s 不是目录", path)
	}
	// Stat returns the userspace device encoding. The eBPF programs read
	// super_block.s_dev, which packs the minor number into the low 20 bits.
	dev := unix.Major(st.Dev)<<20 | unix.Minor(st.Dev)
	return dirIdentity{dev: dev, ino: st.Ino}, nil
}
