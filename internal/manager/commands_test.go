package manager

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"skills-mngr/internal/bpf"
	"skills-mngr/internal/policy"
)

func TestCheckName(t *testing.T) {
	for _, ok := range []string{"pdf", "lark-base", ".hidden", "名字", strings.Repeat("a", bpf.NameMax)} {
		if err := checkName(ok); err != nil {
			t.Errorf("checkName(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"", ".", "..", "a/b", ".." + string([]byte{0}) + "x", strings.Repeat("a", bpf.NameMax+1)} {
		if err := checkName(bad); err == nil {
			t.Errorf("checkName(%q) = nil, want an error", bad)
		}
	}
}

func TestFrontMatterDescription(t *testing.T) {
	cases := []struct {
		name, text, want string
	}{
		{"plain", "---\nname: pdf\ndescription: Comprehensive PDF toolkit.\n---\n# body", "Comprehensive PDF toolkit."},
		{"quoted", "---\ndescription: \"Quoted: with a colon\"\n---\n", "Quoted: with a colon"},
		{"single quoted", "---\ndescription: 'single'\n---\n", "single"},
		{"folded block", "---\ndescription: >-\n  A skill whose description\n  is wrapped over several lines.\nname: beta\n---\n", "A skill whose description is wrapped over several lines."},
		{"literal block", "---\ndescription: |\n  line one\n  line two\n---\n", "line one line two"},
		{"indented continuation", "---\ndescription: first part\n  second part\nother: x\n---\n", "first part second part"},
		{"other keys ignored", "---\nname: x\nlicense: MIT\n---\n", ""},
		{"no front matter", "# Just a heading\ndescription: nope", ""},
		{"unterminated front matter", "---\ndescription: dangling", ""},
		{"missing file", "", ""},
	}
	for _, c := range cases {
		dir := t.TempDir()
		if c.text != "" {
			os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(c.text), 0o644)
		}
		if got := readDescription(dir); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestReadDescriptionTruncates(t *testing.T) {
	long := strings.Repeat("很长的描述", 100)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("---\ndescription: "+long+"\n---\n"), 0o644)

	got := readDescription(dir)
	if n := []rune(got); len(n) != 201 || !strings.HasSuffix(got, "…") {
		t.Errorf("description has %d runes, want 200 plus an ellipsis", len(n))
	}
}

func TestCountFilesSkipsSymlinksAndGit(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "sub", ".git"), 0o755)
	os.WriteFile(filepath.Join(dir, "a.md"), []byte("12345"), 0o644)
	os.WriteFile(filepath.Join(dir, "sub", "b.md"), []byte("1234567890"), 0o644)
	os.WriteFile(filepath.Join(dir, "sub", ".git", "HEAD"), []byte("ref"), 0o644)
	os.Symlink("/etc/hostname", filepath.Join(dir, "link"))

	files, size := countFiles(dir)
	if files != 2 || size != 15 {
		t.Errorf("countFiles = %d files, %d bytes; want 2 files, 15 bytes", files, size)
	}
}

func TestDedupe(t *testing.T) {
	got := dedupe([]string{"b", "a", "b", "c", "a"})
	if strings.Join(got, ",") != "a,b,c" {
		t.Errorf("dedupe = %v, want [a b c]", got)
	}
}

func TestStatDirReportsKernelDeviceID(t *testing.T) {
	dir := t.TempDir()
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		t.Fatal(err)
	}
	major, minor := unix.Major(st.Dev), unix.Minor(st.Dev)
	want := dirIdentity{dev: major<<20 | minor, ino: st.Ino}

	got, err := statDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("statDir on device %d:%d = %+v, want %+v", major, minor, got, want)
	}
}

// The self-check has to be able to fail: against an unprotected directory
// the "hidden" entry is of course visible.
func TestRunSelfCheckDetectsVisibleEntry(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "hidden"), 0o755)
	os.Mkdir(filepath.Join(dir, "visible"), 0o755)

	problems := runSelfCheck(dir, "hidden", "visible")
	if len(problems) == 0 {
		t.Fatal("runSelfCheck reported no problems although 'hidden' is plainly visible")
	}
	joined := strings.Join(problems, "\n")
	for _, want := range []string{"the listing contains", "lstat(", "open(", "fstat after open(O_PATH)(", "openat("} {
		if !strings.Contains(joined, want) {
			t.Errorf("problems do not mention %q:\n%s", want, joined)
		}
	}
}

func TestRunSelfCheckPassesWhenHiddenIsAbsent(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "visible"), 0o755)

	// 'hidden' does not exist, which is exactly what the filter has to make
	// a hidden entry look like.
	if problems := runSelfCheck(dir, "hidden", "visible"); len(problems) != 0 {
		t.Fatalf("runSelfCheck = %v, want none", problems)
	}
}

func TestRunSelfCheckFlagsMissingApproved(t *testing.T) {
	dir := t.TempDir()
	if problems := runSelfCheck(dir, "hidden", "visible"); len(problems) == 0 {
		t.Fatal("an approved entry that is invisible must be reported")
	}
}

func TestLogReturnsNewestFirst(t *testing.T) {
	m := &Manager{events: []Event{{Name: "a"}, {Name: "b"}, {Name: "c"}}}

	got := m.Log(0)
	if len(got) != 3 || got[0].Name != "c" || got[2].Name != "a" {
		t.Errorf("Log(0) = %v, want c, b, a", names(got))
	}
	if got := m.Log(2); len(got) != 2 || got[0].Name != "c" || got[1].Name != "b" {
		t.Errorf("Log(2) = %v, want c, b", names(got))
	}
	if got := m.Log(10); len(got) != 3 {
		t.Errorf("Log(10) = %d events, want all 3", len(got))
	}
}

func names(events []Event) []string {
	var out []string
	for _, e := range events {
		out = append(out, e.Name)
	}
	return out
}

func TestEntryStatesAreOrderedForReview(t *testing.T) {
	entries := []Entry{
		{Name: "a", State: policy.Allowed},
		{Name: "p", State: policy.Pending},
		{Name: "d", State: policy.Denied},
	}
	if got := NamesInState(entries, policy.Pending); len(got) != 1 || got[0] != "p" {
		t.Errorf("namesInState(pending) = %v, want [p]", got)
	}
}

func TestStatusCounts(t *testing.T) {
	// Status() reads the directory; exercise the counting through a real one.
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "a"), 0o755)
	os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o644)

	store, err := policy.Load(filepath.Join(t.TempDir(), "policy.json"), dir)
	if err != nil {
		t.Fatal(err)
	}
	m := &Manager{opts: Options{Dir: dir}, policy: store, started: time.Unix(0, 0).UTC()}
	counts := map[string]int{
		string(policy.Allowed): 0,
		string(policy.Denied):  0,
		string(policy.Pending): 0,
	}
	entries, err := m.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		counts[string(e.State)]++
	}
	if counts[string(policy.Pending)] != 2 {
		t.Errorf("pending = %d, want 2", counts[string(policy.Pending)])
	}
	kinds := map[string]string{}
	for _, e := range entries {
		kinds[e.Name] = e.Kind
	}
	if kinds["a"] != kindDir || kinds["f"] != kindFile {
		t.Errorf("kinds = %v, want a=dir f=file", kinds)
	}
}
