//go:build linux

package bpf

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"strings"
	"testing"

	ebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

func TestNameKey(t *testing.T) {
	key, err := nameKey("pdf")
	if err != nil {
		t.Fatal(err)
	}
	if got := string(key.Name[:4]); got != "pdf\x00" {
		t.Errorf("key starts with %q, want %q", got, "pdf\x00")
	}
	for i, b := range key.Name[3:] {
		if b != 0 {
			t.Fatalf("key byte %d = %#x, the whole tail must be zero padded", i+3, b)
		}
	}

	for _, bad := range []string{"", ".", "..", "a/b", "a\x00b", strings.Repeat("x", NameMax+1)} {
		if _, err := nameKey(bad); err == nil {
			t.Errorf("nameKey(%q) accepted", bad)
		}
	}
	if _, err := nameKey(strings.Repeat("x", NameMax)); err != nil {
		t.Errorf("a %d byte name is legal: %v", NameMax, err)
	}
}

// The kernel hands fexit and LSM programs their arguments as an untyped
// array, so a signature that drifted from the running kernel would be read
// as garbage instead of failing. Kernel BTF is world readable, so this is
// checked here without loading anything.
func kernelBTF(t *testing.T) *btf.Spec {
	t.Helper()
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		t.Skipf("kernel BTF not available: %v", err)
	}
	return spec
}

func TestHooksMatchRunningKernel(t *testing.T) {
	kernel := kernelBTF(t)
	spec, err := loadBpf()
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hooks {
		t.Run(h.prog, func(t *testing.T) {
			if err := validateHook(spec, kernel, h); err != nil {
				t.Errorf("does not match kernel %s: %v", h.target, err)
			}
		})
	}
}

// withDescription returns a copy of the object in which one program claims a
// different parameter list than it was compiled with.
func withDescription(t *testing.T, prog, desc string) *ebpf.CollectionSpec {
	t.Helper()
	spec, err := loadBpf()
	if err != nil {
		t.Fatal(err)
	}
	spec = spec.Copy()
	if desc == "" {
		delete(spec.Variables, prog+"_params")
		return spec
	}
	spec.Variables[prog+"_params"].Value = append([]byte(desc), 0)
	return spec
}

func TestValidateHookRejectsMismatch(t *testing.T) {
	kernel := kernelBTF(t)
	spec, err := loadBpf()
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		spec *ebpf.CollectionSpec
		h    hook
	}{
		{"missing kernel function", spec, hook{"sk_file_open", "bpf_lsm_no_such_hook_xyz", true, false}},
		{"program missing from object", spec, hook{"no_such_program", "bpf_lsm_file_open", true, false}},
		{"more arguments than the kernel function",
			withDescription(t, "sk_file_open", "struct file *file, int mask"), hook{"sk_file_open", "bpf_lsm_file_open", true, false}},
		{"fewer arguments than the kernel function",
			withDescription(t, "sk_path_link", "struct dentry *old_dentry"), hook{"sk_path_link", "bpf_lsm_path_link", true, false}},
		{"argument of a different struct type",
			withDescription(t, "sk_getattr", "struct file *path"), hook{"sk_getattr", "bpf_lsm_inode_getattr", true, false}},
		{"pointer where the kernel passes an integer",
			withDescription(t, "sk_follow_link", "struct dentry *dentry, struct inode *inode, struct inode *rcu"),
			hook{"sk_follow_link", "bpf_lsm_inode_follow_link", true, false}},
		{"a verdict slot an LSM hook does not have",
			withDescription(t, "sk_file_open", "struct file *file, int ret"), hook{"sk_file_open", "bpf_lsm_file_open", true, false}},
		{"the flags argument the LSM trampoline drops",
			withDescription(t, "sk_inode_rename", "struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir, struct dentry *new_dentry, unsigned int flags"),
			hook{"sk_inode_rename", "bpf_lsm_inode_rename", true, false}},
		{"no parameter description",
			withDescription(t, "sk_file_open", ""), hook{"sk_file_open", "bpf_lsm_file_open", true, false}},
		{"no return value slot on an fexit program",
			withDescription(t, "dents64_exit", "struct pt_regs *regs"), hook{"dents64_exit", "__x64_sys_getdents64", true, true}},
		{"struct passed by value",
			withDescription(t, "sk_file_open", "struct file file"), hook{"sk_file_open", "bpf_lsm_file_open", true, false}},
		{"unparseable description",
			withDescription(t, "sk_file_open", "), int ret"), hook{"sk_file_open", "bpf_lsm_file_open", true, false}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := validateHook(c.spec, kernel, c.h); err == nil {
				t.Errorf("%s against %s validated, want an error", c.h.prog, c.h.target)
			}
		})
	}
}

func TestDeclaredParams(t *testing.T) {
	spec, err := loadBpf()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]paramShape{
		"sk_file_open":    {{true, "file"}},
		"sk_getxattr":     {{true, "dentry"}, {true, ""}},
		"sk_notify":       {{true, "path"}, {false, ""}, {false, ""}},
		"sk_path_rename":  {{true, "path"}, {true, "dentry"}, {true, "path"}, {true, "dentry"}, {false, ""}},
		"sk_inode_rename": {{true, "inode"}, {true, "dentry"}, {true, "inode"}, {true, "dentry"}},
		"dents64_exit":    {{true, "pt_regs"}, {false, ""}},
	}
	for prog, want := range cases {
		got, err := declaredParams(spec, prog)
		if err != nil {
			t.Errorf("%s: %v", prog, err)
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: declared %v, want %v", prog, got, want)
		}
	}
}

// The compat and native getdents64 entry points have the same shape, so one
// validates against the other: the check is about shape, not about names.
func TestValidateHookAcceptsSameShape(t *testing.T) {
	kernel := kernelBTF(t)
	spec, err := loadBpf()
	if err != nil {
		t.Fatal(err)
	}
	if err := validateHook(spec, kernel, hook{"dents64_exit", "__ia32_sys_getdents64", false, true}); err != nil {
		t.Errorf("fexit on a same-shaped syscall entry rejected: %v", err)
	}
}

func TestEveryHookHasAProgram(t *testing.T) {
	seen := map[string]bool{}
	for _, h := range hooks {
		if seen[h.prog] {
			t.Errorf("hook %s listed twice", h.prog)
		}
		seen[h.prog] = true
		if len(h.prog) > 15 {
			t.Errorf("program name %q is longer than 15 characters", h.prog)
		}
	}
	// Every program in the object must be accounted for, otherwise one would
	// silently never be attached.
	spec, err := loadBpf()
	if err != nil {
		t.Fatal(err)
	}
	for name := range spec.Programs {
		if spec.Programs[name].SectionName == "license" {
			continue
		}
		if !seen[name] {
			t.Errorf("program %s exists in the object but is not in the hook list", name)
		}
	}
}

func TestEventOpNames(t *testing.T) {
	for op := OpList; op <= OpRename; op++ {
		if strings.HasPrefix(op.String(), "op(") {
			t.Errorf("op %d has no name", op)
		}
	}
	if OpList.String() != "list" || OpRename.String() != "rename" {
		t.Errorf("unexpected op names: %q, %q", OpList, OpRename)
	}
}

func TestDecodeEvent(t *testing.T) {
	var raw bpfEvent
	raw.Pid = 42
	raw.Tgid = 7
	raw.Op = uint32(OpOpen)
	raw.Count = 3
	copy(raw.Comm[:], "cat")
	copy(raw.Name[:], "secret-skill")

	var w bytes.Buffer
	if err := binary.Write(&w, binary.NativeEndian, raw); err != nil {
		t.Fatal(err)
	}
	buf := w.Bytes()

	ev, err := DecodeEvent(buf)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Pid != 42 || ev.Tgid != 7 || ev.Op != OpOpen || ev.Count != 3 || ev.Comm != "cat" || ev.Name != "secret-skill" {
		t.Errorf("decoded %+v", ev)
	}

	if _, err := DecodeEvent(buf[:len(buf)-1]); err == nil {
		t.Error("a truncated sample must be rejected")
	}
}

func TestUnavailableListsOnlyMissingHooks(t *testing.T) {
	s := &System{Hooks: []HookStatus{
		{Program: "a", Attached: true},
		{Program: "b", Error: "gone"},
	}}
	got := s.Unavailable()
	if len(got) != 1 || got[0].Program != "b" {
		t.Errorf("Unavailable() = %+v, want only b", got)
	}
}
