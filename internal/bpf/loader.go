//go:build linux

package bpf

import (
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	ebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// NameMax is the longest name an approval map key can hold (NAME_MAX).
const NameMax = 255

// Config mirrors struct cfg in skills.bpf.h.
type Config struct {
	TrustedTgid uint32
	WatchDev    uint32
	WatchIno    uint64
}

// EventOp is the kind of access an Event describes.
type EventOp uint32

const (
	OpList     EventOp = 1
	OpOpen     EventOp = 2
	OpGetattr  EventOp = 3
	OpReadlink EventOp = 4
	OpXattr    EventOp = 5
	OpStatfs   EventOp = 6
	OpNotify   EventOp = 7
	OpLink     EventOp = 8
	OpRename   EventOp = 9
)

func (op EventOp) String() string {
	switch op {
	case OpList:
		return "list"
	case OpOpen:
		return "open"
	case OpGetattr:
		return "stat"
	case OpReadlink:
		return "readlink"
	case OpXattr:
		return "xattr"
	case OpStatfs:
		return "statfs"
	case OpNotify:
		return "notify"
	case OpLink:
		return "link"
	case OpRename:
		return "rename"
	}
	return fmt.Sprintf("op(%d)", uint32(op))
}

// hook ties one program in the object to the kernel function it attaches to.
// Required hooks abort the load when they are missing or fail to attach; the
// others are reported as unavailable and the load continues.
type hook struct {
	prog     string
	target   string
	required bool
	// retSlot is set for fexit programs, whose context ends in the slot that
	// holds the return value. An LSM program gets exactly the arguments of
	// the bpf_lsm_* function it attaches to, which can differ from the
	// security_* hook: bpf_lsm_inode_rename() has no flags argument, and
	// none of them passes a verdict on.
	retSlot bool
}

var hooks = []hook{
	{"sk_file_open", "bpf_lsm_file_open", true, false},
	{"sk_getattr", "bpf_lsm_inode_getattr", true, false},
	{"sk_readlink", "bpf_lsm_inode_readlink", true, false},
	{"sk_follow_link", "bpf_lsm_inode_follow_link", false, false},
	{"sk_getxattr", "bpf_lsm_inode_getxattr", false, false},
	{"sk_listxattr", "bpf_lsm_inode_listxattr", false, false},
	{"sk_statfs", "bpf_lsm_sb_statfs", false, false},
	{"sk_notify", "bpf_lsm_path_notify", false, false},
	{"sk_path_link", "bpf_lsm_path_link", true, false},
	{"sk_inode_link", "bpf_lsm_inode_link", true, false},
	{"sk_path_rename", "bpf_lsm_path_rename", true, false},
	{"sk_inode_rename", "bpf_lsm_inode_rename", true, false},
	{"dents64_exit", "__x64_sys_getdents64", true, true},
	{"dents_exit", "__x64_sys_getdents", true, true},
	{"dents64_cx_exit", "__ia32_sys_getdents64", false, true},
	{"dents_cx_exit", "__ia32_compat_sys_getdents", false, true},
}

// HookStatus reports what is enforced on the running kernel.
type HookStatus struct {
	Program  string `json:"program"`
	Target   string `json:"target"`
	Required bool   `json:"required"`
	Attached bool   `json:"attached"`
	Error    string `json:"error,omitempty"`
}

// System is the loaded set of programs and maps.
type System struct {
	objs  bpfObjects
	links []link.Link

	Hooks []HookStatus
}

// Load checks the programs against the kernel's BTF, loads them, fills the
// approval map and attaches everything.
//
// Enforcement stays off until Enable is called, so a failed or partial load
// never hides anything.
func Load(cfg Config, approved []string) (*System, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("raising memlock rlimit: %w", err)
	}

	spec, err := loadBpf()
	if err != nil {
		return nil, err
	}

	// Kernel BTF is world readable: the check below needs no privileges and
	// runs before anything is loaded.
	kernel, err := btf.LoadKernelSpec()
	if err != nil {
		return nil, fmt.Errorf("loading kernel BTF: %w", err)
	}

	sys := &System{}
	// Programs that don't fit the running kernel are not loaded at all.
	for _, h := range hooks {
		st := HookStatus{Program: h.prog, Target: h.target, Required: h.required}
		if err := validateHook(spec, kernel, h); err != nil {
			if h.required {
				return nil, fmt.Errorf("hook %s: %w", h.prog, err)
			}
			st.Error = err.Error()
			delete(spec.Programs, h.prog)
		}
		sys.Hooks = append(sys.Hooks, st)
	}

	if err := spec.LoadAndAssign(&sys.objs, nil); err != nil {
		dumpVerifierLog(err)
		return nil, fmt.Errorf("loading eBPF objects: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			sys.Close()
		}
	}()

	if err := sys.objs.CfgMap.Put(uint32(0), bpfCfg{
		TrustedTgid: cfg.TrustedTgid,
		WatchDev:    cfg.WatchDev,
		WatchIno:    cfg.WatchIno,
	}); err != nil {
		return nil, fmt.Errorf("initialising cfg map: %w", err)
	}

	for _, name := range approved {
		if err := sys.Approve(name); err != nil {
			return nil, fmt.Errorf("approving %q: %w", name, err)
		}
	}

	for i := range sys.Hooks {
		st := &sys.Hooks[i]
		prog := sys.program(st.Program)
		if prog == nil {
			continue // did not validate, already reported
		}

		var (
			l   link.Link
			err error
		)
		if prog.Type() == ebpf.LSM {
			l, err = link.AttachLSM(link.LSMOptions{Program: prog})
		} else {
			l, err = link.AttachTracing(link.TracingOptions{Program: prog})
		}
		if err != nil {
			err = fmt.Errorf("attaching: %w", err)
			if st.Required {
				return nil, fmt.Errorf("hook %s: %w", st.Program, err)
			}
			st.Error = err.Error()
			continue
		}
		sys.links = append(sys.links, l)
		st.Attached = true
	}

	ok = true
	return sys, nil
}

// VerifierLogEnv names a file ("-": stderr) that receives the eBPF verifier's
// log when the kernel rejects a program. The loader's error only summarises it.
const VerifierLogEnv = "SKILLS_MNGR_VERIFIER_LOG"

func dumpVerifierLog(err error) {
	path := os.Getenv(VerifierLogEnv)
	if path == "" {
		return
	}
	var ve *ebpf.VerifierError
	if !errors.As(err, &ve) {
		return
	}
	var w io.Writer = os.Stderr
	if path != "-" {
		f, ferr := os.Create(path)
		if ferr != nil {
			return
		}
		defer f.Close()
		w = f
	}
	for _, line := range ve.Log {
		fmt.Fprintln(w, line)
	}
}

func (s *System) program(name string) *ebpf.Program {
	switch name {
	case "sk_file_open":
		return s.objs.SkFileOpen
	case "sk_getattr":
		return s.objs.SkGetattr
	case "sk_readlink":
		return s.objs.SkReadlink
	case "sk_follow_link":
		return s.objs.SkFollowLink
	case "sk_getxattr":
		return s.objs.SkGetxattr
	case "sk_listxattr":
		return s.objs.SkListxattr
	case "sk_statfs":
		return s.objs.SkStatfs
	case "sk_notify":
		return s.objs.SkNotify
	case "sk_path_link":
		return s.objs.SkPathLink
	case "sk_inode_link":
		return s.objs.SkInodeLink
	case "sk_path_rename":
		return s.objs.SkPathRename
	case "sk_inode_rename":
		return s.objs.SkInodeRename
	case "dents64_exit":
		return s.objs.Dents64Exit
	case "dents_exit":
		return s.objs.DentsExit
	case "dents64_cx_exit":
		return s.objs.Dents64CxExit
	case "dents_cx_exit":
		return s.objs.DentsCxExit
	}
	return nil
}

// Enable turns enforcement on. While it is off every program returns
// immediately without changing anything.
func (s *System) Enable() error { return s.setCfg(func(c *bpfCfg) { c.Enabled = 1 }) }

// Disable turns enforcement off.
func (s *System) Disable() error { return s.setCfg(func(c *bpfCfg) { c.Enabled = 0 }) }

// SetWatched switches the watched directory, e.g. after it was replaced.
func (s *System) SetWatched(dev uint32, ino uint64) error {
	return s.setCfg(func(c *bpfCfg) { c.WatchDev = dev; c.WatchIno = ino })
}

func (s *System) setCfg(change func(*bpfCfg)) error {
	var c bpfCfg
	if err := s.objs.CfgMap.Lookup(uint32(0), &c); err != nil {
		return fmt.Errorf("reading cfg map: %w", err)
	}
	change(&c)
	if err := s.objs.CfgMap.Put(uint32(0), &c); err != nil {
		return fmt.Errorf("updating cfg map: %w", err)
	}
	return nil
}

// Approve makes a top-level entry of the watched directory visible.
func (s *System) Approve(name string) error {
	key, err := nameKey(name)
	if err != nil {
		return err
	}
	return s.objs.Visible.Put(key, uint32(1))
}

// Revoke hides a top-level entry again.
func (s *System) Revoke(name string) error {
	key, err := nameKey(name)
	if err != nil {
		return err
	}
	err = s.objs.Visible.Delete(key)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}

// Events returns the ring buffer the programs report access attempts on.
func (s *System) Events() *ebpf.Map { return s.objs.Events }

// Unavailable lists the hooks that are not being enforced.
func (s *System) Unavailable() []HookStatus {
	var out []HookStatus
	for _, h := range s.Hooks {
		if !h.Attached {
			out = append(out, h)
		}
	}
	return out
}

// Close detaches every program. The kernel drops the maps with them.
func (s *System) Close() error {
	var firstErr error
	for _, l := range s.links {
		if err := l.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	s.links = nil
	if err := s.objs.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

func nameKey(name string) (bpfNameKey, error) {
	var key bpfNameKey
	if name == "" || name == "." || name == ".." || len(name) > NameMax {
		return key, fmt.Errorf("invalid name %q: must be a single file name of 1 to %d bytes", name, NameMax)
	}
	for _, b := range []byte(name) {
		if b == 0 || b == '/' {
			return key, fmt.Errorf("invalid name %q: must not contain NUL or '/'", name)
		}
	}
	copy(key.Name[:], name)
	return key, nil
}

// paramShape is what a program expects to find in one argument slot.
type paramShape struct {
	isPtr      bool
	structName string // pointed-to struct for pointers to a struct
}

// validateHook checks that the arguments a program reads line up with the
// kernel function it attaches to.
//
// fexit and LSM programs get the target's arguments as an untyped array and
// the kernel does not check them against the target's BTF. A mismatch would
// silently turn into reads of unrelated kernel objects, so every program
// carries a description of its typed parameters - see TYPED_PROG in
// skills.bpf.c - and that description is compared with the running kernel's
// BTF before anything is loaded.
func validateHook(spec *ebpf.CollectionSpec, kernel *btf.Spec, h hook) error {
	if _, ok := spec.Programs[h.prog]; !ok {
		return errors.New("program missing from object")
	}

	params, err := declaredParams(spec, h.prog)
	if err != nil {
		return err
	}
	args := params
	if h.retSlot {
		// The last parameter is the return value slot, so there has to be
		// at least one real argument in front of it.
		if len(params) < 2 {
			return errors.New("declares no arguments")
		}
		ret := params[len(params)-1]
		if ret.isPtr || ret.structName != "" {
			return errors.New("last parameter must be the integer return value slot")
		}
		args = params[:len(params)-1]
	}

	var fn *btf.Func
	if err := kernel.TypeByName(h.target, &fn); err != nil {
		return fmt.Errorf("kernel function %s not found: %w", h.target, err)
	}
	kproto, ok := stripQualifiers(fn.Type).(*btf.FuncProto)
	if !ok {
		return fmt.Errorf("%s has no function prototype in kernel BTF", h.target)
	}

	if len(args) != len(kproto.Params) {
		return fmt.Errorf("declares %d arguments, kernel %s takes %d",
			len(args), h.target, len(kproto.Params))
	}
	for i, kp := range kproto.Params {
		kptr, kname := pointerTo(kp.Type)
		if want := args[i]; kptr != want.isPtr || kname != want.structName {
			return fmt.Errorf("argument %d is %s here but %s in kernel %s",
				i, want.describe(), describe(kptr, kname), h.target)
		}
	}
	return nil
}

func (p paramShape) describe() string {
	if !p.isPtr {
		return "an integer"
	}
	if p.structName == "" {
		return "a pointer to a non-struct type"
	}
	return "a pointer to struct " + p.structName
}

// declaredParams returns the typed parameters a program was compiled with,
// read from the string TYPED_PROG placed in .rodata.
func declaredParams(spec *ebpf.CollectionSpec, prog string) ([]paramShape, error) {
	v, ok := spec.Variables[prog+"_params"]
	if !ok {
		return nil, errors.New("program has no parameter description")
	}
	desc := cstring(v.Value)
	if desc == "" {
		return nil, errors.New("program has an empty parameter description")
	}

	var out []paramShape
	for _, p := range strings.Split(desc, ",") {
		m := paramDecl.FindStringSubmatch(strings.Join(strings.Fields(p), " "))
		if m == nil {
			return nil, fmt.Errorf("cannot read parameter %q of the description %q", p, desc)
		}
		typ, name := m[1], m[3]
		isPtr := m[2] != ""
		shape := paramShape{isPtr: isPtr}
		switch {
		case strings.HasPrefix(typ, "struct "):
			if !isPtr {
				return nil, fmt.Errorf("parameter %s is a struct passed by value", name)
			}
			shape.structName = strings.TrimPrefix(typ, "struct ")
		case !isPtr && scalarTypes[typ]:
			// an integer argument such as a mask or the return value slot
		case isPtr:
			// a pointer to something that is not a struct, e.g. const char *
		default:
			return nil, fmt.Errorf("parameter %s has unsupported type %q", name, typ)
		}
		out = append(out, shape)
	}
	return out, nil
}

// paramDecl splits a parameter declaration into type, stars and name, e.g.
// "struct file *file" or "__u32 flags".
var paramDecl = regexp.MustCompile(`^(.+?)[ \t]*(\**)[ \t]*([A-Za-z_]\w*)$`)

// scalarTypes are the by-value argument types a hook may declare.
var scalarTypes = map[string]bool{
	"int": true, "long": true, "__s32": true, "__s64": true,
	"__u32": true, "__u64": true, "bool": true,
}

// pointerTo reports whether a type is a pointer and names the struct it
// points to, if any.
func pointerTo(t btf.Type) (isPtr bool, name string) {
	ptr, ok := stripQualifiers(t).(*btf.Pointer)
	if !ok {
		return false, ""
	}
	if named, ok := stripQualifiers(ptr.Target).(*btf.Struct); ok {
		return true, named.Name
	}
	return true, ""
}

func stripQualifiers(t btf.Type) btf.Type {
	for {
		switch v := t.(type) {
		case *btf.Typedef:
			t = v.Type
		case *btf.Volatile:
			t = v.Type
		case *btf.Const:
			t = v.Type
		case *btf.Restrict:
			t = v.Type
		case *btf.TypeTag:
			t = v.Type
		default:
			return t
		}
	}
}

func describe(isPtr bool, name string) string {
	switch {
	case !isPtr:
		return "not a pointer"
	case name == "":
		return "a pointer to a non-struct type"
	}
	return "a pointer to struct " + name
}
