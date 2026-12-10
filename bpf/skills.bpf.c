//go:build ignore

/*
 * skills-mngr eBPF programs.
 *
 * A single directory (the "watched directory", e.g. ~/.agents/skills) holds
 * one entry per skill. Every top-level entry of it is invisible to every
 * process until the user approves its name: the name is then put into the
 * `visible` hash map by the manager daemon. Anything not in the map is
 * hidden, so newly installed skills start out hidden without any
 * synchronisation.
 *
 * Enforcement happens in two places:
 *
 *   - LSM programs make hidden entries unreachable by path (open, stat,
 *     readlink, xattr, statfs, notify marks) and stop them from being moved
 *     or hard-linked out of the watched directory. These paths are
 *     race-free: the denial happens before the operation completes.
 *
 *   - fexit programs on the getdents(2) variants rewrite the listing the
 *     kernel just produced, removing hidden entries from the user buffer.
 *     The kernel has already written the full listing by then, so this is
 *     not a boundary against a process that deliberately races another
 *     thread against the rewrite - see README.
 *
 * The manager daemon is exempt (by thread group id): it needs the full view
 * to present the list to the user.
 *
 * Fail-open rules: nothing is filtered while cfg.enabled is 0 or the cfg map
 * entry is missing. A listing that cannot be rewritten is blanked (the caller
 * gets "." entries only) rather than returned with hidden names in it.
 */
#include "vmlinux_min.h"

#include "bpf_helpers.h"
#include "bpf_core_read.h"
#include "bpf_tracing.h"

#include "skills.bpf.h"

char __license[] SEC("license") = "Dual BSD/GPL";

/*
 * Declares an eBPF program together with a description of the typed parameters
 * it expects, kept as a string in .rodata.
 *
 * fexit and LSM programs receive their arguments as an untyped u64 array,
 * and the kernel does not check them against the target's prototype. The
 * entry function's own BTF only says "(u64 *ctx)", so this string is the
 * only place the parameter types survive compilation. It is stringified from
 * the very same tokens as the function, so it cannot drift from the code; the
 * loader compares it with the kernel function's BTF before loading anything.
 *
 * For an fexit program the last parameter is the slot that holds the return
 * value of the target; an LSM program gets exactly the arguments of the
 * bpf_lsm_* function it attaches to.
 */
#define TYPED_PROG(prog, sec, ...)						   \
	const char prog##_params[] SEC(".rodata") = #__VA_ARGS__;		   \
	int prog(unsigned long long *ctx);					   \
	static __always_inline int ____##prog(unsigned long long *ctx,       \
					      __VA_ARGS__);			   \
	_Pragma("GCC diagnostic push")					   \
	_Pragma("GCC diagnostic ignored \"-Wint-conversion\"")		   \
	__attribute__((section(sec), used)) int prog(unsigned long long *ctx)  \
	{                                                                     \
		return ____##prog(___bpf_ctx_cast(__VA_ARGS__));                 \
	}                                                                     \
	_Pragma("GCC diagnostic pop")					   \
	static __always_inline int ____##prog(unsigned long long *ctx, __VA_ARGS__)

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct cfg);
} cfg_map SEC(".maps");

/* Names of approved top-level entries. Absent = hidden. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct name_key);
	__type(value, __u32);
} visible SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

/* Never read. Referencing struct event from a data section makes clang emit
 * BTF for it, which bpf2go needs to generate the Go type that decodes the
 * ring buffer samples. */
const struct event event_type_anchor SEC(".rodata") = {};

/* One record is read into a buffer of this size, and a listing that cannot
 * be rewritten is wiped in pieces of it. */
#define CHUNK 2048

/* Longest ancestor chain walked from a dentry. */
#define MAX_DEPTH 64

#define ENOENT 2
#define EOVERFLOW 75

/* Upper bound on one dirent record: header + NAME_MAX + NUL + alignment. */
#define MAX_REC 320
/* All lengths up to MAX_REC, and nothing above: what the buffers here hold. */
#define RECLEN_MASK 0x1ff
/* Records one bpf_loop() can examine; the most an API allows for. */
#define MAX_RECORDS 8192
/* Wiping a listing reaches the first MAX_CHUNKS pieces, i.e. 16 MiB. A
 * bpf_loop() runs at most this many times. */
#define MAX_CHUNKS 8192
/* Largest d_reclen that keeps 8-byte alignment. */
#define RECLIM_MAX 65528
/* Size of the "." records that fill a hole no approved record can absorb. */
#define PAD_MAX 32760
#define MAX_PADS (MAX_CHUNKS * CHUNK / PAD_MAX + 2)
#define DT_DIR 4

static __always_inline struct cfg *get_cfg(void)
{
	__u32 zero = 0;
	struct cfg *c = bpf_map_lookup_elem(&cfg_map, &zero);

	if (!c || !c->enabled)
		return NULL;
	return c;
}

static __always_inline int caller_trusted(const struct cfg *c)
{
	return (__u32)(bpf_get_current_pid_tgid() >> 32) == c->trusted_tgid;
}

static __always_inline void report(__u32 op, __u32 count, const __u8 *name)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	__u64 id;

	if (!e)
		return;
	id = bpf_get_current_pid_tgid();
	e->ts_ns = bpf_ktime_get_ns();
	e->pid = (__u32)id;
	e->tgid = (__u32)(id >> 32);
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->op = op;
	e->count = count;
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	__builtin_memcpy(e->name, name, sizeof(e->name));
	bpf_ringbuf_submit(e, 0);
}

/* Is the NUL-terminated kernel string @name approved? *@key receives the
 * NUL-padded name so callers can report it. */
static __always_inline int name_approved(const void *name, struct name_key *key)
{
	__builtin_memset(key, 0, sizeof(*key));
	if (!name)
		return 0;
	if (bpf_probe_read_kernel_str(key->name, sizeof(key->name), name) < 0)
		return 0;
	return bpf_map_lookup_elem(&visible, key) != NULL;
}

/* Returns 1 when @d, or an ancestor of it, is an entry directly inside the
 * watched directory whose name has not been approved. *@key then holds that
 * name. Returns 0 when the path is unrelated or approved.
 *
 * The d_parent chain never leaves the owning superblock, so paths on other
 * filesystems are rejected with a single load. */
static __always_inline int dentry_hidden(struct dentry *d, const struct cfg *c,
					 struct name_key *key)
{
	__u32 i;

	if (!d || d->d_sb->s_dev != c->watch_dev)
		return 0;

	for (i = 0; i < MAX_DEPTH && d; i++) {
		struct dentry *parent = d->d_parent;
		struct inode *pino = parent->d_inode;

		if (pino && pino->i_ino == c->watch_ino)
			return !name_approved(BPF_CORE_READ(d, d_name.name), key);
		if (parent == d)
			break;
		d = parent;
	}
	return 0;
}

/* Does the fd refer to the watched directory? Resolved through the current
 * task's fd table, the same lookup the kernel itself does for fdget(). */
static __always_inline int fd_is_watched(__u32 fd, const struct cfg *c)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	struct files_struct *files;
	struct fdtable *fdt;
	struct file *f;
	__u64 addr;

	if (!task)
		return 0;
	files = BPF_CORE_READ(task, files);
	if (!files)
		return 0;
	fdt = BPF_CORE_READ(files, fdt);
	if (!fdt)
		return 0;
	if (fd >= BPF_CORE_READ(fdt, max_fds))
		return 0;
	addr = (__u64)BPF_CORE_READ(fdt, fd) + fd * 8;
	if (bpf_probe_read_kernel(&f, sizeof(f), (void *)addr))
		return 0;
	if (!f)
		return 0;
	if (BPF_CORE_READ(f, f_path.dentry, d_sb, s_dev) != c->watch_dev)
		return 0;
	return BPF_CORE_READ(f, f_path.dentry, d_inode, i_ino) == c->watch_ino;
}

/*
 * Directory listing rewrite.
 *
 * A program attached with fexit cannot change the return value of its target,
 * so the number of bytes the kernel wrote has to stay as it is. The approved
 * records are compacted towards the start of the user buffer, and the hole
 * that leaves at the end is closed in a way callers do not notice:
 *
 *   - the last approved record grows: its d_reclen swallows the hole, and its
 *     d_off becomes the one of the last record the kernel produced, so that a
 *     caller resuming from that position continues in the right place;
 *   - a hole too large for a 16-bit d_reclen (over ~64 KiB of hidden records
 *     in a single call) is filled with records named ".".
 *
 * Kept records only ever move towards lower addresses: one that has to move
 * is read in first, and it is then written below where it came from, so
 * nothing still needed is overwritten.
 *
 * A listing that cannot be rewritten (unreadable buffer, records that are not
 * what the kernel writes) is blanked rather than handed back as it is: the
 * caller then finds "." entries only.
 *
 * Every loop here is a bpf_loop(). The verifier examines a callback once and
 * then replays it until the state it starts from stops changing, so this is
 * what keeps its work independent of the number of records; a plain loop over
 * them does not fit its budget. The callbacks return 0 to go on to the next
 * iteration and 1 to stop, as bpf_loop() requires.
 */
struct scrub_ctx {
	__u64 dirp;		/* user buffer the kernel filled */
	__u32 total;		/* bytes in [dirp, dirp + total) */
	__u32 rd;		/* next record of the original listing */
	__u32 wr;		/* where the next approved record goes */
	__u32 dropped;		/* hidden records found */
	__u32 failed;
	__u32 last_reclen;	/* d_reclen of the last approved record */
	__u64 last_off;		/* d_off of the last record the kernel produced */
	__u8 last_type;		/* d_type of the last approved record (legacy layouts) */
	__u64 ino;		/* inode of the watched directory, for the "." records */
	__u32 pad_from;		/* where the "." records start */
	__u32 pad_to;		/* where they have to end */
	struct name_key first;	/* first hidden name */
};

/*
 * Everything a listing rewrite needs, one copy per CPU. fexit programs run
 * with preemption disabled, so the copy of the CPU they are on cannot be
 * reused underneath them.
 *
 * The state lives here rather than on the stack on purpose. The verifier
 * tracks the scalars a program stores in aligned stack slots exactly, so an
 * offset that grows with every record would look different on every replay
 * of the callback and the replaying would never end. Map memory it does not
 * track at all.
 */
struct work {
	struct scrub_ctx sc;
	__u8 buf[CHUNK];	/* the record being examined */
	__u8 zero[CHUNK];	/* never written: source of zeroes */
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct work);
} work_map SEC(".maps");

static __always_inline struct work *get_work(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&work_map, &zero);
}

/*
 * One bpf_loop() iteration for a given on-wire dirent layout. It handles one
 * record: reads it in, then either erases it where it lies, or - once hidden
 * records have opened a hole before it - writes it out at wr, the place it
 * takes once that hole is gone.
 *
 * NAME_OFF:    offset of d_name[] inside the record
 * RECLEN_OFF:  offset of the u16 d_reclen
 * OFF_OFF:     offset of d_off
 * OFF_TYPE:    __u64 or __u32, the width of d_off
 * TYPE_AT_END: the d_type byte sits at reclen - 1 instead of before d_name
 *
 * The state is fetched from the per-CPU area rather than taken from the
 * context: bpf_loop() only accepts a stack address as context, and the state
 * must not live on the stack (see struct work).
 */
#define DEFINE_RECORD(fn, NAME_OFF, RECLEN_OFF, OFF_OFF, OFF_TYPE, TYPE_AT_END)  \
static int fn(__u32 index, void *ctx)                                             \
{                                                                                 \
	__u32 reclen = 0, ok, len;                                                \
	__u64 next, rd;                                                           \
	__u8 *rec, *zer;                                                          \
	struct work *w;                                                           \
	struct scrub_ctx *sc;                                                     \
	struct name_key key;                                                      \
                                                                                  \
	w = get_work();                                                           \
	if (!w)                                                                   \
		return 1;                                                         \
	sc = &w->sc;                                                              \
	rec = w->buf;                                                             \
	zer = w->zero;                                                            \
                                                                                  \
	rd = sc->rd;                                                              \
	if (rd >= sc->total)                                                      \
		return 1;                                                         \
                                                                                  \
	/* d_reclen first, so that the record is read exactly. Reading a        \
	 * fixed amount could run past the end of the buffer, and the whole       \
	 * read would fail. */                                                     \
	if (bpf_probe_read_user(&reclen, 2,                                       \
				(void *)(sc->dirp + rd + (RECLEN_OFF))))      \
		goto fail;                                                        \
	/* Smallest legal record: header, one name character, NUL. */             \
	if (reclen < (NAME_OFF) + 2 || reclen > MAX_REC)                         \
		goto fail;                                                        \
	next = rd + reclen;                                                       \
	/* A record continuing past what the kernel wrote is not something       \
	 * the kernel wrote. */                                                    \
	if (next > sc->total)                                                     \
		goto fail;                                                        \
	if (bpf_probe_read_user(rec, reclen, (void *)(sc->dirp + rd)))           \
		goto fail;                                                        \
                                                                                  \
	__builtin_memset(&key, 0, sizeof(key));                                   \
	if (bpf_probe_read_kernel_str(key.name, sizeof(key.name),                \
				       rec + (NAME_OFF)) < 0)                     \
		goto fail;                                                        \
	sc->last_off = *(OFF_TYPE *)(rec + (OFF_OFF));                            \
	ok = bpf_map_lookup_elem(&visible, &key) != NULL;                         \
	/* The directory and its parent are always listed. */                     \
	if (key.name[0] == '.' &&                                                 \
	    (key.name[1] == 0 || (key.name[1] == '.' && key.name[2] == 0)))        \
		ok = 1;                                                          \
	/* The verifier remembers the range of a register, not of a variable:    \
	 * reclen was spilled and reloaded around the calls above, and clang      \
	 * would hand the old copy to the next call. Derive a value of its own     \
	 * from it and bound that where it serves as a size. The mask leaves       \
	 * every length a record can have alone. */                                \
	len = reclen & RECLEN_MASK;                                               \
	if (len < (NAME_OFF) + 2)                                                 \
		goto fail;                                                        \
                                                                                  \
	if (ok) {                                                                 \
		/* Until the first hidden record every approved record is already \
		 * where it belongs. */                                             \
		if (sc->dropped &&                                                   \
		    bpf_probe_write_user((void *)(sc->dirp + sc->wr), rec, len))     \
			goto fail;                                                   \
		sc->wr += len;                                                       \
		sc->last_reclen = len;                                               \
		if (TYPE_AT_END)                                                     \
			sc->last_type = rec[len - 1];                                \
	} else {                                                                  \
		/* Erase it where it lies. */                                        \
		if (bpf_probe_write_user((void *)(sc->dirp + rd), zer, len))         \
			goto fail;                                                   \
		if (!sc->dropped)                                                    \
			__builtin_memcpy(sc->first.name, key.name,                  \
					 sizeof(key.name));                            \
		sc->dropped++;                                                       \
	}                                                                         \
	sc->rd = (__u32)next;                                                     \
	return 0;                                                                 \
                                                                                  \
fail:                                                                            \
	sc->failed = 1;                                                           \
	return 1;                                                                 \
}

/* struct linux_dirent64: u64 d_ino, s64 d_off, u16 d_reclen, u8 d_type, name */
DEFINE_RECORD(record_dirent64, 19, 16, 8, __u64, 0)
/* struct linux_dirent (64-bit): u64 d_ino, u64 d_off, u16 d_reclen, name, d_type */
DEFINE_RECORD(record_dirent, 18, 16, 8, __u64, 1)
/* struct compat_linux_dirent (32-bit): u32 d_ino, u32 d_off, u16 d_reclen, name, d_type */
DEFINE_RECORD(record_compat_dirent, 10, 8, 4, __u32, 1)

/* One bpf_loop() iteration: zeroes one piece of [rd, total) of a listing
 * that cannot be rewritten, or of what is left of one that was too long. */
static int blank_chunk(__u32 index, void *ctx)
{
	__u32 chunk;
	__u8 *zer;
	struct work *w;
	struct scrub_ctx *sc;

	w = get_work();
	if (!w)
		return 1;
	sc = &w->sc;
	zer = w->zero;

	if (sc->rd >= sc->total)
		return 1;
	chunk = sc->total - sc->rd;
	if (chunk > CHUNK)
		chunk = CHUNK;
	/* Non-zero because rd < total, but the verifier cannot tell, and a
	 * zero-sized copy is rejected. */
	if (!chunk)
		return 1;
	if (bpf_probe_write_user((void *)(sc->dirp + sc->rd), zer, chunk)) {
		sc->failed = 1;
		return 1;
	}
	sc->rd += chunk;
	return 0;
}

/*
 * One bpf_loop() iteration writing a single "." record into
 * [pad_from, pad_to). Each record is as large as a 16-bit d_reclen allows;
 * the last one is kept big enough to be a record of its own. Only the header
 * is written: whatever is in the body of the record is skipped along with
 * it, and holds no hidden name.
 *
 * WIDE is the width of d_ino and d_off; the other parameters are as in
 * DEFINE_RECORD().
 */
#define DEFINE_PADS(fn, NAME_OFF, RECLEN_OFF, OFF_OFF, WIDE, MIN_REC, TYPE_AT_END) \
static int fn(__u32 index, void *ctx)                                             \
{                                                                                 \
	__u32 p, n, left, pad_to;                                                 \
	__u64 off, ino;                                                           \
	__u16 reclen, dot = 0x2e /* "." NUL */;                                   \
	__u8 dtype = DT_DIR;                                                      \
	__u64 dirp;                                                               \
	struct work *w;                                                           \
	struct scrub_ctx *sc;                                                     \
                                                                                  \
	w = get_work();                                                           \
	if (!w)                                                                   \
		return 1;                                                         \
	sc = &w->sc;                                                              \
	dirp = sc->dirp;                                                          \
	pad_to = sc->pad_to;                                                      \
	off = sc->last_off;                                                       \
	ino = sc->ino;                                                            \
                                                                                  \
	p = sc->pad_from;                                                         \
	if (p >= pad_to)                                                          \
		return 1;                                                           \
	n = pad_to - p;                                                           \
	if (n > PAD_MAX)                                                          \
		n = PAD_MAX;                                                      \
	left = pad_to - p - n;                                                    \
	if (left && left < (MIN_REC))                                             \
		n -= (MIN_REC) - left;                                             \
	reclen = (__u16)n;                                                        \
	bpf_probe_write_user((void *)(dirp + p), &ino, (WIDE));                   \
	bpf_probe_write_user((void *)(dirp + p + (OFF_OFF)), &off, (WIDE));       \
	bpf_probe_write_user((void *)(dirp + p + (RECLEN_OFF)), &reclen, 2);      \
	bpf_probe_write_user((void *)(dirp + p + (NAME_OFF)), &dot, 2);           \
	if (TYPE_AT_END)                                                          \
		bpf_probe_write_user((void *)(dirp + p + n - 1), &dtype, 1);       \
	else                                                                       \
		bpf_probe_write_user((void *)(dirp + p + (NAME_OFF) - 1),          \
				     &dtype, 1);                                    \
	sc->pad_from = p + n;                                                     \
	return 0;                                                                 \
}

DEFINE_PADS(pads_dirent64, 19, 16, 8, 8, 24, 0)
DEFINE_PADS(pads_dirent, 18, 16, 8, 8, 24, 1)
DEFINE_PADS(pads_compat_dirent, 10, 8, 4, 4, 16, 1)

/*
 * Filters the listing a getdents(2) variant has just written.
 *
 * The trailing parameters describe the record layout like DEFINE_PADS()
 * above; they are always literals, so they fold away when this is inlined.
 */
static __always_inline void scrub_dirents(unsigned long long *ctx,
					  int (*record)(__u32 index, void *ctx),
					  int (*pads)(__u32 index, void *ctx),
					  const __u32 reclen_off, const __u32 off_off,
					  const __u32 wide, const __u32 min_rec,
					  const __u32 type_at_end, const bool compat)
{
	struct cfg *c = get_cfg();
	struct scrub_ctx *sc;
	struct pt_regs *regs;
	__u32 fd, total, end, ext, rem, zero = 0;
	__u64 dirp, last, off;
	__u16 reclen;
	__u8 dtype = DT_DIR;
	long ret;

	/* ctx[0] is the struct pt_regs of the syscall's caller, ctx[1] its
	 * return value. Both are read-only. */
	ret = (long)ctx[1];

	if (!c || ret <= 0 || caller_trusted(c))
		return;
	regs = (struct pt_regs *)ctx[0];
	if (!regs)
		return;
	/* The native and i386 syscall wrappers use different registers. */
	if (compat) {
		fd = (__u32)BPF_CORE_READ(regs, bx);
		dirp = (__u32)BPF_CORE_READ(regs, cx);
	} else {
		fd = (__u32)BPF_CORE_READ(regs, di);
		dirp = BPF_CORE_READ(regs, si);
	}
	if (!dirp || !fd_is_watched(fd, c))
		return;
	sc = &get_work()->sc;
	if (!sc)
		return;
	__builtin_memset(sc, 0, sizeof(*sc));

	total = (__u32)ret;
	sc->dirp = dirp;
	sc->ino = c->watch_ino;
	sc->total = total;
	bpf_loop(MAX_RECORDS, record, &zero, 0);
	if (sc->failed)
		goto blank;

	end = sc->rd;
	if (end < total) {
		/* More records than one pass runs: the rest of the listing is
		 * dropped. Beyond MAX_CHUNKS pieces nothing can be wiped, and
		 * the listing goes on from there. Nothing to do about that. */
		bpf_loop(MAX_CHUNKS, blank_chunk, &zero, 0);
		end = sc->rd;
	} else if (!sc->dropped) {
		return;	/* nothing was hidden: the buffer has not been touched */
	}

	/* [wr, end) held the hidden records and is not needed any more: they
	 * have been erased where they lay, and all that is left there are stale
	 * copies of approved records. Close the hole. */
	sc->pad_from = sc->wr;
	sc->pad_to = sc->wr;
	if (sc->wr) {
		/* The last approved record absorbs as much of the hole as its
		 * d_reclen can express. Whatever is left becomes "." records,
		 * and the last of them has to be a valid record on its own. */
		ext = end - sc->wr;
		if (ext > RECLIM_MAX - sc->last_reclen)
			ext = RECLIM_MAX - sc->last_reclen;
		rem = end - sc->wr - ext;
		if (rem && rem < min_rec) {
			ext -= min_rec - rem;
			rem = min_rec;
		}
		last = dirp + sc->wr - sc->last_reclen;
		reclen = (__u16)(sc->last_reclen + ext);
		off = sc->last_off;
		bpf_probe_write_user((void *)(last + reclen_off), &reclen, 2);
		bpf_probe_write_user((void *)(last + off_off), &off, wide);
		if (type_at_end) {
			dtype = sc->last_type;
			bpf_probe_write_user((void *)(last + reclen - 1), &dtype, 1);
		}
		sc->pad_from = sc->wr + ext;
	} else {
		/* Nothing was approved: the whole listing becomes "." entries. */
		sc->pad_from = 0;
	}
	sc->pad_to = end;
	goto fill;

blank:
	/* Wipe as much of the listing as the pieces reach, then fill that. */
	sc->rd = 0;
	sc->failed = 0;
	bpf_loop(MAX_CHUNKS, blank_chunk, &zero, 0);
	sc->pad_from = 0;
	sc->pad_to = sc->rd;

fill:
	bpf_loop(MAX_PADS, pads, &zero, 0);
	report(EV_LIST, sc->dropped, sc->first.name);
}

/* ctx[1] is the return value slot: a 1-argument target has it at index 1. */
TYPED_PROG(dents64_exit, "fexit/__x64_sys_getdents64", struct pt_regs *regs, long ret)
{
	scrub_dirents(ctx, record_dirent64, pads_dirent64, 16, 8, 8, 24, 0, 0);
	return 0;
}

TYPED_PROG(dents_exit, "fexit/__x64_sys_getdents", struct pt_regs *regs, long ret)
{
	scrub_dirents(ctx, record_dirent, pads_dirent, 16, 8, 8, 24, 1, 0);
	return 0;
}

/* 32-bit (int 0x80 / sysenter) callers. */
TYPED_PROG(dents64_cx_exit, "fexit/__ia32_sys_getdents64", struct pt_regs *regs, long ret)
{
	scrub_dirents(ctx, record_dirent64, pads_dirent64, 16, 8, 8, 24, 0, 1);
	return 0;
}

TYPED_PROG(dents_cx_exit, "fexit/__ia32_compat_sys_getdents", struct pt_regs *regs, long ret)
{
	scrub_dirents(ctx, record_compat_dirent, pads_compat_dirent, 8, 4, 4, 16, 1, 1);
	return 0;
}

/*
 * LSM programs.
 *
 * Each returns 0, which lets the access proceed the way it would have
 * without it, or -ENOENT for a hidden entry. An int hook runs all of its
 * programs unless one of them returns an error, so there is no verdict to
 * pass on: the context is just the arguments of the bpf_lsm_* function.
 */

static __always_inline int guard_dentry(struct dentry *d, __u32 op)
{
	struct cfg *c = get_cfg();
	struct name_key key = {};

	if (!c || caller_trusted(c))
		return 0;
	if (dentry_hidden(d, c, &key)) {
		report(op, 1, key.name);
		return -ENOENT;
	}
	return 0;
}

static __always_inline int guard_path(const struct path *p, __u32 op)
{
	return guard_dentry(p->dentry, op);
}

/* open()/openat()/openat2()/creat(), execve(), and kernel-internal opens. */
TYPED_PROG(sk_file_open, "lsm/file_open", struct file *file)
{
	return guard_dentry(file->f_path.dentry, EV_OPEN);
}

/* stat()/lstat()/fstat()/statx(). */
TYPED_PROG(sk_getattr, "lsm/inode_getattr", struct path *path)
{
	return guard_path(path, EV_GETATTR);
}

TYPED_PROG(sk_readlink, "lsm/inode_readlink", struct dentry *dentry)
{
	return guard_dentry(dentry, EV_READLINK);
}

/* Following a hidden symlink would disclose its target. */
TYPED_PROG(sk_follow_link, "lsm/inode_follow_link", struct dentry *dentry, struct inode *inode,
	     bool rcu)
{
	return guard_dentry(dentry, EV_READLINK);
}

TYPED_PROG(sk_getxattr, "lsm/inode_getxattr", struct dentry *dentry, const char *name)
{
	return guard_dentry(dentry, EV_XATTR);
}

TYPED_PROG(sk_listxattr, "lsm/inode_listxattr", struct dentry *dentry)
{
	return guard_dentry(dentry, EV_XATTR);
}

TYPED_PROG(sk_statfs, "lsm/sb_statfs", struct dentry *dentry)
{
	return guard_dentry(dentry, EV_STATFS);
}

/* inotify_add_watch()/fanotify_mark(). */
TYPED_PROG(sk_notify, "lsm/path_notify", struct path *path, __u64 mask, __u32 obj_type)
{
	return guard_path(path, EV_NOTIFY);
}

/* Moving or linking a hidden entry elsewhere would expose its contents. */
static __always_inline int guard_link(struct dentry *old_dentry)
{
	return guard_dentry(old_dentry, EV_LINK);
}

TYPED_PROG(sk_path_link, "lsm/path_link", struct dentry *old_dentry, struct path *new_dir,
	     struct dentry *new_dentry)
{
	return guard_link(old_dentry);
}

TYPED_PROG(sk_inode_link, "lsm/inode_link", struct dentry *old_dentry, struct inode *dir,
	     struct dentry *new_dentry)
{
	return guard_link(old_dentry);
}

static __always_inline int guard_rename(struct dentry *old_dentry,
					struct dentry *new_dentry)
{
	struct cfg *c = get_cfg();
	struct name_key key = {};

	if (!c || caller_trusted(c))
		return 0;
	/* new_dentry is checked as well: RENAME_EXCHANGE would swap a hidden
	 * entry into an approved name. */
	if (dentry_hidden(old_dentry, c, &key) ||
	    (new_dentry->d_inode && dentry_hidden(new_dentry, c, &key))) {
		report(EV_RENAME, 1, key.name);
		return -ENOENT;
	}
	return 0;
}

TYPED_PROG(sk_path_rename, "lsm/path_rename", struct path *old_dir, struct dentry *old_dentry,
	     struct path *new_dir, struct dentry *new_dentry, __u32 flags)
{
	return guard_rename(old_dentry, new_dentry);
}

/* bpf_lsm_inode_rename() has no flags argument, unlike security_inode_rename(). */
TYPED_PROG(sk_inode_rename, "lsm/inode_rename", struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry)
{
	return guard_rename(old_dentry, new_dentry);
}
