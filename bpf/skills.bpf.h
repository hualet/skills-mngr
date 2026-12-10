/*
 * Definitions shared between the eBPF programs (skills.bpf.c) and the Go
 * loader (bpf2go turns the structs below into Go types).
 */
#ifndef __SKILLS_BPF_H__
#define __SKILLS_BPF_H__

/* Longest possible file name on Linux (NAME_MAX), excluding the NUL. */
#define SKILL_NAME_MAX 255

/* Single-entry array map holding the runtime configuration. */
struct cfg {
	__u32 enabled;      /* 0: pass everything through until fully configured */
	__u32 trusted_tgid; /* the manager daemon itself, never filtered */
	__u32 watch_dev;    /* super_block.s_dev of the watched directory */
	__u32 _pad;
	__u64 watch_ino;    /* st_ino of the watched directory */
};

/* Hash map key: NUL-padded name of a top-level entry of the watched dir. */
struct name_key {
	__u8 name[SKILL_NAME_MAX + 1];
};

enum event_op {
	EV_LIST     = 1, /* entries removed from a directory listing */
	EV_OPEN     = 2, /* open() of a hidden entry */
	EV_GETATTR  = 3, /* stat() family */
	EV_READLINK = 4, /* readlink() */
	EV_XATTR    = 5, /* getxattr() / listxattr() */
	EV_STATFS   = 6, /* statfs() */
	EV_NOTIFY   = 7, /* inotify / fanotify marks */
	EV_LINK     = 8, /* hard-linking a hidden entry elsewhere */
	EV_RENAME   = 9, /* moving or swapping a hidden entry */
};

/* Access to a hidden entry, delivered to the manager over the ring buffer. */
struct event {
	__u64 ts_ns; /* bpf_ktime_get_ns() */
	__u32 pid;
	__u32 tgid;
	__u32 uid;
	__u32 op;    /* enum event_op */
	__u32 count; /* for EV_LIST: number of entries removed */
	__u8 comm[16];
	__u8 name[SKILL_NAME_MAX + 1];
};

#endif /* __SKILLS_BPF_H__ */
