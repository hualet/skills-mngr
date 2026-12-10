/*
 * Minimal kernel type definitions for CO-RE.
 *
 * Only the members this program touches are declared. Offsets are resolved
 * against the running kernel's BTF at load time (preserve_access_index), so
 * the member order and the struct sizes here carry no meaning - only the type
 * and member *names* have to match the kernel.
 */
#ifndef __VMLINUX_MIN_H__
#define __VMLINUX_MIN_H__

#ifndef __ASSEMBLY__

typedef _Bool bool;
typedef char __s8;
typedef short int __s16;
typedef int __s32;
typedef long long int __s64;
typedef unsigned char __u8;
typedef short unsigned int __u16;
typedef unsigned int __u32;
typedef long long unsigned int __u64;
typedef __u16 __le16;
typedef __u16 __be16;
typedef __u32 __le32;
typedef __u32 __be32;
typedef __u64 __le64;
typedef __u64 __be64;
typedef __u32 __wsum;

#endif /* __ASSEMBLY__ */

/* Values of enum bpf_map_type used by the map definitions. */
enum bpf_map_type {
	BPF_MAP_TYPE_HASH = 1,
	BPF_MAP_TYPE_ARRAY = 2,
	BPF_MAP_TYPE_PERCPU_ARRAY = 6,
	BPF_MAP_TYPE_RINGBUF = 27,
};

#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)

struct qstr {
	const unsigned char *name;
};

struct dentry {
	struct qstr d_name;
	struct dentry *d_parent;
	struct inode *d_inode;
	struct super_block *d_sb;
};

struct inode {
	unsigned long i_ino;
	struct super_block *i_sb;
};

struct super_block {
	__u32 s_dev;
};

struct path {
	struct vfsmount *mnt;
	struct dentry *dentry;
};

struct file {
	const struct path f_path;
};

struct fdtable {
	unsigned int max_fds;
	struct file **fd;
};

struct files_struct {
	struct fdtable *fdt;
};

struct task_struct {
	struct files_struct *files;
};

/* Syscall registers used by the native and i386 entry points. */
struct pt_regs {
	unsigned long di;
	unsigned long si;
	unsigned long bx;
	unsigned long cx;
};

#pragma clang attribute pop

#endif /* __VMLINUX_MIN_H__ */
