//go:build linux

// Package bpf loads the skills-mngr eBPF programs and exposes the parts of
// them the daemon needs: the configuration map, the approval map and the
// event ring buffer.
package bpf
