//go:build linux

package bpf

// bpf2go compiles bpf/skills.bpf.c and generates bpf_bpfel.go / bpf_bpfel.o
// next to this file. Run with `make generate`.
//go:generate go tool bpf2go -cc clang -no-strip -target bpfel bpf ../../bpf/skills.bpf.c -- -I../../bpf -I../../bpf/headers -Wall -Werror
