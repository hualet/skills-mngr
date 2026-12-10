//go:build linux

package bpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// Event is one access to a hidden entry, as reported by the programs.
type Event struct {
	TsNs  uint64 // bpf_ktime_get_ns()
	Pid   uint32
	Tgid  uint32
	Uid   uint32
	Op    EventOp
	Count uint32
	Comm  string
	Name  string
}

// DecodeEvent parses one ring buffer sample.
func DecodeEvent(raw []byte) (Event, error) {
	var e bpfEvent
	if n := binary.Size(e); len(raw) != n {
		return Event{}, fmt.Errorf("sample is %d bytes, want %d", len(raw), n)
	}
	if err := binary.Read(bytes.NewReader(raw), binary.NativeEndian, &e); err != nil {
		return Event{}, fmt.Errorf("decoding sample: %w", err)
	}
	return Event{
		TsNs:  e.TsNs,
		Pid:   e.Pid,
		Tgid:  e.Tgid,
		Uid:   e.Uid,
		Op:    EventOp(e.Op),
		Count: e.Count,
		Comm:  cstring(e.Comm[:]),
		Name:  cstring(e.Name[:]),
	}, nil
}

func cstring(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}
