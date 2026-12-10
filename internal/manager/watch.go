package manager

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"skills-mngr/internal/bpf"
	"skills-mngr/internal/policy"
)

// start launches the event reader and the directory watcher.
func (m *Manager) start() error {
	rd, err := ringbuf.NewReader(m.sys.Events())
	if err != nil {
		return fmt.Errorf("opening event ring buffer: %w", err)
	}

	m.done.Add(3)
	go m.readEvents(rd)
	go m.watchDir()
	go m.pollIdentity()
	return nil
}

func (m *Manager) readEvents(rd *ringbuf.Reader) {
	defer m.done.Done()

	// Closing the reader from another goroutine is what ends Read().
	go func() {
		<-m.stop
		rd.Close()
	}()

	for {
		rec, err := rd.Read()
		if err != nil {
			if m.isStopped() {
				return
			}
			m.log.Warn("读取访问事件失败", "err", err)
			time.Sleep(100 * time.Millisecond) // do not spin on a broken ring
			continue
		}
		ev, err := decodeEvent(rec.RawSample)
		if err != nil {
			m.log.Warn("解析访问事件失败", "err", err)
			continue
		}
		m.recordEvent(ev)
	}
}

func (m *Manager) isStopped() bool {
	select {
	case <-m.stop:
		return true
	default:
		return false
	}
}

func decodeEvent(raw []byte) (Event, error) {
	e, err := bpf.DecodeEvent(raw)
	if err != nil {
		return Event{}, err
	}
	return Event{
		Time:  time.Now(),
		Pid:   e.Pid,
		Tgid:  e.Tgid,
		Uid:   e.Uid,
		Op:    e.Op.String(),
		Count: e.Count,
		Comm:  e.Comm,
		Name:  e.Name,
	}, nil
}

func (m *Manager) recordEvent(ev Event) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.events = append(m.events, ev)
	if len(m.events) > maxKeptEvents {
		m.events = m.events[len(m.events)-maxKeptEvents:]
	}
	if m.eventFile != nil {
		if data, err := json.Marshal(ev); err == nil {
			m.eventFile.Write(append(data, '\n'))
		}
	}
}

const watchMask = unix.IN_CREATE | unix.IN_DELETE | unix.IN_MOVED_FROM | unix.IN_MOVED_TO |
	unix.IN_MOVE_SELF | unix.IN_DELETE_SELF

// watchDir resets the decision of a top-level entry whenever it is created,
// replaced or removed. An approval covers the entry the user looked at, not
// whatever gets installed under the same name afterwards.
func (m *Manager) watchDir() {
	defer m.done.Done()

	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		m.log.Error("初始化 inotify 失败", "err", err)
		return
	}
	// A nonblocking fd lets os.File use the Go poller, so Close wakes Read.
	w := os.NewFile(uintptr(fd), "inotify")
	defer w.Close()
	m.addWatch(w)

	go func() {
		<-m.stop
		w.Close()
	}()

	buf := make([]byte, 64*1024)
	for {
		n, err := w.Read(buf)
		if err != nil {
			return // closed on shutdown
		}
		m.handleDirEvents(buf[:n], w)
	}
}

// addWatch (re)installs the watch on the current incarnation of the
// directory.
func (m *Manager) addWatch(w *os.File) {
	if _, err := unix.InotifyAddWatch(int(w.Fd()), m.opts.Dir, watchMask); err != nil {
		m.log.Error("监视目录失败", "dir", m.opts.Dir, "err", err)
	}
}

func (m *Manager) handleDirEvents(buf []byte, w *os.File) {
	const header = unix.SizeofInotifyEvent
	off := 0
	selfEvent := false
	for off+header <= len(buf) {
		mask := binary.NativeEndian.Uint32(buf[off+4:])
		nameLen := int(binary.NativeEndian.Uint32(buf[off+12:]))
		off += header
		if nameLen > len(buf)-off {
			break
		}
		name := cstring(buf[off : off+nameLen])
		off += nameLen

		const self = unix.IN_MOVE_SELF | unix.IN_DELETE_SELF | unix.IN_IGNORED | unix.IN_UNMOUNT
		if mask&self != 0 {
			selfEvent = true
			continue
		}
		if name == "" {
			continue
		}
		m.resetDecision(name)
	}
	if selfEvent {
		m.refreshIdentity()
		m.addWatch(w)
	}
}

// resetDecision forgets the decision recorded for name, if any.
func (m *Manager) resetDecision(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.policy.State(name) == policy.Pending {
		return
	}
	// The event may have been queued before this incarnation was approved.
	// Compare ctime as well because a replacement can reuse an inode number.
	if previous := m.decidedEntries[name]; previous != nil {
		current, err := os.Lstat(filepath.Join(m.opts.Dir, name))
		if err == nil && os.SameFile(previous, current) &&
			previous.Sys().(*syscall.Stat_t).Ctim == current.Sys().(*syscall.Stat_t).Ctim {
			return
		}
	}
	if err := m.policy.Set(name, policy.Pending, "replaced"); err != nil {
		m.log.Error("保存策略失败", "err", err)
		return
	}
	delete(m.decidedEntries, name)
	if err := m.sys.Revoke(name); err != nil {
		m.log.Error("撤销批准失败", "name", name, "err", err)
		return
	}
	m.log.Info("条目被创建、替换或移除，已重置其可见性决定", "name", name)
}

// pollIdentity keeps the programs pointed at the watched directory when it is
// deleted and recreated under the same path.
func (m *Manager) pollIdentity() {
	defer m.done.Done()

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.stop:
			return
		case <-ticker.C:
			m.refreshIdentity()
		}
	}
}

func (m *Manager) refreshIdentity() {
	m.mu.Lock()
	defer m.mu.Unlock()

	id, err := statDir(m.opts.Dir)
	if err != nil {
		return // gone for the moment; nothing can be listed from it
	}
	if id == m.identity {
		return
	}
	if err := m.sys.SetWatched(id.dev, id.ino); err != nil {
		m.log.Error("切换监视目录失败", "err", err)
		return
	}
	m.log.Warn("监视目录被替换，已切换到新的目录", "dev", id.dev, "ino", id.ino)
	m.identity = id
}

func cstring(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}
