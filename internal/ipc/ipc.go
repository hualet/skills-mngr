// Package ipc is the Unix socket through which the unprivileged CLI talks to
// the manager. It is opt-in (see the daemon's --socket flag).
//
// The socket authenticates by uid. That cannot tell the user's terminal from
// any other process running as that user, so with the socket enabled those
// processes can list entries too - and approve them, unless the socket is
// read-only. The REPL on the manager's own terminal has no such gap, which is
// why it is the default management interface.
package ipc

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"skills-mngr/internal/manager"
)

// maxRequestLen bounds a single request line.
const maxRequestLen = 64 * 1024

// Handler executes one request.
type Handler func(manager.Request) manager.Response

// Server answers one request per connection.
type Server struct {
	path     string
	ownerUID uint32
	ln       net.Listener

	mu     sync.Mutex
	closed bool
}

// Listen creates the socket. Only the owner and root can connect to it.
func Listen(path string, ownerUID, ownerGID uint32) (*Server, error) {
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("创建 socket 目录失败: %w", err)
		}
	}

	// A live socket means another manager is running. A dead one is left
	// over from a crash and can be replaced.
	if conn, err := net.Dial("unix", path); err == nil {
		conn.Close()
		return nil, fmt.Errorf("%s 正被另一个守护进程使用", path)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("清理残留的 socket 失败: %w", err)
	}

	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("监听 %s 失败: %w", path, err)
	}
	cleanup := func(err error) error {
		ln.Close()
		os.Remove(path)
		return err
	}
	if ownerUID != 0 {
		if err := os.Chown(path, int(ownerUID), int(ownerGID)); err != nil {
			return nil, cleanup(fmt.Errorf("设置 socket 属主失败: %w", err))
		}
	}
	// 0600 on a socket owned by the user: the user can connect, everyone
	// else cannot even open it.
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, cleanup(fmt.Errorf("设置 socket 权限失败: %w", err))
	}
	return &Server{path: path, ownerUID: ownerUID, ln: ln}, nil
}

// Serve accepts connections until Close is called.
func (s *Server) Serve(handle Handler) {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if s.isClosed() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go s.serveConn(conn, handle)
	}
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *Server) serveConn(conn net.Conn, handle Handler) {
	defer conn.Close()

	uid, err := peerUID(conn)
	if err != nil {
		return
	}
	if uid != 0 && uint32(uid) != s.ownerUID {
		writeResponse(conn, manager.Response{Error: "无权访问"})
		return
	}

	var req manager.Request
	line, err := bufio.NewReader(io.LimitReader(conn, maxRequestLen)).ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return
	}
	if err := json.Unmarshal(bytes.TrimSpace(line), &req); err != nil {
		writeResponse(conn, manager.Response{Error: fmt.Sprintf("无法解析请求: %v", err)})
		return
	}
	writeResponse(conn, handle(req))
}

// peerUID returns the uid of the process on the other end.
func peerUID(conn net.Conn) (uint32, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var (
		cred *unix.Ucred
		cerr error
	)
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if cerr != nil || cred == nil {
		return 0, errors.New("对端凭证不可用")
	}
	return cred.Uid, nil
}

func writeResponse(conn net.Conn, resp manager.Response) {
	data, err := json.Marshal(resp)
	if err != nil {
		data, _ = json.Marshal(manager.Response{Error: err.Error()})
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	conn.Write(append(data, '\n'))
}

// Close stops the server and removes the socket.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	err := s.ln.Close()
	if rerr := os.Remove(s.path); rerr != nil && !errors.Is(rerr, os.ErrNotExist) && err == nil {
		err = rerr
	}
	return err
}

// Call sends one request to the manager listening on path.
func Call(path string, req manager.Request) (manager.Response, error) {
	conn, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return manager.Response{}, fmt.Errorf("连接守护进程失败（%s）: %w", path, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))

	data, err := json.Marshal(req)
	if err != nil {
		return manager.Response{}, err
	}
	if _, err := conn.Write(append(data, '\n')); err != nil {
		return manager.Response{}, fmt.Errorf("发送请求失败: %w", err)
	}

	var resp manager.Response
	if err := json.NewDecoder(bufio.NewReader(conn)).Decode(&resp); err != nil {
		return manager.Response{}, fmt.Errorf("读取应答失败: %w", err)
	}
	return resp, nil
}
