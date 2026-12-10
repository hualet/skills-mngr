package ipc

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"skills-mngr/internal/manager"
)

func startServer(t *testing.T, handle Handler) (*Server, string, <-chan struct{}) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "run", "ipc.sock")
	srv, err := Listen(path, uint32(os.Getuid()), uint32(os.Getgid()))
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	served := make(chan struct{})
	go func() {
		srv.Serve(func(req manager.Request) manager.Response {
			if req.Cmd == "allow" {
				return manager.Response{OK: true, Changed: req.Names}
			}
			return manager.Response{OK: true}
		})
		close(served)
	}()
	t.Cleanup(func() {
		srv.Close()
		select {
		case <-served:
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	})
	return srv, path, served
}

func TestCallRoundTrip(t *testing.T) {
	_, path, _ := startServer(t, nil)

	resp, err := Call(path, manager.Request{Cmd: "allow", Names: []string{"pdf"}})
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if !resp.OK || len(resp.Changed) != 1 || resp.Changed[0] != "pdf" {
		t.Errorf("response = %+v", resp)
	}
}

func TestMalformedRequestGetsAnError(t *testing.T) {
	_, path, _ := startServer(t, nil)

	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	conn.Write([]byte("this is not json\n"))

	var resp manager.Response
	if err := json.NewDecoder(bufio.NewReader(conn)).Decode(&resp); err != nil {
		t.Fatalf("no response to a malformed request: %v", err)
	}
	if resp.OK || resp.Error == "" {
		t.Errorf("response = %+v, want ok=false with an error", resp)
	}
}

func TestCloseRemovesSocket(t *testing.T) {
	srv, path, served := startServer(t, nil)

	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	<-served
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("socket still exists after Close: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

func TestLiveSocketIsNotReused(t *testing.T) {
	_, path, _ := startServer(t, nil)

	if second, err := Listen(path, uint32(os.Getuid()), uint32(os.Getgid())); err == nil {
		second.Close()
		t.Fatal("Listen succeeded on a socket that is already served")
	}
}

func TestSocketIsOwnerOnly(t *testing.T) {
	_, path, _ := startServer(t, nil)

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("socket mode is %o, want 600", perm)
	}
}
