// Package ipc implements the Unix-socket control protocol between the
// ebpfblock CLI and the running daemon.
package ipc

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"
)

// Command names understood by the daemon.
const (
	CmdAdd    = "add"
	CmdRemove = "remove"
	CmdStatus = "status"
	CmdUnlock = "unlock"
	CmdReload = "reload"
)

// Request is a single client command.
type Request struct {
	Cmd      string `json:"cmd"`
	Path     string `json:"path,omitempty"`
	Password string `json:"password,omitempty"`
}

// Response is the daemon's reply.
type Response struct {
	OK      bool     `json:"ok"`
	Error   string   `json:"error,omitempty"`
	Message string   `json:"message,omitempty"`
	Paths   []string `json:"paths,omitempty"`
}

// Handler processes control commands. Implemented by the daemon.
type Handler interface {
	Add(path string) (string, error)
	Remove(path string) (string, error)
	Status() ([]string, error)
	Unlock(password string) (string, error)
	Reload() (string, error)
}

// Server accepts control connections on a Unix socket.
type Server struct {
	ln net.Listener
	h  Handler
}

// Listen creates the socket directory and starts listening at path.
func Listen(path string, h Handler) (*Server, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// Remove a stale socket left by a previous crash.
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return &Server{ln: ln, h: h}, nil
}

// Serve handles connections until the listener is closed.
func (s *Server) Serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

// Close stops the listener.
func (s *Server) Close() error { return s.ln.Close() }

func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	var req Request
	if err := json.NewDecoder(conn).Decode(&req); err != nil {
		writeResp(conn, Response{Error: "malformed request"})
		return
	}

	var (
		msg   string
		paths []string
		err   error
	)
	switch req.Cmd {
	case CmdAdd:
		msg, err = s.h.Add(req.Path)
	case CmdRemove:
		msg, err = s.h.Remove(req.Path)
	case CmdStatus:
		paths, err = s.h.Status()
	case CmdUnlock:
		msg, err = s.h.Unlock(req.Password)
	case CmdReload:
		msg, err = s.h.Reload()
	default:
		err = fmt.Errorf("unknown command %q", req.Cmd)
	}

	resp := Response{OK: err == nil, Message: msg, Paths: paths}
	if err != nil {
		resp.Error = err.Error()
	}
	writeResp(conn, resp)
}

func writeResp(conn net.Conn, r Response) {
	_ = json.NewEncoder(conn).Encode(r)
}

// Do sends a single request to the daemon socket and returns its response.
func Do(socketPath string, req Request) (*Response, error) {
	conn, err := net.DialTimeout("unix", socketPath, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("connect to daemon at %s: %w", socketPath, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return nil, err
	}
	var resp Response
	r := bufio.NewReader(conn)
	if err := json.NewDecoder(r).Decode(&resp); err != nil {
		return nil, fmt.Errorf("read daemon response: %w", err)
	}
	return &resp, nil
}
