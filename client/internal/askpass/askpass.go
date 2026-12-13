// Package askpass implements the SSH_ASKPASS child mode and the unix-socket
// exchange with the parent wssh process (SPEC 6.4).
//
// The parent listens on a socket in a private 0700 directory. ssh runs wssh
// again as SSH_ASKPASS with the prompt in argv[1]; that child sends one JSON
// request {secret, prompt} and prints the response. The parent answers at
// most one signing request per run.
package askpass

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/lomaster1/wssh/shared/proto"
)

// Environment variables passed from the parent to ssh and on to the child.
const (
	EnvMode   = "WSSH_ASKPASS"
	EnvSock   = "WSSH_SOCK"
	EnvSecret = "WSSH_SECRET"
)

// Kind classifies a prompt.
type Kind int

// Prompt kinds.
const (
	KindOther     Kind = iota // passphrase, host key question, …: not ours
	KindPassword              // client flow: pam_exec asks "Password:"
	KindChallenge             // server flow: prompt carries wssh-challenge:v1:
)

// Classify decides what a prompt is (SPEC 6.4).
func Classify(prompt string) Kind {
	if strings.Contains(prompt, proto.ChallengeMarker) {
		return KindChallenge
	}
	if strings.Contains(strings.ToLower(prompt), "assword") {
		return KindPassword
	}
	return KindOther
}

const maxMessage = 8 << 10

type request struct {
	Secret string `json:"secret"`
	Prompt string `json:"prompt"`
}

type response struct {
	Response string `json:"response,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Handler answers a prompt classified as KindPassword or KindChallenge.
type Handler func(ctx context.Context, kind Kind, prompt string) (string, error)

// Server is the parent side.
type Server struct {
	dir    string
	sock   string
	secret string
	ln     net.Listener

	mu      sync.Mutex
	handled bool // a signing request was already served
	handler Handler
	timeout time.Duration
	wg      sync.WaitGroup
	ctx     context.Context // cancelled by Close, so a pending wallet request stops
	cancel  context.CancelFunc
}

// Listen creates the private directory, the socket and the secret.
// timeout bounds each request, including the wait for the wallet.
func Listen(handler Handler, timeout time.Duration) (*Server, error) {
	dir, err := os.MkdirTemp("", "wssh-")
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	sock := filepath.Join(dir, "sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	s := &Server{dir: dir, sock: sock, secret: hex.EncodeToString(raw[:]), ln: ln, handler: handler, timeout: timeout}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

// Env returns the variables to add to ssh's environment. exe is the path of
// the wssh binary that ssh runs as askpass.
func (s *Server) Env(exe string) []string {
	return []string{
		"SSH_ASKPASS=" + exe,
		"SSH_ASKPASS_REQUIRE=force",
		EnvMode + "=1",
		EnvSock + "=" + s.sock,
		EnvSecret + "=" + s.secret,
	}
}

// Handled reports whether a signing request was served.
func (s *Server) Handled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.handled
}

// Close stops listening and removes the directory with the socket.
func (s *Server) Close() error {
	s.cancel()
	err := s.ln.Close()
	s.wg.Wait()
	os.RemoveAll(s.dir)
	return err
}

func (s *Server) serve() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(c)
		}()
	}
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(s.timeout + 10*time.Second))
	var req request
	if err := json.NewDecoder(io.LimitReader(c, maxMessage)).Decode(&req); err != nil {
		writeResp(c, response{Error: "bad request"})
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.Secret), []byte(s.secret)) != 1 {
		writeResp(c, response{Error: "bad secret"})
		return
	}
	kind := Classify(req.Prompt)
	if kind == KindOther {
		writeResp(c, response{Error: "not a wssh prompt"})
		return
	}
	s.mu.Lock()
	if s.handled {
		s.mu.Unlock()
		writeResp(c, response{Error: "wssh signs at most once per run; the server asked again, so the first login attempt was rejected"})
		return
	}
	s.handled = true
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(s.ctx, s.timeout)
	defer cancel()
	out, err := s.handler(ctx, kind, req.Prompt)
	if err != nil {
		writeResp(c, response{Error: err.Error()})
		return
	}
	writeResp(c, response{Response: out})
}

func writeResp(w io.Writer, r response) {
	_ = json.NewEncoder(w).Encode(r)
}

// ErrNotOurs means the prompt is not a wssh prompt.
var ErrNotOurs = errors.New("askpass: not a wssh prompt")

// Ask is the child side: it forwards prompt to the parent and returns the
// answer to print. getenv is os.Getenv in production.
func Ask(prompt string, getenv func(string) string) (string, error) {
	if Classify(prompt) == KindOther {
		return "", ErrNotOurs
	}
	sock, secret := getenv(EnvSock), getenv(EnvSecret)
	if sock == "" || secret == "" {
		return "", errors.New("askpass: WSSH_SOCK or WSSH_SECRET missing")
	}
	c, err := net.Dial("unix", sock)
	if err != nil {
		return "", fmt.Errorf("askpass: %w", err)
	}
	defer c.Close()
	if err := json.NewEncoder(c).Encode(request{Secret: secret, Prompt: prompt}); err != nil {
		return "", fmt.Errorf("askpass: %w", err)
	}
	var resp response
	if err := json.NewDecoder(io.LimitReader(c, maxMessage)).Decode(&resp); err != nil {
		return "", fmt.Errorf("askpass: %w", err)
	}
	if resp.Error != "" {
		return "", errors.New(resp.Error)
	}
	if strings.ContainsAny(resp.Response, "\r\n\x00") {
		return "", errors.New("askpass: response contains a line break")
	}
	return resp.Response, nil
}
