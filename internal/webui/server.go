// Package webui serves the authenticated FileGate interface on loopback.
package webui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"filegate.local/filegate/internal/api"
	"filegate.local/filegate/internal/broker"
)

//go:embed index.html app.js app.css
var assets embed.FS

var pages = map[string][2]string{
	"/":        {"index.html", "text/html; charset=utf-8"},
	"/app.js":  {"app.js", "text/javascript; charset=utf-8"},
	"/app.css": {"app.css", "text/css; charset=utf-8"},
}
var getRoute = regexp.MustCompile(`^/v1/(health|jobs|release-destinations|jobs/job_[0-9a-f]{32}(/releases)?|releases/release_[0-9a-f]{32})$`)
var postRoute = regexp.MustCompile(`^/v1/(jobs/(file|url)|jobs/job_[0-9a-f]{32}/(attempts|cancel|release)|releases/release_[0-9a-f]{32}/abort)$`)
var originalDeleteRoute = regexp.MustCompile(`^/ui/jobs/job_[0-9a-f]{32}/delete-original$`)

type Server struct {
	backend        http.Handler
	deleteOriginal func(context.Context, string) (broker.Job, error)
	server         *http.Server
	origin         string
	host           string
	mu             sync.Mutex
	boot           string
	bootEnd        time.Time
	session        string
	end            time.Time
}

// Start binds the local interface and starts serving requests on an ephemeral port.
func Start(backend http.Handler, deleteOriginal func(context.Context, string) (broker.Job, error)) (*Server, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, errors.New("UI_START_FAILED")
	}
	s := &Server{backend: backend, deleteOriginal: deleteOriginal, host: listener.Addr().String()}
	s.origin = "http://" + s.host
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	s.server = &http.Server{Protocols: protocols, HTTP2: &http.HTTP2Config{MaxConcurrentStreams: 20, MaxReadFrameSize: 16 << 10,
		MaxReceiveBufferPerConnection: 64 << 10, MaxReceiveBufferPerStream: 4 << 10}, Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 125 * time.Second,
		WriteTimeout: 130 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10,
		ErrorLog: log.New(io.Discard, "", 0)}
	// Serve requests independently of the broker's service socket.
	go func() { _ = s.server.Serve(listener) }()
	return s, nil
}

// Close gracefully shuts down the local interface before forcing outstanding connections closed.
func (s *Server) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.server.Shutdown(ctx); err != nil {
		return s.server.Close()
	}
	return nil
}

// token creates a random value for a bootstrap URL or an authenticated session.
func token() string {
	var value [32]byte
	rand.Read(value[:])
	return hex.EncodeToString(value[:])
}

// LocalHandler issues bootstrap URLs only through the owner-only service socket.
func (s *Server) LocalHandler() http.Handler {
	// Intercept the bootstrap request before forwarding other socket traffic.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/ui/bootstrap" {
			s.backend.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if r.Host != api.Host || r.Method != http.MethodPost || r.URL.RawQuery != "" || r.Header.Get("Origin") != "" {
			writeError(w, http.StatusBadRequest, "INVALID_UI_BOOTSTRAP")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 32))
		if err != nil || (strings.TrimSpace(string(body)) != "{}" && len(body) != 0) {
			writeError(w, http.StatusBadRequest, "INVALID_UI_BOOTSTRAP")
			return
		}
		value := token()
		s.mu.Lock()
		s.boot, s.bootEnd = value, time.Now().Add(time.Minute)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]string{"url": s.origin + "/#" + value})
	})
}

// ServeHTTP validates browser requests, serves the embedded interface and dispatches allowed operations.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'")
	if r.URL.Path == "/v1/jobs/file" && r.ProtoMajor == 1 {
		w.Header().Set("Connection", "close")
		controller := http.NewResponseController(w)
		if controller.EnableFullDuplex() != nil {
			writeError(w, http.StatusInternalServerError, "HTTP_STREAM_CONTROL_UNAVAILABLE")
			return
		}
		// Stop Go from reading more of an unfinished upload after the response.
		defer func() { _ = controller.SetReadDeadline(time.Now()) }()
	}
	// The API checks the queries of forwarded requests; the routes handled here take none.
	if r.Host != s.host || r.URL.RawPath != "" || r.URL.RawQuery != "" && !strings.HasPrefix(r.URL.Path, "/v1/") {
		writeError(w, http.StatusBadRequest, "INVALID_HOST_OR_PATH")
		return
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && origins[0] != s.origin) {
		writeError(w, http.StatusForbidden, "INVALID_ORIGIN")
		return
	}
	if r.Method != http.MethodGet && (r.Method != http.MethodPost || len(origins) != 1 ||
		len(r.Header.Values("X-FileGate-UI")) != 1 || r.Header.Get("X-FileGate-UI") != "1") {
		writeError(w, http.StatusForbidden, "CSRF_REJECTED")
		return
	}
	if page, ok := pages[r.URL.Path]; ok && r.Method == http.MethodGet {
		body, _ := assets.ReadFile(page[0])
		w.Header().Set("Content-Type", page[1])
		_, _ = w.Write(body)
		return
	}
	if r.URL.Path == "/ui/session" && r.Method == http.MethodPost {
		s.authenticate(w, r)
		return
	}
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "UI_AUTH_REQUIRED")
		return
	}
	if r.URL.Path == "/ui/logout" && r.Method == http.MethodPost {
		s.mu.Lock()
		s.session = ""
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]bool{"signed_out": true})
		return
	}
	if originalDeleteRoute.MatchString(r.URL.Path) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 32))
		if err != nil || (len(body) != 0 && strings.TrimSpace(string(body)) != "{}") {
			writeError(w, http.StatusBadRequest, "INVALID_REQUEST")
			return
		}
		job, err := s.deleteOriginal(r.Context(), strings.Split(r.URL.Path, "/")[3])
		if err != nil {
			if denied, ok := errors.AsType[*broker.Error](err); ok {
				writeError(w, denied.Status, denied.Code)
			} else {
				writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR")
			}
			return
		}
		writeJSON(w, http.StatusOK, job)
		return
	}
	route := getRoute
	if r.Method == http.MethodPost {
		route = postRoute
	}
	if !route.MatchString(r.URL.Path) {
		writeError(w, http.StatusNotFound, "NOT_FOUND")
		return
	}
	forward := r.Clone(r.Context())
	forward.Host = api.Host
	forward.Header.Del("Authorization")
	if r.URL.Path == "/v1/jobs/file" {
		metadata := r.Header.Values("X-FileGate-Metadata")
		keys := r.Header.Values("Idempotency-Key")
		if len(metadata) != 1 || len(metadata[0]) > 8<<10 || len(keys) != 1 || keys[0] == "" {
			writeError(w, http.StatusBadRequest, "INVALID_METADATA")
			return
		}
		body, err := base64.RawURLEncoding.Strict().DecodeString(metadata[0])
		var identity struct {
			Key string `json:"idempotency_key"`
		}
		if err != nil || json.Unmarshal(body, &identity) != nil || identity.Key != keys[0] {
			writeError(w, http.StatusBadRequest, "INVALID_IDEMPOTENCY_KEY")
			return
		}
		forward.URL.Path = "/v1/uploads"
		forward.Header.Set(api.MetadataHeader, metadata[0])
	} else if before, ok := strings.CutSuffix(r.URL.Path, "/attempts"); ok {
		forward.URL.Path = before + "/rescan"
	}
	s.backend.ServeHTTP(w, forward)
}

// authenticate exchanges an unexpired bootstrap token for a browser session.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 128))
	var request struct {
		Token string `json:"token"`
	}
	if r.Header.Get("Content-Type") != "application/json" || err != nil || api.DecodeObject(body, &request) != nil || len(request.Token) != 64 {
		writeError(w, http.StatusBadRequest, "INVALID_UI_AUTH")
		return
	}
	session := token()
	s.mu.Lock()
	valid := s.boot != "" && time.Now().Before(s.bootEnd) && subtle.ConstantTimeCompare([]byte(request.Token), []byte(s.boot)) == 1
	if valid {
		s.boot = ""
		s.session, s.end = session, time.Now().Add(8*time.Hour)
	}
	s.mu.Unlock()
	if !valid {
		writeError(w, http.StatusUnauthorized, "UI_AUTH_REQUIRED")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"session": session})
}

// authorized checks the bearer token and expiry against the current browser session.
func (s *Server) authorized(r *http.Request) bool {
	values := r.Header.Values("Authorization")
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") {
		return false
	}
	value := strings.TrimPrefix(values[0], "Bearer ")
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.session != "" && time.Now().Before(s.end) && subtle.ConstantTimeCompare([]byte(value), []byte(s.session)) == 1
}

// writeJSON writes a JSON response with the given HTTP status.
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// writeError sends the browser interface's versioned error response.
func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{"schema_version": "4", "error": map[string]string{"code": code}})
}
