//go:build filegate_e2e

// Verify product acquisition using local synthetic fixtures.
package acquire

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	publicIP   = "93.184.216.34"
	fixtureURL = "https://example.com/fixture"
)

type requestObservation struct {
	protocol string
	clean    bool
}

// networkFixture answers lookups from a list, dials one local server and records what the product asked for.
type networkFixture struct {
	mu       sync.Mutex
	address  string
	answers  [][]string
	hosts    []string
	dials    []string
	requests []requestObservation
}

// lookup records a fixture lookup and returns the next configured result.
func (f *networkFixture) lookup(_ context.Context, network, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hosts = append(f.hosts, host)
	if network != "ip" || len(f.hosts) > len(f.answers) {
		return nil, Error("FIXTURE_UNEXPECTED_LOOKUP")
	}
	var result []netip.Addr
	for _, value := range f.answers[len(f.hosts)-1] {
		result = append(result, netip.MustParseAddr(value))
	}
	return result, nil
}

// dial records a connection attempt and opens the local fixture connection.
func (f *networkFixture) dial(ctx context.Context, network, address string) (net.Conn, error) {
	f.mu.Lock()
	f.dials = append(f.dials, address)
	f.mu.Unlock()
	return (&net.Dialer{}).DialContext(ctx, network, f.address)
}

// observe records the protocol and whether the request carries only the expected headers.
func (f *networkFixture) observe(request *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	clean := request.Header.Get("Accept-Encoding") == "identity"
	for _, name := range []string{"Range", "Cookie", "Authorization", "Referer"} {
		clean = clean && request.Header.Get(name) == ""
	}
	f.requests = append(f.requests, requestObservation{request.Proto, clean})
}

// serve starts a local HTTPS server that records every request before the handler answers it.
func (f *networkFixture) serve(http2 bool, handler http.HandlerFunc) *httptest.Server {
	// Record the request and pass it to the fixture handler.
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		f.observe(request)
		handler(w, request)
	}))
	server.EnableHTTP2 = http2
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	f.address = server.Listener.Addr().String()
	return server
}

// serveWire answers one connection with prepared bytes and returns a function that waits for the worker.
func (f *networkFixture) serveWire(t *testing.T, config *tls.Config, wire string) func() {
	t.Helper()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	f.address = listener.Addr().String()
	done := make(chan struct{})
	// Serve the prepared response for the accepted fixture connection.
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		request, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		f.observe(request)
		io.WriteString(conn, wire)
	}()
	// Close the fixture listener and wait for the response worker.
	return func() { listener.Close(); <-done }
}

// check compares an acquisition outcome and the recorded requests with the expectation.
func (f *networkFixture) check(t *testing.T, expected, actual string, n int64, protocol string, requests int, condition bool) {
	t.Helper()
	t.Logf("code=%s bytes=%d hosts=%v dials=%v requests=%v", actual, n, f.hosts, f.dials, f.requests)
	if actual != expected || !condition || len(f.requests) != requests {
		t.Errorf("expected %s after %d requests; checks=%t", expected, requests, condition)
	}
	for _, request := range f.requests {
		if request != (requestObservation{protocol, true}) {
			t.Errorf("unexpected request: %v", request)
		}
	}
}

// fixtureTLS returns the certificate used by httptest and a client configuration that trusts it.
func fixtureTLS() (*tls.Config, *tls.Config) {
	template := httptest.NewTLSServer(http.NotFoundHandler())
	defer template.Close()
	roots := x509.NewCertPool()
	roots.AddCert(template.Certificate())
	return template.TLS.Clone(), &tls.Config{RootCAs: roots}
}

// consume reads and closes the acquired body and records its outcome.
func consume(ctx context.Context, target string, transport *http.Transport) (int64, string) {
	body, err := open(ctx, target, transport)
	if err != nil {
		return 0, err.Error()
	}
	n, err := io.Copy(io.Discard, body)
	closed := body.Close()
	if err != nil {
		return n, err.Error()
	}
	if closed != nil {
		return n, closed.Error()
	}
	return n, "RECEIVED_COMPLETE"
}

// fetch acquires a URL through the fixture network.
func (f *networkFixture) fetch(target string, config *tls.Config) (int64, string) {
	return consume(context.Background(), target, newTransport(f.lookup, f.dial, config))
}

type zeroBody struct{}

// Read fills the caller-provided buffer with zero bytes.
func (zeroBody) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// TestAcquisitionE2E checks framing, HTTP/2, DNS, redirect, TLS and size handling with real verified TLS.
func TestAcquisitionE2E(t *testing.T) {
	serverTLS, clientTLS := fixtureTLS()
	const ok, chunk = "HTTP/1.1 200 OK\r\n", "3\r\nabc\r\n0\r\n\r\n"
	wires := []struct{ name, wire, expected string }{
		{"content_length", ok + "Content-Length: 3\r\n\r\nabc", "RECEIVED_COMPLETE"},
		{"content_length_zero", ok + "Content-Length: 0\r\n\r\n", "RECEIVED_COMPLETE"},
		{"chunked", ok + "Transfer-Encoding: chunked\r\n\r\n" + chunk, "RECEIVED_COMPLETE"},
		{"early_hints_then_chunked", "HTTP/1.1 103 Early Hints\r\nLink: </fixture>\r\n\r\n" + ok + "Transfer-Encoding: chunked\r\n\r\n" + chunk, "RECEIVED_COMPLETE"},
		{"identity_encoding", ok + "Content-Length: 3\r\nContent-Encoding: identity\r\n\r\nabc", "RECEIVED_COMPLETE"},
		{"truncated_content_length", ok + "Content-Length: 8\r\n\r\nabc", "DOWNLOAD_INCOMPLETE"},
		{"truncated_chunked", ok + "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n", "DOWNLOAD_INCOMPLETE"},
		{"invalid_chunk", ok + "Transfer-Encoding: chunked\r\n\r\nx\r\nabc\r\n0\r\n\r\n", "DOWNLOAD_INCOMPLETE"},
		{"conflicting_content_length", ok + "Content-Length: 3\r\nContent-Length: 4\r\n\r\nabc", "DOWNLOAD_INCOMPLETE"},
		{"negative_content_length", ok + "Content-Length: -1\r\n\r\nabc", "DOWNLOAD_INCOMPLETE"},
		{"oversized_header", ok + "X-Padding: " + strings.Repeat("a", 64<<10) + "\r\nContent-Length: 3\r\n\r\nabc", "DOWNLOAD_INCOMPLETE"},
		{"te_and_cl", ok + "Transfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n" + chunk, "DOWNLOAD_FRAMING_UNSUPPORTED"},
		{"te_and_cl_mixed_case", ok + "tRaNsFeR-EnCoDiNg: chunked\r\ncOnTeNt-LeNgTh: 3\r\n\r\n" + chunk, "DOWNLOAD_FRAMING_UNSUPPORTED"},
		{"close_delimited", ok + "Connection: close\r\n\r\nabc", "DOWNLOAD_FRAMING_UNSUPPORTED"},
		{"content_range", ok + "Content-Length: 3\r\nContent-Range: bytes 0-2/8\r\n\r\nabc", "DOWNLOAD_FRAMING_UNSUPPORTED"},
		{"empty_content_range", ok + "Content-Length: 3\r\nContent-Range:\r\n\r\nabc", "DOWNLOAD_FRAMING_UNSUPPORTED"},
		{"encoded_body", ok + "Content-Length: 3\r\nContent-Encoding: gzip\r\n\r\nabc", "DOWNLOAD_FRAMING_UNSUPPORTED"},
		{"duplicate_encoding", ok + "Content-Length: 3\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\n\r\nabc", "DOWNLOAD_FRAMING_UNSUPPORTED"},
		{"folded_header", ok + "Content-Length: 3\r\n injected: value\r\n\r\nabc", "DOWNLOAD_FRAMING_UNSUPPORTED"},
		{"declared_oversize", ok + "Content-Length: 262144001\r\n\r\n", "LIMIT_EXCEEDED"},
	}
	for _, status := range []int{201, 202, 204, 206, 304, 404, 500} {
		wires = append(wires, struct{ name, wire, expected string }{fmt.Sprintf("status_%d", status), fmt.Sprintf("HTTP/1.1 %d fixture\r\nContent-Length: 3\r\n\r\nabc", status), "DOWNLOAD_HTTP_STATUS"})
	}
	for _, test := range wires {
		// Acquire one prepared HTTP/1 response.
		t.Run(test.name, func(t *testing.T) {
			network := &networkFixture{answers: [][]string{{publicIP}}}
			stop := network.serveWire(t, serverTLS, test.wire)
			n, actual := network.fetch(fixtureURL, clientTLS)
			stop()
			network.check(t, test.expected, actual, n, "HTTP/1.1", 1, slices.Equal(network.dials, []string{publicIP + ":443"}))
		})
	}
	for mode, expected := range map[string]string{"normal": "RECEIVED_COMPLETE", "reset": "DOWNLOAD_INCOMPLETE", "short_length": "DOWNLOAD_INCOMPLETE"} {
		// Acquire one HTTP/2 response with the selected ending.
		t.Run("http2_"+mode, func(t *testing.T) {
			network := &networkFixture{answers: [][]string{{publicIP}}}
			// Send three bytes, then end, reset or fall short of the declared length.
			server := network.serve(true, func(w http.ResponseWriter, _ *http.Request) {
				if mode == "short_length" {
					w.Header().Set("Content-Length", "8")
				}
				io.WriteString(w, "abc")
				w.(http.Flusher).Flush()
				if mode == "reset" {
					panic(http.ErrAbortHandler)
				}
			})
			n, actual := network.fetch(fixtureURL, clientTLS)
			server.Close()
			network.check(t, expected, actual, n, "HTTP/2.0", 1, true)
		})
	}
	for _, denied := range [][]string{{publicIP, "127.0.0.1"}, {publicIP, "::ffff:10.0.0.1"}, {"2606:4700:4700::1111", "fe80::1"}} {
		// Reject a name when any of its addresses is not public.
		t.Run("dns_all_answers_"+denied[1], func(t *testing.T) {
			network := &networkFixture{answers: [][]string{denied}}
			n, actual := network.fetch(fixtureURL, clientTLS)
			network.check(t, "DOWNLOAD_DESTINATION_DENIED", actual, n, "", 0, len(network.dials) == 0)
		})
	}
	public := []string{publicIP}
	for _, test := range []struct {
		name, expected, location string
		answers                  [][]string
		requests                 int
	}{
		{"valid", "RECEIVED_COMPLETE", "https://example.com/final", [][]string{public, {"93.184.216.35"}}, 2},
		{"rebinding", "DOWNLOAD_DESTINATION_DENIED", "https://example.com/final", [][]string{public, {"127.0.0.1"}}, 1},
		{"downgrade", "INVALID_URL", "http://example.com/final", [][]string{public}, 1},
		{"limit", "DOWNLOAD_REDIRECT_LIMIT", "https://example.com/again", [][]string{public, public, public, public, public, public, public}, 6},
	} {
		// Follow redirects while checking every destination again.
		t.Run("redirect_"+test.name, func(t *testing.T) {
			network := &networkFixture{answers: test.answers}
			// Serve the final body or redirect to the configured location.
			server := network.serve(false, func(w http.ResponseWriter, request *http.Request) {
				if request.URL.Path == "/final" {
					io.WriteString(w, "abc")
					return
				}
				http.Redirect(w, request, test.location, http.StatusFound)
			})
			n, actual := network.fetch("https://example.com/start?synthetic=private-marker", clientTLS)
			server.Close()
			network.check(t, test.expected, actual, n, "HTTP/1.1", test.requests, len(network.dials) == test.requests &&
				(test.name != "valid" || network.dials[1] == "93.184.216.35:443") && (test.name != "rebinding" || len(network.hosts) == 2))
		})
	}
	for name, target := range map[string]string{"untrusted_certificate": fixtureURL, "wrong_hostname": "https://wrong.example/start"} {
		// Refuse a server whose certificate does not verify.
		t.Run("tls_"+name, func(t *testing.T) {
			network := &networkFixture{answers: [][]string{public}}
			// Serve a body that must never be requested.
			server := network.serve(false, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "abc") })
			config := clientTLS
			if name == "untrusted_certificate" {
				config = &tls.Config{RootCAs: x509.NewCertPool()}
			}
			n, actual := network.fetch(target, config)
			server.Close()
			network.check(t, "DOWNLOAD_TLS_FAILED", actual, n, "", 0, true)
		})
	}
	for size, expected := range map[int64]string{MaxBytes: "RECEIVED_COMPLETE", MaxBytes + 1: "LIMIT_EXCEEDED"} {
		// Acquire an undeclared body around the size limit.
		t.Run(fmt.Sprintf("body_%d", size), func(t *testing.T) {
			network := &networkFixture{answers: [][]string{public}}
			// Send zero bytes without a declared length.
			server := network.serve(true, func(w http.ResponseWriter, _ *http.Request) {
				w.(http.Flusher).Flush()
				io.CopyN(w, zeroBody{}, size)
			})
			n, actual := network.fetch(fixtureURL, clientTLS)
			server.Close()
			network.check(t, expected, actual, n, "HTTP/2.0", 1, n == size)
		})
	}
}

// TestPendingLookupE2E checks that a stalled lookup ends on cancellation and after its own 30 seconds.
func TestPendingLookupE2E(t *testing.T) {
	for _, cancelled := range []bool{true, false} {
		// Stall the lookup until its context ends.
		t.Run(fmt.Sprintf("cancelled=%t", cancelled), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var limit time.Duration
			stopped := make(chan struct{})
			// Record the lookup limit and wait for the context to end.
			lookup := func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
				deadline, _ := ctx.Deadline()
				limit = time.Until(deadline)
				if cancelled {
					cancel()
				}
				<-ctx.Done()
				close(stopped)
				return nil, ctx.Err()
			}
			network, started := &networkFixture{}, time.Now()
			n, actual := consume(ctx, fixtureURL, newTransport(lookup, network.dial, nil))
			elapsed := time.Since(started)
			expected, inTime := "DOWNLOAD_TIMEOUT", elapsed >= 29*time.Second && elapsed < 35*time.Second
			if cancelled {
				expected, inTime = "DOWNLOAD_CANCELLED", elapsed < time.Second
			}
			select {
			case <-stopped:
			case <-time.After(time.Second):
				t.Error("lookup still running after the acquisition returned")
			}
			t.Logf("limit=%s elapsed=%s", limit, elapsed)
			network.check(t, expected, actual, n, "", 0, inTime && limit > 29*time.Second && limit <= 30*time.Second && len(network.dials) == 0)
		})
	}
}

// TestTotalDeadlineE2E checks that a body that keeps arriving still ends at the total time limit.
func TestTotalDeadlineE2E(t *testing.T) {
	// Send one byte every five seconds until the client gives up.
	verifyBodyDeadline(t, 119*time.Second, 125*time.Second, 20, func(w http.ResponseWriter, request *http.Request) {
		for request.Context().Err() == nil {
			io.WriteString(w, "a")
			w.(http.Flusher).Flush()
			select {
			case <-request.Context().Done():
			case <-time.After(5 * time.Second):
			}
		}
	})
}

// TestIdleBodyDeadlineE2E checks the response body idle time limit.
func TestIdleBodyDeadlineE2E(t *testing.T) {
	// Send headers only and wait for the client to give up.
	verifyBodyDeadline(t, 29*time.Second, 35*time.Second, 0, func(w http.ResponseWriter, request *http.Request) {
		w.(http.Flusher).Flush()
		<-request.Context().Done()
	})
}

// verifyBodyDeadline checks when acquisition gives up and how much of the body had arrived.
func verifyBodyDeadline(t *testing.T, earliest, latest time.Duration, minimum int64, handler http.HandlerFunc) {
	_, clientTLS := fixtureTLS()
	network := &networkFixture{answers: [][]string{{publicIP}}}
	server := network.serve(true, handler)
	started := time.Now()
	n, actual := network.fetch(fixtureURL, clientTLS)
	elapsed := time.Since(started)
	server.Close()
	t.Logf("elapsed=%s", elapsed)
	network.check(t, "DOWNLOAD_TIMEOUT", actual, n, "HTTP/2.0", 1, elapsed >= earliest && elapsed < latest && n >= minimum && (minimum > 0 || n == 0))
}
