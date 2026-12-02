package switchclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Tests for the Reasy firmware family (UGREEN CM933, IP-COM/Tenda OEM). The
// fixture is the answer of a CM933 on firmware 1.1.59.4319.

func TestParseReasyPortStatisticsEdgeCases(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		check   func(*testing.T, []Port)
		wantErr bool
	}{
		{
			name: "down port reports no speed",
			body: `{"list":[{"port":"3","portSt":"0","conSt":"-","sendBy":"0","recvBy":"0",
				"sendPa":"0","recvPa":"0","sendEr":"0","recvEr":"7"}]}`,
			check: func(t *testing.T, ports []Port) {
				if !boolEq(ports[0].LinkUp, false) {
					t.Errorf("link = %v, want down", ports[0].LinkUp)
				}
				if ports[0].LinkSpeedMbps != nil {
					t.Errorf("speed = %v, want nil for a down port", *ports[0].LinkSpeedMbps)
				}
				// Error counters stay readable while the link is down.
				if !uintEq(ports[0].RxBadPkt, 7) {
					t.Errorf("rx errors = %s", formatPort(ports[0]))
				}
			},
		},
		{
			name: "list order is not trusted",
			body: `{"list":[{"port":"10","portSt":"1","conSt":"100M/FDX"},
				{"port":"2","portSt":"1","conSt":"10M/HDX"},
				{"port":"1","portSt":"1","conSt":"2500M/FDX"},
				{"port":"1x","portSt":"0","conSt":"-"}]}`,
			check: func(t *testing.T, ports []Port) {
				if len(ports) != 4 {
					t.Fatalf("got %d ports, want 4", len(ports))
				}
				// A non-numeric id sorts after the numbers: a comparator that
				// mixes numeric and lexical comparison is not transitive.
				got := []string{ports[0].Name, ports[1].Name, ports[2].Name, ports[3].Name}
				want := []string{"1", "2", "10", "1x"}
				for i := range want {
					if got[i] != want[i] {
						t.Fatalf("port order = %v, want %v", got, want)
					}
				}
				if ports[2].LinkSpeedMbps == nil || *ports[2].LinkSpeedMbps != 100 {
					t.Errorf("10M/HDX speed = %v, want 100", ports[2].LinkSpeedMbps)
				}
				if ports[0].LinkSpeedMbps == nil || *ports[0].LinkSpeedMbps != 2500 {
					t.Errorf("2500M speed = %v, want 2500", ports[0].LinkSpeedMbps)
				}
			},
		},
		{
			name: "unknown state is not published",
			body: `{"list":[{"port":"1","portSt":"?","conSt":""}]}`,
			check: func(t *testing.T, ports []Port) {
				if ports[0].LinkUp != nil {
					t.Errorf("link = %v, want nil for an unrecognised state", *ports[0].LinkUp)
				}
				if ports[0].TxBytes != nil {
					t.Errorf("tx bytes = %d, want nil when absent", *ports[0].TxBytes)
				}
			},
		},
		{
			name: "a speed must match the whole mode",
			body: `{"list":[{"port":"1","portSt":"1","conSt":"1000Müll"},
				{"port":"2","portSt":"1","conSt":"1000M/FDX"},
				{"port":"3","portSt":"1","conSt":"100M/HDX"}]}`,
			check: func(t *testing.T, ports []Port) {
				if ports[0].LinkSpeedMbps != nil {
					t.Errorf("speed %q parsed as %d, want nil for an unknown mode",
						"1000Müll", *ports[0].LinkSpeedMbps)
				}
				if ports[1].LinkSpeedMbps == nil || *ports[1].LinkSpeedMbps != 1000 {
					t.Errorf("FDX speed = %v, want 1000", ports[1].LinkSpeedMbps)
				}
				if ports[2].LinkSpeedMbps == nil || *ports[2].LinkSpeedMbps != 100 {
					t.Errorf("HDX speed = %v, want 100", ports[2].LinkSpeedMbps)
				}
			},
		},
		{
			name:    "empty list is missing data",
			body:    `{"list":[]}`,
			wantErr: true,
		},
		{
			name:    "login page instead of json is missing data",
			body:    `<!doctype html><html><body>Login</body></html>`,
			wantErr: true,
		},
		{
			name: "an entry without a port number is ignored",
			body: `{"list":[{"port":"","portSt":"1","conSt":"1000M/FDX"},
				{"port":"1","portSt":"1","conSt":"100M/FDX"}]}`,
			check: func(t *testing.T, ports []Port) {
				if len(ports) != 1 {
					t.Fatalf("got %d ports, want 1: %+v", len(ports), ports)
				}
				if ports[0].Name != "1" {
					t.Errorf("port name = %q, want 1", ports[0].Name)
				}
			},
		},
		{
			name: "a duplicate port number is reported once",
			body: `{"list":[{"port":"1","portSt":"1","conSt":"100M/FDX"},
				{"port":"1","portSt":"0","conSt":"-"}]}`,
			check: func(t *testing.T, ports []Port) {
				if len(ports) != 1 {
					t.Fatalf("got %d ports, want 1: %+v", len(ports), ports)
				}
			},
		},
		{
			name: "a name that normalises to empty falls back to the raw value",
			body: `{"list":[{"port":"Port","portSt":"1","conSt":"100M/FDX"}]}`,
			check: func(t *testing.T, ports []Port) {
				if len(ports) != 1 {
					t.Fatalf("got %d ports, want 1: %+v", len(ports), ports)
				}
				if ports[0].Name != "Port" {
					t.Errorf("port name = %q, want the raw value \"Port\"", ports[0].Name)
				}
			},
		},
		{
			name:    "a list whose entries are all unusable is missing data",
			body:    `{"list":[{"port":"","portSt":"1"}]}`,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ports, err := parseReasyPortStatistics([]byte(tc.body), discardLogger())
			if tc.wantErr {
				if err == nil {
					t.Fatalf("got %d ports, want an error", len(ports))
				}
				if !errors.Is(err, ErrNoData) {
					t.Fatalf("error = %v, want ErrNoData", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseReasyPortStatistics: %v", err)
			}
			tc.check(t, ports)
		})
	}
}

func TestObscurePassword(t *testing.T) {
	// base64("abc") is "YWJj"; every second character is decremented, so the
	// device receives "YVJi".
	if got := obfuscatePassword("abc"); got != "YVJi" {
		t.Errorf("obfuscatePassword(abc) = %q, want %q", got, "YVJi")
	}
	// Padding is part of the encoded value and is transformed like any other
	// character: "ab" -> "YWI=" -> "YVI<".
	if got := obfuscatePassword("ab"); got != "YVI<" {
		t.Errorf("obfuscatePassword(ab) = %q, want %q", got, "YVI<")
	}
}

// reasyDevice emulates the firmware: one session, refused while taken.
type reasyDevice struct {
	mu        sync.Mutex
	token     string
	busy      bool
	requests  []string
	logins    []string // credential payloads, as sent
	referers  []string
	session   string // cookie presented with the statistics request
	statsCode int
	loggedOut bool
	// busyMode emulates errCode 140: "works" hands out a session that serves
	// data anyway, "fails" is the case where the device really has none left.
	busyMode string
}

func newReasyDevice(t *testing.T) (*reasyDevice, *ReasyClient) {
	t.Helper()
	dev := &reasyDevice{token: "c2Vzc2lvbg=="}
	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		dev.mu.Lock()
		dev.requests = append(dev.requests, r.Method+" "+r.URL.Path)
		dev.referers = append(dev.referers, r.Header.Get("Referer"))
		dev.mu.Unlock()

		switch r.URL.Path {
		case pathReasyLogin:
			raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<12))
			body := string(raw)
			dev.mu.Lock()
			dev.logins = append(dev.logins, body)
			busy := dev.busy
			dev.mu.Unlock()
			if busy {
				// Headers must precede the body: a Set-Cookie after Write is
				// silently dropped.
				if dev.busyMode == "works" {
					http.SetCookie(w, &http.Cookie{Name: "Cookies", Value: dev.token, Path: "/"})
				}
				_, _ = w.Write([]byte(`{"errCode":"140"}`))
				return
			}
			// The firmware only accepts the exact byte sequence its own web
			// UI sends; the compact JSON form is answered with 101, which
			// looks like a wrong password. Emulate that so a regression in the
			// separators fails here instead of in the field.
			want := `{"username":"` + testUser + `", "password": "` + obfuscatePassword(testPass) + `"}`
			if body != want {
				_, _ = w.Write([]byte(`{"errCode":"101"}`))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "Cookies", Value: dev.token, Path: "/"})
			_, _ = w.Write([]byte(`{"errCode":"0"}`))
		case pathReasyStats:
			c, err := r.Cookie("Cookies")
			if err != nil {
				// No session: the device answers with its login page.
				_, _ = w.Write([]byte(`<!doctype html><html><body>Login</body></html>`))
				return
			}
			dev.mu.Lock()
			dev.session = c.Value
			dev.mu.Unlock()
			dev.mu.Lock()
			code := dev.statsCode
			dev.mu.Unlock()
			if code != 0 {
				w.WriteHeader(code)
				return
			}
			_, _ = w.Write(loadJSON(t, "reasy_getstatis_ugreen_cm933.json"))
		case pathReasyLogout:
			dev.mu.Lock()
			dev.loggedOut = true
			dev.mu.Unlock()
			_, _ = w.Write([]byte(`{"errCode":"0"}`))
		default:
			http.NotFound(w, r)
		}
	})

	client := NewReasy(Options{
		Address:  strings.TrimPrefix(srv, "http://"),
		Username: testUser,
		Password: testPass,
		Timeout:  5 * time.Second,
		Logger:   discardLogger(),
	})
	return dev, client
}

func TestReasyClientScrape(t *testing.T) {
	dev, client := newReasyDevice(t)

	ports, err := client.PortStatistics(context.Background())
	if err != nil {
		t.Fatalf("PortStatistics: %v", err)
	}
	if len(ports) != 5 {
		t.Fatalf("got %d ports, want 5", len(ports))
	}

	want := []string{"POST " + pathReasyLogin, "GET " + pathReasyStats, "GET " + pathReasyLogout}
	if strings.Join(dev.requests, ",") != strings.Join(want, ",") {
		t.Errorf("requests = %v, want %v", dev.requests, want)
	}
	if !dev.loggedOut {
		t.Error("the session was not released: the web UI stays locked out")
	}
	if dev.session != dev.token {
		t.Errorf("statistics request carried cookie %q, want %q", dev.session, dev.token)
	}
	wantBody := `{"username":"` + testUser + `", "password": "` + obfuscatePassword(testPass) + `"}`
	if len(dev.logins) != 1 || dev.logins[0] != wantBody {
		t.Errorf("login body = %q, want %q", dev.logins, wantBody)
	}
	for _, ref := range dev.referers {
		if ref == "" {
			t.Error("request without Referer")
		}
	}

	if client.SessionActive() {
		t.Error("SessionActive() = true after the session was released")
	}
	if client.SessionReauths() != 1 {
		t.Errorf("SessionReauths() = %d, want 1", client.SessionReauths())
	}
}

// errCode 140 means the device is out of session slots, but it has been
// observed to hand out a working session anyway. The statistics request is the
// only reliable test, so a 140 alone must not fail the scrape.
func TestReasyClientSessionBusyButServing(t *testing.T) {
	dev, client := newReasyDevice(t)
	dev.busy = true
	dev.busyMode = "works"

	ports, err := client.PortStatistics(context.Background())
	if err != nil {
		t.Fatalf("PortStatistics: %v (a 140 alone must not fail the scrape)", err)
	}
	if len(ports) != 5 {
		t.Errorf("got %d ports, want 5", len(ports))
	}
	if !dev.loggedOut {
		t.Error("the session was not released")
	}
}

// ...and when the device really has none left, the error has to say so.
func TestReasyClientSessionExhausted(t *testing.T) {
	dev, client := newReasyDevice(t)
	dev.busy = true
	dev.busyMode = "fails"

	_, err := client.PortStatistics(context.Background())
	if err == nil {
		t.Fatal("expected an error when the device serves no session at all")
	}
	if !strings.Contains(err.Error(), "140") {
		t.Errorf("error = %v, want it to name errCode 140", err)
	}
	if client.SessionActive() {
		t.Error("SessionActive() = true without a session")
	}
	if client.SessionReauths() != 0 {
		t.Errorf("SessionReauths() = %d, want 0", client.SessionReauths())
	}
}

func TestReasyClientLogoutOnFailure(t *testing.T) {
	dev, client := newReasyDevice(t)
	dev.statsCode = http.StatusInternalServerError

	if _, err := client.PortStatistics(context.Background()); err == nil {
		t.Fatal("expected an error for the failing statistics request")
	}
	if !dev.loggedOut {
		t.Error("the session was not released after a failed request")
	}
}

func TestReasyClientWrongPassword(t *testing.T) {
	srv := newTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"errCode":"101"}`))
	})
	client := NewReasy(Options{
		Address:  strings.TrimPrefix(srv, "http://"),
		Username: testUser,
		Password: "wrong",
		Timeout:  5 * time.Second,
		Logger:   discardLogger(),
	})
	_, err := client.PortStatistics(context.Background())
	if err == nil || !strings.Contains(err.Error(), "101") {
		t.Fatalf("error = %v, want the device errCode to be reported", err)
	}
}

func TestReasyLoginBody(t *testing.T) {
	// The separators are part of the protocol: the device rejects the compact
	// JSON form with errCode 101.
	body := reasyLoginBody("admin", "YVJi")
	want := `{"username":"admin", "password": "YVJi"}`
	if body != want {
		t.Errorf("body = %q, want %q", body, want)
	}

	// The obfuscated password routinely ends in '<' (base64 padding '=' shifted
	// by one). It must reach the device literally: json.Marshal escapes it to
	// \u003c and the device answers 101.
	body = reasyLoginBody("admin", "YVI<")
	if want := `{"username":"admin", "password": "YVI<"}`; body != want {
		t.Errorf("body = %q, want %q", body, want)
	}

	// Values are still escaped properly.
	body = reasyLoginBody(`ad"min`, `a\b`)
	if !strings.Contains(body, `\"min`) || !strings.Contains(body, `a\\b`) {
		t.Errorf("body is not valid JSON escaping: %q", body)
	}
}

// The scrape deadline must not keep the session slot occupied: if the
// statistics request runs into it, the logout still has to reach the device.
func TestReasyClientLogoutAfterCancelledScrape(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	loggedOut := make(chan string, 1)
	statsEntered := make(chan struct{})
	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case pathReasyLogin:
			http.SetCookie(w, &http.Cookie{Name: "Cookies", Value: "tok", Path: "/"})
			_, _ = w.Write([]byte(`{"errCode":"0"}`))
		case pathReasyStats:
			close(statsEntered)
			<-ctx.Done() // never answers, the scrape runs into its deadline
		case pathReasyLogout:
			loggedOut <- r.Header.Get("Cookie")
			_, _ = w.Write([]byte(`{"errCode":"0"}`))
		}
	})
	client := NewReasy(Options{
		Address:  strings.TrimPrefix(srv, "http://"),
		Username: testUser,
		Password: testPass,
		Timeout:  5 * time.Second,
		Logger:   discardLogger(),
	})

	go func() {
		<-statsEntered
		cancel()
	}()

	if _, err := client.PortStatistics(ctx); err == nil {
		t.Fatal("expected an error from the aborted statistics request")
	}

	// PortStatistics releases the session before it returns, so the request
	// has either arrived already or it never will.
	select {
	case cookie := <-loggedOut:
		if !strings.Contains(cookie, "tok") {
			t.Errorf("logout carried cookie %q, want the session cookie", cookie)
		}
	default:
		t.Fatal("logout did not reach the device after the scrape deadline")
	}
}

// errCode 140 is a hint, not a diagnosis: it must survive into the error without
// replacing the actual cause, and it must not claim an exhausted session when the
// session merely returned a broken body.
func TestReasyClientErrorKeepsCauseAndHint(t *testing.T) {
	tests := []struct {
		name    string
		busy    bool
		stats   func(w http.ResponseWriter, r *http.Request)
		wantSub []string
		absent  []string
	}{
		{
			name: "140 with a failing request",
			busy: true,
			stats: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			},
			wantSub: []string{"500", reasySessionBusy},
			absent:  []string{"out of sessions"},
		},
		{
			name: "140 with a malformed body",
			busy: true,
			stats: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"list":`))
			},
			wantSub: []string{"parsing", reasySessionBusy},
			absent:  []string{"out of sessions", "login page"},
		},
		{
			name: "140 with the login page",
			busy: true,
			stats: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`<!doctype html><html><body>Login</body></html>`))
			},
			wantSub: []string{"login page", reasySessionBusy, "out of sessions"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case pathReasyLogin:
					if tc.busy {
						_, _ = w.Write([]byte(`{"errCode":"140"}`))
						return
					}
					_, _ = w.Write([]byte(`{"errCode":"0"}`))
				case pathReasyStats:
					tc.stats(w, r)
				default:
					_, _ = w.Write([]byte(`{"errCode":"0"}`))
				}
			})
			client := NewReasy(Options{
				Address:  strings.TrimPrefix(srv, "http://"),
				Username: testUser,
				Password: testPass,
				Timeout:  5 * time.Second,
				Logger:   discardLogger(),
			})
			_, err := client.PortStatistics(context.Background())
			if err == nil {
				t.Fatal("expected an error")
			}
			for _, want := range tc.wantSub {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error = %v, want it to contain %q", err, want)
				}
			}
			for _, bad := range tc.absent {
				if strings.Contains(err.Error(), bad) {
					t.Errorf("error = %v, must not contain %q", err, bad)
				}
			}
		})
	}
}

// The session is one transaction per client: login, read, logout. The cookie jar
// is shared, so two interleaved calls would read with each other's session and
// log it out on the way back. This test would not catch that as a data race -
// it asserts that the requests never overlap.
func TestReasyClientSerializesSessions(t *testing.T) {
	var inFlight, maxInFlight int64
	var mu sync.Mutex

	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		inFlight++
		if inFlight > maxInFlight {
			maxInFlight = inFlight
		}
		mu.Unlock()
		defer func() {
			mu.Lock()
			inFlight--
			mu.Unlock()
		}()

		switch r.URL.Path {
		case pathReasyLogin:
			http.SetCookie(w, &http.Cookie{Name: "Cookies", Value: "tok", Path: "/"})
			_, _ = w.Write([]byte(`{"errCode":"0"}`))
		case pathReasyStats:
			_, _ = w.Write(loadJSON(t, "reasy_getstatis_ugreen_cm933.json"))
		default:
			_, _ = w.Write([]byte(`{"errCode":"0"}`))
		}
	})
	client := NewReasy(Options{
		Address:  strings.TrimPrefix(srv, "http://"),
		Username: testUser,
		Password: testPass,
		Timeout:  5 * time.Second,
		Logger:   discardLogger(),
	})

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := client.PortStatistics(context.Background()); err != nil {
				t.Errorf("PortStatistics: %v", err)
			}
		}()
	}
	wg.Wait()

	if maxInFlight > 1 {
		t.Errorf("%d requests were in flight at once, want 1", maxInFlight)
	}
}

// A scrape that is already cancelled must not queue behind a running
// transaction: it would hold a scrape slot for a request it will discard.
func TestReasyClientCancelledCallDoesNotQueue(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case pathReasyLogin:
			_, _ = w.Write([]byte(`{"errCode":"0"}`))
		case pathReasyStats:
			close(entered)
			<-release
			_, _ = w.Write(loadJSON(t, "reasy_getstatis_ugreen_cm933.json"))
		default:
			_, _ = w.Write([]byte(`{"errCode":"0"}`))
		}
	})
	client := NewReasy(Options{
		Address:  strings.TrimPrefix(srv, "http://"),
		Username: testUser,
		Password: testPass,
		Timeout:  5 * time.Second,
		Logger:   discardLogger(),
	})

	done := make(chan error, 1)
	go func() {
		_, err := client.PortStatistics(context.Background())
		done <- err
	}()
	<-entered

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.PortStatistics(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("PortStatistics on a cancelled context = %v, want context.Canceled", err)
	}

	close(release)
	if err := <-done; err != nil {
		t.Errorf("first call: %v", err)
	}
}

// reasyPortBefore must keep a total order: numeric IDs by value, everything else
// after them in lexical order. Each branch is pinned so a change to the
// strategy is a deliberate one.
func TestReasyPortBefore(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{"2", "10", true},   // both numeric: by value
		{"10", "2", false},  // both numeric: by value
		{"5", "5", false},   // equal is not "before"
		{" 3 ", "4", true},  // whitespace is trimmed before comparing
		{"2", "1x", true},   // a numeric ID sorts before a non-numeric one
		{"1x", "2", false},  // and the reverse
		{"1x", "2x", true},  // both non-numeric: lexical
		{"2x", "1x", false}, // both non-numeric: lexical
	}
	for _, tc := range tests {
		if got := reasyPortBefore(tc.a, tc.b); got != tc.want {
			t.Errorf("reasyPortBefore(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

// parseReasyLinkSpeed must only accept a complete negotiated mode and must not
// publish a speed for a value the device never reported.
func TestParseReasyLinkSpeed(t *testing.T) {
	tests := []struct {
		in   string
		want *uint64
	}{
		{"1000M/FDX", ptr(uint64(1000))},
		{"100M/HDX", ptr(uint64(100))},
		{"2500M/FDX", ptr(uint64(2500))},
		{"10m/fdx", ptr(uint64(10))}, // case is folded before matching
		{"", nil},                    // empty is no sample
		{"-", nil},                   // a dash is the "no value" marker
		{"1000Müll", nil},            // a prefix match is not the whole mode
		{"1000MbpsFull", nil},        // the JSON family spelling, not Reasy
		// 23 nines overflows a 64-bit integer: the regex matches, the parse fails.
		{"99999999999999999999999M/FDX", nil},
	}
	for _, tc := range tests {
		got := parseReasyLinkSpeed(tc.in)
		switch {
		case tc.want == nil && got != nil:
			t.Errorf("parseReasyLinkSpeed(%q) = %d, want nil", tc.in, *got)
		case tc.want != nil && (got == nil || *got != *tc.want):
			t.Errorf("parseReasyLinkSpeed(%q) = %v, want %d", tc.in, got, *tc.want)
		}
	}
}

// The Reasy firmware exposes no PoE or spanning tree data, so those calls must
// report "unsupported" rather than fabricate a sample or a zero.
func TestReasyClientReportsUnsupportedFeatures(t *testing.T) {
	client := &ReasyClient{}
	if _, err := client.PoEPorts(context.Background()); !errors.Is(err, ErrUnsupported) {
		t.Errorf("PoEPorts err = %v, want ErrUnsupported", err)
	}
	if _, err := client.PoESystem(context.Background()); !errors.Is(err, ErrUnsupported) {
		t.Errorf("PoESystem err = %v, want ErrUnsupported", err)
	}
	if _, err := client.STPPorts(context.Background()); !errors.Is(err, ErrUnsupported) {
		t.Errorf("STPPorts err = %v, want ErrUnsupported", err)
	}
}

// An HTTP error while logging in must surface as an error, not be misread as
// "no data" (which would trigger a pointless authorise-and-retry).
func TestReasyClientLoginHTTPError(t *testing.T) {
	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == pathReasyLogin {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		http.NotFound(w, r)
	})
	client := NewReasy(Options{
		Address:  strings.TrimPrefix(srv, "http://"),
		Username: testUser,
		Password: testPass,
		Timeout:  5 * time.Second,
		Logger:   discardLogger(),
	})
	_, err := client.PortStatistics(context.Background())
	if err == nil {
		t.Fatal("want an error when the login answers 500")
	}
	if !strings.Contains(err.Error(), "unexpected status") {
		t.Errorf("error = %v, want it to mention the unexpected status", err)
	}
}

// Releasing the session must never abort a scrape: logout swallows a failed
// request and only logs it, so a dead device at logout time is not a scrape error.
func TestReasyClientLogoutSwallowsConnectionError(t *testing.T) {
	// Point the client at a port that is no longer listening.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	addr := strings.TrimPrefix(srv.URL, "http://")
	srv.Close()

	client := &ReasyClient{
		baseURL: "http://" + addr,
		http:    &http.Client{Timeout: 2 * time.Second},
		logger:  discardLogger(),
		sem:     make(chan struct{}, 1),
	}
	// Must not panic; logout has no return value by design.
	client.logout(context.Background())
}

// A response with more ports than maxRows is bounded, not published wholesale.
func TestParseReasyPortStatisticsBoundsRowCount(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"list":[`)
	for i := 1; i <= maxRows+10; i++ {
		if i > 1 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"port":"%d","portSt":"1","conSt":"1000M/FDX","sendBy":"1","recvBy":"1","sendPa":"1","recvPa":"1","sendEr":"0","recvEr":"0"}`, i)
	}
	b.WriteString("]}")
	ports, err := parseReasyPortStatistics([]byte(b.String()), discardLogger())
	if err != nil {
		t.Fatalf("parseReasyPortStatistics: %v", err)
	}
	if len(ports) != maxRows {
		t.Errorf("got %d ports, want %d (bounded by maxRows)", len(ports), maxRows)
	}
}

// When the device answers the login with something that is not JSON, that must
// be reported as a parse failure, not treated as a successful login.
func TestReasyClientLoginNonJSON(t *testing.T) {
	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == pathReasyLogin {
			_, _ = w.Write([]byte("<html><body>not json</body></html>"))
			return
		}
		http.NotFound(w, r)
	})
	client := NewReasy(Options{
		Address:  strings.TrimPrefix(srv, "http://"),
		Username: testUser,
		Password: testPass,
		Timeout:  5 * time.Second,
		Logger:   discardLogger(),
	})
	_, err := client.PortStatistics(context.Background())
	if err == nil {
		t.Fatal("want an error when the login answer is not JSON")
	}
	if !strings.Contains(err.Error(), "not the expected JSON") {
		t.Errorf("error = %v, want it to mention the non-JSON answer", err)
	}
}

// A URL the HTTP client cannot parse must fail the request build for login and
// get, and must not panic the (deliberately quiet) logout.
func TestReasyClientRequestBuildErrors(t *testing.T) {
	client := &ReasyClient{
		baseURL:  "http://bad host with spaces",
		http:     &http.Client{Timeout: 2 * time.Second},
		logger:   discardLogger(),
		username: testUser,
		password: obfuscatePassword(testPass),
		sem:      make(chan struct{}, 1),
	}
	if _, err := client.login(context.Background()); err == nil {
		t.Error("login: want an error when the request cannot be built")
	}
	if _, err := client.get(context.Background(), pathReasyStats); err == nil {
		t.Error("get: want an error when the request cannot be built")
	}
	client.logout(context.Background()) // must not panic
}

// A login request that cannot connect must surface as an error.
func TestReasyClientLoginConnectionError(t *testing.T) {
	// Point the client at a port that is no longer listening.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	addr := strings.TrimPrefix(srv.URL, "http://")
	srv.Close()

	client := &ReasyClient{
		baseURL:  "http://" + addr,
		http:     &http.Client{Timeout: 2 * time.Second},
		logger:   discardLogger(),
		username: testUser,
		password: obfuscatePassword(testPass),
		sem:      make(chan struct{}, 1),
	}
	_, err := client.login(context.Background())
	if err == nil {
		t.Fatal("want an error when the login request fails to connect")
	}
	if !strings.Contains(err.Error(), "requesting") {
		t.Errorf("error = %v, want it to mention the request failure", err)
	}
}

// A login response body that fails to read mid-stream must surface as a read error.
func TestReasyClientLoginReadError(t *testing.T) {
	client := &ReasyClient{
		baseURL:  "http://127.0.0.1:8080",
		http:     &http.Client{Timeout: 2 * time.Second, Transport: &failingTransport{}},
		logger:   discardLogger(),
		username: testUser,
		password: obfuscatePassword(testPass),
		sem:      make(chan struct{}, 1),
	}
	_, err := client.login(context.Background())
	if err == nil {
		t.Fatal("want an error when reading the login answer fails")
	}
	if !strings.Contains(err.Error(), "reading") {
		t.Errorf("error = %v, want it to mention the read failure", err)
	}
}

// A statistics response body that fails to read mid-stream must surface as a read error.
func TestReasyClientGetReadError(t *testing.T) {
	client := &ReasyClient{
		baseURL: "http://127.0.0.1:8080",
		http:    &http.Client{Timeout: 2 * time.Second, Transport: &failingTransport{}},
		logger:  discardLogger(),
		sem:     make(chan struct{}, 1),
	}
	_, err := client.get(context.Background(), pathReasyStats)
	if err == nil {
		t.Fatal("want an error when reading the response fails")
	}
	if !strings.Contains(err.Error(), "reading") {
		t.Errorf("error = %v, want it to mention the read failure", err)
	}
}
