package switchclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Tests for the JSON firmware family of issue #6. The protocol and the payload
// come from @jauling's report on a Goodtop ZX310S-8T2XS.

func loadJSON(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}
	return data
}

func TestParseJSONPortStatistics(t *testing.T) {
	ports, err := parseJSONPortStatistics(loadJSON(t, "port_statistics.json"), discardLogger())
	if err != nil {
		t.Fatalf("parseJSONPortStatistics: %v", err)
	}
	if len(ports) != 10 {
		t.Fatalf("got %d ports, want 10", len(ports))
	}

	// Ports are top-level keys, so ordering has to be restored numerically.
	// Without that, Port_10 would sort before Port_2.
	want := []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "10"}
	for i, name := range want {
		if ports[i].Name != name {
			t.Errorf("ports[%d].Name = %q, want %q", i, ports[i].Name, name)
		}
	}

	first := ports[0]
	if !boolEq(first.Enabled, true) || !boolEq(first.LinkUp, true) {
		t.Errorf("port 1 = %s, want enabled and up", formatPort(first))
	}
	if !uintEq(first.TxGoodPkt, 45569130) || !uintEq(first.RxBadPkt, 412) {
		t.Errorf("port 1 counters = %s", formatPort(first))
	}
	if first.LinkSpeedMbps == nil || *first.LinkSpeedMbps != 1000 {
		t.Errorf("port 1 speed = %v, want 1000", first.LinkSpeedMbps)
	}

	// Byte counters when the device reports them; a down port reports none.
	if !uintEq(first.TxBytes, 182376520401) || !uintEq(first.RxBytes, 4934930693948) {
		t.Errorf("port 1 bytes = %s", formatPort(first))
	}
	if ports[2].TxBytes != nil || ports[2].RxBytes != nil {
		t.Errorf("port 3 bytes = %s, want no sample for a down port", formatPort(ports[2]))
	}

	// 2500MbpsFull, the reason this firmware is worth supporting.
	if ports[1].LinkSpeedMbps == nil || *ports[1].LinkSpeedMbps != 2500 {
		t.Errorf("port 2 speed = %v, want 2500", ports[1].LinkSpeedMbps)
	}
	// 10GbpsFull has to be converted to Mbps.
	if ports[8].LinkSpeedMbps == nil || *ports[8].LinkSpeedMbps != 10000 {
		t.Errorf("port 9 speed = %v, want 10000", ports[8].LinkSpeedMbps)
	}
	// A down port reports no speed at all rather than zero.
	if ports[2].LinkSpeedMbps != nil {
		t.Errorf("port 3 speed = %d, want no sample for a down port", *ports[2].LinkSpeedMbps)
	}
	if !boolEq(ports[3].Enabled, false) {
		t.Errorf("port 4 = %s, want disabled", formatPort(ports[3]))
	}
	// A dash must produce no counter, exactly as in the HTML family.
	if ports[9].TxBadPkt != nil {
		t.Errorf("port 10 TxBadPkt = %d, want no sample", *ports[9].TxBadPkt)
	}
}

func TestParseJSONLinkStatus(t *testing.T) {
	tests := []struct {
		in    string
		up    *bool
		speed *uint64
	}{
		{"1000MbpsFull", ptr(true), ptr(uint64(1000))},
		{"2500MbpsFull", ptr(true), ptr(uint64(2500))},
		{"100MbpsHalf", ptr(true), ptr(uint64(100))},
		{"10GbpsFull", ptr(true), ptr(uint64(10000))},
		{"Down", ptr(false), nil},
		{"", ptr(false), nil},
		{"-", ptr(false), nil},
		// The HTML family spellings still work through the fallback.
		{"Link Up", ptr(true), nil},
		{"Link Down", ptr(false), nil},
		// Something new stays unknown rather than being guessed at.
		{"Negotiating", nil, nil},
	}
	for _, tc := range tests {
		up, speed := parseJSONLinkStatus(tc.in)
		switch {
		case tc.up == nil && up != nil:
			t.Errorf("parseJSONLinkStatus(%q) up = %t, want nil", tc.in, *up)
		case tc.up != nil && !boolEq(up, *tc.up):
			t.Errorf("parseJSONLinkStatus(%q) up = %v, want %t", tc.in, up, *tc.up)
		}
		switch {
		case tc.speed == nil && speed != nil:
			t.Errorf("parseJSONLinkStatus(%q) speed = %d, want nil", tc.in, *speed)
		case tc.speed != nil && (speed == nil || *speed != *tc.speed):
			t.Errorf("parseJSONLinkStatus(%q) speed = %v, want %d", tc.in, speed, *tc.speed)
		}
	}
}

// A login page instead of JSON is the "not authorised yet" case and must be
// reported as missing data so the caller authorises and retries.
func TestParseJSONRejectsNonJSON(t *testing.T) {
	_, err := parseJSONPortStatistics([]byte("<html><body>Login</body></html>"), discardLogger())
	if !errors.Is(err, ErrNoData) {
		t.Fatalf("err = %v, want ErrNoData", err)
	}
	// Valid JSON with no port entries is equally useless.
	if _, err := parseJSONPortStatistics([]byte(`{"PortNum":"0"}`), discardLogger()); !errors.Is(err, ErrNoData) {
		t.Fatalf("err = %v, want ErrNoData", err)
	}
}

// jsonSwitch emulates the device: statistics only after /authorize.
type jsonSwitch struct {
	mu         sync.Mutex
	authorised bool
	authCalls  int
	statsCalls int
	lastQuery  url.Values
}

func (s *jsonSwitch) handler(t *testing.T) http.HandlerFunc {
	t.Helper()
	stats := loadJSON(t, "port_statistics.json")

	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()

		switch r.URL.Path {
		case pathAuthorize:
			s.authCalls++
			s.lastQuery = r.URL.Query()
			if r.URL.Query().Get("loginusr") == md5Hex(testUser) &&
				r.URL.Query().Get("loginpwd") == md5Hex(testPass) {
				s.authorised = true
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"result":"ok"}`))
				return
			}
			_, _ = w.Write([]byte("<html>Login</html>"))
		case pathPortStatsJSON:
			s.statsCalls++
			if !s.authorised {
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte("<html>Login</html>"))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(stats)
		default:
			http.NotFound(w, r)
		}
	}
}

func (s *jsonSwitch) counts() (auth, stats int, q url.Values) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authCalls, s.statsCalls, s.lastQuery
}

func newJSONClientFor(t *testing.T, handler http.HandlerFunc) *JSONClient {
	t.Helper()
	srv := newTestServer(t, handler)
	return NewJSON(Options{
		Address:  strings.TrimPrefix(srv, "http://"),
		Username: testUser,
		Password: testPass,
		Timeout:  5 * time.Second,
		Logger:   discardLogger(),
	})
}

func TestJSONClientAuthorisesThenReadsStatistics(t *testing.T) {
	sw := &jsonSwitch{}
	client := newJSONClientFor(t, sw.handler(t))

	ports, err := client.PortStatistics(context.Background())
	if err != nil {
		t.Fatalf("PortStatistics: %v", err)
	}
	if len(ports) != 10 {
		t.Fatalf("got %d ports, want 10", len(ports))
	}

	auth, stats, query := sw.counts()
	if auth != 1 {
		t.Errorf("authorised %d times, want 1", auth)
	}
	if stats != 2 {
		t.Errorf("read the statistics %d times, want 2 (before and after authorising)", stats)
	}
	// The credentials are hashed separately, unlike the HTML family.
	if got := query.Get("loginusr"); got != md5Hex(testUser) {
		t.Errorf("loginusr = %q, want md5 of the username alone", got)
	}
	if got := query.Get("loginpwd"); got != md5Hex(testPass) {
		t.Errorf("loginpwd = %q, want md5 of the password alone", got)
	}
	if query.Get("loginusr") == md5Hex(testUser+testPass) {
		t.Error("the JSON firmware must not receive the combined token")
	}

	// The session is reused.
	if _, err := client.PortStatistics(context.Background()); err != nil {
		t.Fatalf("second PortStatistics: %v", err)
	}
	if auth, _, _ := sw.counts(); auth != 1 {
		t.Errorf("authorised %d times across two scrapes, want 1", auth)
	}
}

func TestJSONClientReportsBadCredentials(t *testing.T) {
	sw := &jsonSwitch{}
	client := NewJSON(Options{
		Address:  strings.TrimPrefix(newTestServer(t, sw.handler(t)), "http://"),
		Username: testUser,
		Password: "wrong",
		Timeout:  5 * time.Second,
		Logger:   discardLogger(),
	})

	_, err := client.PortStatistics(context.Background())
	if !errors.Is(err, ErrNoData) {
		t.Fatalf("err = %v, want it to wrap ErrNoData", err)
	}
	if auth, _, _ := sw.counts(); auth != 1 {
		t.Errorf("authorised %d times, want exactly 1", auth)
	}
}

// The session gauge follows the authorisation: established on the first
// served poll, dropped when the device stops serving data, re-counted after a
// successful re-authorisation.
func TestJSONClientTracksSessionState(t *testing.T) {
	sw := &jsonSwitch{}
	client := newJSONClientFor(t, sw.handler(t))

	if client.SessionActive() || client.SessionReauths() != 0 {
		t.Fatalf("fresh client: active=%v reauths=%d, want false/0",
			client.SessionActive(), client.SessionReauths())
	}

	if _, err := client.PortStatistics(context.Background()); err != nil {
		t.Fatalf("first PortStatistics: %v", err)
	}
	if !client.SessionActive() || client.SessionReauths() != 1 {
		t.Errorf("after first poll: active=%v reauths=%d, want true/1",
			client.SessionActive(), client.SessionReauths())
	}

	// The device forgets the session: the next poll must re-authorise and the
	// reauth must be counted.
	sw.mu.Lock()
	sw.authorised = false
	sw.mu.Unlock()
	if _, err := client.PortStatistics(context.Background()); err != nil {
		t.Fatalf("re-authorisation poll: %v", err)
	}
	if !client.SessionActive() || client.SessionReauths() != 2 {
		t.Errorf("after re-authorisation: active=%v reauths=%d, want true/2",
			client.SessionActive(), client.SessionReauths())
	}

	// Bad credentials: the poll fails and the gauge drops.
	sw.mu.Lock()
	sw.authorised = false
	sw.mu.Unlock()
	bad := NewJSON(Options{
		Address:  strings.TrimPrefix(newTestServer(t, sw.handler(t)), "http://"),
		Username: testUser,
		Password: "wrong",
		Timeout:  5 * time.Second,
		Logger:   discardLogger(),
	})
	if _, err := bad.PortStatistics(context.Background()); err == nil {
		t.Fatal("want a failed poll with bad credentials")
	}
	if bad.SessionActive() {
		t.Error("bad-credential client reports an active session")
	}
}

func TestJSONClientRejectsErrorStatus(t *testing.T) {
	client := newJSONClientFor(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	})
	_, err := client.PortStatistics(context.Background())
	if err == nil {
		t.Fatal("want an error")
	}
	if !strings.Contains(err.Error(), "unexpected status") {
		t.Errorf("err = %v, want it to mention the status", err)
	}
}

// No PoE endpoint has been reported for this family, so the methods must say so
// rather than silently returning nothing.
func TestJSONClientReportsPoEUnsupported(t *testing.T) {
	client := newJSONClientFor(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	if _, err := client.PoEPorts(context.Background()); !errors.Is(err, ErrUnsupported) {
		t.Errorf("PoEPorts err = %v, want ErrUnsupported", err)
	}
	if _, err := client.PoESystem(context.Background()); !errors.Is(err, ErrUnsupported) {
		t.Errorf("PoESystem err = %v, want ErrUnsupported", err)
	}
}

// No spanning tree endpoint has been reported for this family, so the method
// must say so rather than silently returning nothing.
func TestJSONClientReportsSTPUnsupported(t *testing.T) {
	client := &JSONClient{}
	if _, err := client.STPPorts(context.Background()); !errors.Is(err, ErrUnsupported) {
		t.Errorf("STPPorts err = %v, want ErrUnsupported", err)
	}
}

// When there is no session and the authorise call itself fails, that failure
// must be surfaced, not swallowed into a "no data" retry loop.
func TestJSONClientAuthorizeFailure(t *testing.T) {
	client := newJSONClientFor(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case pathPortStatsJSON:
			// No session: answer with the login page so readPorts reports ErrNoData.
			_, _ = w.Write([]byte("<html><body>Login</body></html>"))
		case pathAuthorize:
			w.WriteHeader(http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	})
	_, err := client.PortStatistics(context.Background())
	if err == nil {
		t.Fatal("want an error when authorisation fails")
	}
	if !strings.Contains(err.Error(), "authorisation also failed") {
		t.Errorf("error = %v, want it to mention the authorisation failure", err)
	}
}

// A device that cannot be reached at all must produce a request error, not be
// misread as "no data" (which would trigger a pointless authorise-and-retry).
func TestJSONClientGetConnectionError(t *testing.T) {
	// Point the client at a port that is no longer listening.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	addr := strings.TrimPrefix(srv.URL, "http://")
	srv.Close()

	client := NewJSON(Options{
		Address:  addr,
		Username: testUser,
		Password: testPass,
		Timeout:  2 * time.Second,
		Logger:   discardLogger(),
	})
	_, err := client.PortStatistics(context.Background())
	if err == nil {
		t.Fatal("want a connection error when the device is unreachable")
	}
}

// A duplicate Port_Id, a non-object entry and an unrecognised Port_Status must
// not break the parse: the duplicate is dropped, the unreadable entry is
// skipped, and an unknown state is published as no sample rather than a guess.
func TestParseJSONPortStatisticsEdgeCases(t *testing.T) {
	data := `{
		"Port_1": {"Port_Id":"1","Port_Status":"Enable","Link_Status":"1000MbpsFull","TxGoodPkt":"100","TxBadPkt":"0","RxGoodPkt":"200","RxBadPkt":"0","TxBytes":"1000","RxBytes":"2000"},
		"Port_2": {"Port_Id":"1","Port_Status":"Enable","Link_Status":"1000MbpsFull","TxGoodPkt":"300","TxBadPkt":"0","RxGoodPkt":"400","RxBadPkt":"0","TxBytes":"3000","RxBytes":"4000"},
		"Port_3": "not an object",
		"Port_4": {"Port_Status":"Bogus","Link_Status":"100MbpsFull","TxGoodPkt":"500","TxBadPkt":"0","RxGoodPkt":"600","RxBadPkt":"0","TxBytes":"5000","RxBytes":"6000"}
	}`
	ports, err := parseJSONPortStatistics([]byte(data), discardLogger())
	if err != nil {
		t.Fatalf("parseJSONPortStatistics: %v", err)
	}
	// The duplicated "1" is reported once, the non-object entry is skipped, and
	// the entry without a Port_Id falls back to its key's index.
	if len(ports) != 2 {
		t.Fatalf("got %d ports, want 2: %+v", len(ports), ports)
	}
	byName := make(map[string]Port, len(ports))
	for _, p := range ports {
		byName[p.Name] = p
	}
	if _, ok := byName["1"]; !ok {
		t.Errorf("port 1 missing from %+v", ports)
	}
	got := byName["4"]
	if got.Name != "4" {
		t.Errorf("missing Port_Id should fall back to index 4, got %+v", got)
	}
	if got.Enabled != nil {
		t.Errorf("port 4 Enabled = %v, want nil for an unrecognised state", *got.Enabled)
	}
	// A recognised link status is still reported alongside the unknown one.
	if !boolEq(got.LinkUp, true) {
		t.Errorf("port 4 LinkUp = %v, want true", got.LinkUp)
	}
}

// A "Port_N" key whose N is not a number is skipped, and a link status the
// exporter does not recognise is published as no sample.
func TestParseJSONPortStatisticsEdgeBranches(t *testing.T) {
	data := `{
		"Port_1": {"Port_Id":"1","Port_Status":"Enable","Link_Status":"Negotiating","TxGoodPkt":"100","TxBadPkt":"0","RxGoodPkt":"200","RxBadPkt":"0","TxBytes":"1000","RxBytes":"2000"},
		"Port_abc": {"Port_Id":"abc","Port_Status":"Enable","Link_Status":"1000MbpsFull","TxGoodPkt":"1","TxBadPkt":"0","RxGoodPkt":"1","RxBadPkt":"0","TxBytes":"1","RxBytes":"1"}
	}`
	ports, err := parseJSONPortStatistics([]byte(data), discardLogger())
	if err != nil {
		t.Fatalf("parseJSONPortStatistics: %v", err)
	}
	// Port_abc is skipped (non-numeric index), leaving only port 1.
	if len(ports) != 1 {
		t.Fatalf("got %d ports, want 1: %+v", len(ports), ports)
	}
	// "Negotiating" is not a recognised link status: no sample is published.
	if ports[0].LinkUp != nil {
		t.Errorf("port 1 LinkUp = %v, want nil for an unrecognised status", *ports[0].LinkUp)
	}
}

// A speed that matches the regex but overflows a 64-bit integer means the link
// is up, with no speed published: the device never reported that value.
func TestParseJSONLinkStatusOverflow(t *testing.T) {
	up, speed := parseJSONLinkStatus("99999999999999999999999Mbps")
	if !boolEq(up, true) {
		t.Errorf("up = %v, want true for an overflowed speed", up)
	}
	if speed != nil {
		t.Errorf("speed = %d, want nil for an overflowed value", *speed)
	}
}

// A response with more ports than maxRows is bounded, not published wholesale:
// one compromised or buggy device should not create an unbounded series.
func TestParseJSONPortStatisticsBoundsRowCount(t *testing.T) {
	var b strings.Builder
	b.WriteString("{")
	for i := 1; i <= maxRows+10; i++ {
		if i > 1 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"Port_%d": {"Port_Id":"%d","Port_Status":"Enable","Link_Status":"1000MbpsFull","TxGoodPkt":"1","TxBadPkt":"0","RxGoodPkt":"1","RxBadPkt":"0","TxBytes":"1","RxBytes":"1"}`, i, i)
	}
	b.WriteString("}")
	ports, err := parseJSONPortStatistics([]byte(b.String()), discardLogger())
	if err != nil {
		t.Fatalf("parseJSONPortStatistics: %v", err)
	}
	if len(ports) != maxRows {
		t.Errorf("got %d ports, want %d (bounded by maxRows)", len(ports), maxRows)
	}
}

// A URL the HTTP client cannot parse must fail the request build.
func TestJSONClientGetRequestBuildError(t *testing.T) {
	client := &JSONClient{
		baseURL: "http://bad host with spaces",
		http:    &http.Client{Timeout: 2 * time.Second},
		logger:  discardLogger(),
	}
	_, err := client.get(context.Background(), pathPortStatsJSON, "")
	if err == nil {
		t.Fatal("want an error when the request cannot be built")
	}
	if !strings.Contains(err.Error(), "building request") {
		t.Errorf("error = %v, want it to mention building the request", err)
	}
}

// A response body that fails to read mid-stream must surface as a read error.
func TestJSONClientGetReadError(t *testing.T) {
	client := &JSONClient{
		baseURL: "http://127.0.0.1:8080",
		http:    &http.Client{Timeout: 2 * time.Second, Transport: &failingTransport{}},
		logger:  discardLogger(),
	}
	_, err := client.get(context.Background(), pathPortStatsJSON, "")
	if err == nil {
		t.Fatal("want an error when reading the response fails")
	}
	if !strings.Contains(err.Error(), "reading") {
		t.Errorf("error = %v, want it to mention the read failure", err)
	}
}
