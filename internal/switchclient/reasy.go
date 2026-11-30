package switchclient

// Support for the "Reasy" web interface of the IP-COM/Tenda OEM firmware family,
// as found on the UGREEN CM933 5-port smart switch. The protocol is its own:
//
//	POST /goform/userLogin   {"username":"admin","password":"<obfuscated>"}
//	GET  /goform/getStatis   {"list":[{"port":"1","portSt":"1",...}]}
//	GET  /goform/loginout
//
// Two things differ from every other family in this package.
//
// The credential scheme is neither md5 token nor separate hashes: the web UI
// sends base64(password) with the character code of every second character
// decremented by one. The login page calls that helper SB(); it is obfuscation,
// not protection, and it is reproduced byte for byte because the device
// compares the result, not the password.
//
// The firmware hands out a small number of concurrent sessions (three were
// observed on a CM933 running 1.1.59.4319) and answers further logins with
// errCode 140, which its web UI renders as "The maximum number of online users
// has been reached". A 140 does not mean the login failed: a session was
// created and served data in the same run. Only the statistics request can
// tell, so the client treats 140 as inconclusive instead of fatal.
//
// Because the session budget is finite, the client logs in for the scrape and
// logs out at the end of it rather than holding one of the slots for hours. The
// price is one login per scrape and an exporter_session_active gauge that is 0
// between scrapes; exporter_session_reauths_total still counts them.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Paths of the goform endpoints of the Reasy web interface.
const (
	pathReasyLogin  = "/goform/userLogin"
	pathReasyStats  = "/goform/getStatis"
	pathReasyLogout = "/goform/loginout"
)

// reasySessionBusy is the errCode the firmware answers when it already serves
// its maximum number of sessions.
const reasySessionBusy = "140"

// logoutTimeout bounds the session release. It is deliberately independent of
// the scrape deadline: a statistics request that timed out must still release
// its session.
const logoutTimeout = 5 * time.Second

// ReasyClient talks to a switch whose statistics live behind /goform. It is
// safe for concurrent use.
type ReasyClient struct {
	baseURL  string
	http     *http.Client
	logger   *slog.Logger
	username string
	// password is the obfuscated credential the device expects. It is
	// password-equivalent and must never be logged.
	password string
	// sem serializes login, statistics request and logout. The session state
	// below is locked on its own, but that does not make the sequence atomic:
	// two interleaved calls share the cookie jar, so one would read with the
	// other's session and log it out on the way back.
	//
	// It is a channel rather than a sync.Mutex so that a scrape which is
	// already cancelled can leave the queue instead of waiting for a
	// transaction it will never use.
	sem chan struct{}

	// session tracks whether this client currently holds a session the device
	// serves data for. Because the client logs out at the end of every scrape,
	// this is only set for the duration of PortStatistics.
	session sessionState
}

// NewReasy builds a client for the Reasy firmware family.
func NewReasy(opts Options) *ReasyClient {
	base := New(opts) // reuse the hardened transport and the cookie jar
	return &ReasyClient{
		baseURL:  base.baseURL,
		http:     base.http,
		logger:   base.logger,
		username: opts.Username,
		password: obfuscatePassword(opts.Password),
		sem:      make(chan struct{}, 1),
	}
}

// PortStatistics returns one entry per port.
//
// Unlike the other families this one authenticates on every call and releases
// the session before returning; see the package comment above for why.
func (c *ReasyClient) PortStatistics(ctx context.Context) ([]Port, error) {
	select {
	case c.sem <- struct{}{}:
		defer func() { <-c.sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	busy, err := c.login(ctx)
	if err != nil {
		c.session.record(false, false)
		return nil, err
	}

	// Release the session before returning, even when the statistics request
	// fails: otherwise a single timeout would lock the web UI out until the
	// device's idle timeout expires.
	defer c.logout(ctx)

	body, err := c.get(ctx, pathReasyStats)
	if err != nil {
		c.session.record(false, false)
		return nil, c.sessionHint(err, busy)
	}
	ports, perr := parseReasyPortStatistics(body, c.logger)
	// The login served data, so this counts as one session establishment...
	c.session.record(perr == nil, perr == nil)
	// ...and no session is held between scrapes.
	c.session.closed()
	if perr != nil {
		return nil, c.sessionHint(perr, busy)
	}
	return ports, nil
}

// sessionHint adds the errCode 140 observation to an error without replacing its
// cause. Only a request that produced no data at all indicates an exhausted
// session; a parse error on a working session says nothing about the session and
// must not be sold as one.
func (c *ReasyClient) sessionHint(err error, busy bool) error {
	if !busy {
		return err
	}
	if errors.Is(err, ErrNoData) {
		return fmt.Errorf("%w (the login answered errCode %s: the device is out of sessions, "+
			"close the switch web UI and retry)", err, reasySessionBusy)
	}
	return fmt.Errorf("%w (the login answered errCode %s)", err, reasySessionBusy)
}

// SessionActive reports whether the client currently holds a session. The
// session is released at the end of every scrape, so this is false whenever
// Prometheus asks.
func (c *ReasyClient) SessionActive() bool {
	return c.session.active()
}

// SessionReauths counts how many times the client established a session that
// served data. For this family that is roughly one per scrape.
func (c *ReasyClient) SessionReauths() uint64 {
	return c.session.reauths()
}

// PoEPorts is not implemented: no PoE endpoint has been reported for this
// firmware family. Configuration validation rejects poe with firmware: reasy,
// so this is only a guard.
func (c *ReasyClient) PoEPorts(context.Context) ([]PoEPort, error) {
	return nil, fmt.Errorf("PoE port statistics: %w", ErrUnsupported)
}

// PoESystem is not implemented; see PoEPorts.
func (c *ReasyClient) PoESystem(context.Context) (PoESystem, error) {
	return PoESystem{}, fmt.Errorf("PoE system statistics: %w", ErrUnsupported)
}

// STPPorts is not implemented: the web interface has no spanning tree page.
func (c *ReasyClient) STPPorts(context.Context) ([]STPPort, error) {
	return nil, fmt.Errorf("spanning tree statistics: %w", ErrUnsupported)
}

// login establishes the session. The body is JSON; the response is
// {"errCode":"0"} on success and errCode 140 when the device already hands out
// its maximum number of sessions. busy reports that second case: the session
// may still work, so the caller has to try the statistics request before
// deciding.
//
// The separators are load-bearing. The firmware compares the credential body
// with the byte sequence its own web UI sends, including the space after the
// comma and after the colon of the password field:
// {"username":"admin", "password": "<obf>"} - the compact form
// {"username":"admin","password":"<obf>"} is answered with errCode 101, which
// reads like a wrong password. The body is therefore assembled by hand and only
// the values go through a JSON encoder.
func (c *ReasyClient) login(ctx context.Context) (busy bool, err error) {
	body, err := reasyLoginBody(c.username, c.password)
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.baseURL+pathReasyLogin, strings.NewReader(body))
	if err != nil {
		return false, fmt.Errorf("building request for %s: %w", pathReasyLogin, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/plain")
	req.Header.Set("Referer", c.baseURL+"/index.html")
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.http.Do(req)
	if err != nil {
		return false, fmt.Errorf("requesting %s: %w", pathReasyLogin, err)
	}
	defer drainAndClose(resp)

	if resp.StatusCode >= http.StatusBadRequest {
		return false, fmt.Errorf("requesting %s: unexpected status %s", pathReasyLogin, resp.Status)
	}
	answerBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return false, fmt.Errorf("reading %s response: %w", pathReasyLogin, err)
	}

	var answer struct {
		ErrCode string `json:"errCode"`
	}
	if err := json.Unmarshal(answerBody, &answer); err != nil {
		return false, fmt.Errorf("response to %s is not the expected JSON: %w", pathReasyLogin, err)
	}
	switch answer.ErrCode {
	case "0":
		return false, nil
	case reasySessionBusy:
		// Undocumented, and it does not reliably mean the login failed: the
		// device created a session in the runs where this was observed. Let
		// the statistics request decide.
		c.logger.Debug("login answered errCode 140, trying the session anyway")
		return true, nil
	default:
		// 101 is what the UI shows for a wrong password, but the code is
		// undocumented; report it verbatim instead of guessing. A compact
		// credential body produces the same answer, see reasyLoginBody.
		return false, fmt.Errorf("login refused with errCode %q", answer.ErrCode)
	}
}

// logout releases the session. Failures are logged at debug level only: the
// device drops an idle session on its own, and a broken cleanup must not turn a
// successful scrape into an error.
//
// The deadline is taken from the scrape context but stripped of its
// cancellation: a request that ran into that deadline is exactly the case where
// the session must still be released, or it occupies one of the device's few
// slots until the idle timeout expires.
func (c *ReasyClient) logout(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), logoutTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+pathReasyLogout, nil)
	if err != nil {
		c.logger.Debug("building logout request", "err", err)
		return
	}
	req.Header.Set("Referer", c.baseURL+"/index.html")
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.http.Do(req)
	if err != nil {
		c.logger.Debug("releasing device session", "err", err)
		return
	}
	drainAndClose(resp)
}

func (c *ReasyClient) get(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, fmt.Errorf("building request for %s: %w", path, err)
	}
	req.Header.Set("Accept", "application/json, text/plain")
	req.Header.Set("Referer", c.baseURL+"/index.html")
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("requesting %s: %w", path, err)
	}
	defer drainAndClose(resp)

	if resp.StatusCode >= http.StatusBadRequest {
		return nil, fmt.Errorf("requesting %s: unexpected status %s", path, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("reading %s response: %w", path, err)
	}
	return body, nil
}

// reasyLoginBody builds the credential body exactly as the web UI sends it:
// {"username":"admin", "password": "<obfuscated>"} - with the spaces. See the
// comment on login for why they cannot be dropped.
//
// The values must not be JSON-HTML-escaped: the obfuscated password routinely
// contains '<' (base64 padding '=' shifted by one), and json.Marshal turns that
// into \u003c by default. The firmware compares the decoded string, not the
// escape sequence, and answers 101.
func reasyLoginBody(username, password string) (string, error) {
	user, err := jsonString(username)
	if err != nil {
		return "", fmt.Errorf("encoding username: %w", err)
	}
	pass, err := jsonString(password)
	if err != nil {
		return "", fmt.Errorf("encoding password: %w", err)
	}
	return `{"username":` + user + `, "password": ` + pass + `}`, nil
}

// jsonString encodes a single string as a JSON literal without HTML escaping.
func jsonString(s string) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return "", err
	}
	return strings.TrimRight(buf.String(), "\n"), nil
}

// obfuscatePassword reproduces the transformation the web UI applies before
// sending the password: standard base64, then every second character (index 1,
// 3, 5, ...) decremented by one. "abc" -> "YWJj" -> "YVJi".
func obfuscatePassword(password string) string {
	encoded := base64.StdEncoding.EncodeToString([]byte(password))
	out := make([]byte, len(encoded))
	for i := 0; i < len(encoded); i++ {
		if i%2 == 1 {
			out[i] = encoded[i] - 1
			continue
		}
		out[i] = encoded[i]
	}
	return string(out)
}

// reasyPort is one entry of the "list" array. Every value is a string on this
// firmware, including the counters.
//
// The two error fields are the device's "Send Error" and "Recv Error" columns:
// errored frames, which is what the bad packet metrics report. A firmware that
// keeps CRC and alignment errors separately would need a different mapping, and
// none has been reported.
//
// TxPkts/RxPkts are "Sent"/"Received"; the firmware does not say whether they
// include the errored frames, so they are not mapped to the good-packet
// metrics. See parseReasyPortStatistics.
type reasyPort struct {
	Port      string `json:"port"`
	PortState string `json:"portSt"`
	LinkConn  string `json:"conSt"`
	TxBytes   string `json:"sendBy"`
	RxBytes   string `json:"recvBy"`
	TxPkts    string `json:"sendPa"`
	RxPkts    string `json:"recvPa"`
	TxErrors  string `json:"sendEr"`
	RxErrors  string `json:"recvEr"`
}

// parseReasyPortStatistics reads the answer of /goform/getStatis.
//
// The list is already ordered on every device seen so far, but the firmware
// makes no promise about it, so it is sorted by port number for a stable
// exposition.
func parseReasyPortStatistics(data []byte, logger *slog.Logger) ([]Port, error) {
	var payload struct {
		List []reasyPort `json:"list"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		// A login page lands here once the device no longer knows the session.
		// Only that case is missing data; a malformed body from a working
		// session is a parse failure and must not be reported as "no session",
		// or a diagnostic hint about errCode 140 becomes a wrong claim.
		if looksLikeHTML(data) {
			return nil, fmt.Errorf("%w (the device answered with its login page: %w)", ErrNoData, err)
		}
		return nil, fmt.Errorf("parsing %s response: %w", pathReasyStats, err)
	}
	if len(payload.List) == 0 {
		return nil, ErrNoData
	}

	rows := make([]reasyPort, 0, len(payload.List))
	for _, p := range payload.List {
		if strings.TrimSpace(p.Port) == "" {
			logger.Debug("ignoring port entry without a number")
			continue
		}
		rows = append(rows, p)
	}
	sort.SliceStable(rows, func(i, j int) bool { return reasyPortBefore(rows[i].Port, rows[j].Port) })

	ports := make([]Port, 0, len(rows))
	seen := make(map[string]struct{}, len(rows))
	for _, r := range rows {
		name := normalizePortName(r.Port)
		if name == "" {
			name = r.Port
		}
		if _, dup := seen[name]; dup {
			logger.Warn("ignoring duplicate port entry", "port", name)
			continue
		}
		seen[name] = struct{}{}

		// sendPa/recvPa are the device's "Sent"/"Received" packet counters
		// without any statement about errored frames being excluded, so no
		// *_good_pkt sample is published for this family: a total presented as
		// "good" would be a guess, and the other two families label their
		// fields explicitly.
		port := Port{
			Name:     name,
			LinkUp:   parseReasyLinkState(r.PortState),
			TxBadPkt: parseUint(r.TxErrors),
			RxBadPkt: parseUint(r.RxErrors),
			TxBytes:  parseUint(r.TxBytes),
			RxBytes:  parseUint(r.RxBytes),
		}
		port.LinkSpeedMbps = parseReasyLinkSpeed(r.LinkConn)
		// This firmware reports no administrative port state, only the link.
		// Enabled stays nil, so no port_state sample is published: a
		// fabricated 1 would look like an always-enabled port.
		if port.LinkUp == nil {
			logger.Debug("unrecognised link state", "port", name, "value", r.PortState)
		} else if *port.LinkUp && port.LinkSpeedMbps == nil {
			logger.Debug("unrecognised link speed", "port", name, "value", r.LinkConn)
		}
		ports = append(ports, port)
		if len(ports) >= maxRows {
			break
		}
	}
	if len(ports) == 0 {
		return nil, ErrNoData
	}
	return ports, nil
}

// looksLikeHTML reports whether a response body is a web page rather than the
// JSON API answer. The login page is the one response that means "no session".
func looksLikeHTML(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	return len(trimmed) > 0 && trimmed[0] == '<'
}

// reasyPortBefore orders port IDs: numeric ones by value, everything else after
// them in lexical order.
//
// A comparator that switches between numeric and lexical comparison depending on
// the pair is not transitive ("2" < "10" numerically, "10" < "1x" lexically, but
// "1x" < "2"), and sort with a non-transitive less function produces an arbitrary
// order. Every observed firmware reports plain numbers; the fallback keeps a
// stray value from breaking the sort.
func reasyPortBefore(a, b string) bool {
	ai, aErr := strconv.Atoi(strings.TrimSpace(a))
	bi, bErr := strconv.Atoi(strings.TrimSpace(b))
	switch {
	case aErr == nil && bErr == nil:
		return ai < bi
	case aErr == nil:
		return true
	case bErr == nil:
		return false
	default:
		return a < b
	}
}

// parseReasyLinkState maps portSt, which is "1" (link up) or "0" (no link).
func parseReasyLinkState(s string) *bool {
	switch strings.TrimSpace(s) {
	case "1":
		return ptr(true)
	case "0":
		return ptr(false)
	default:
		return nil
	}
}

// reasyLinkSpeed matches the complete negotiated mode, "1000M/FDX" or
// "100M/HDX". A prefix match is not enough: "1000Müll" would become 1000 Mbps,
// which is a value the device never reported.
var reasyLinkSpeed = regexp.MustCompile(`^([0-9]+)\s*M/(FDX|HDX)$`)

// parseReasyLinkSpeed extracts the mbps part of conSt. The duplex suffix is not
// published: a half-duplex gigabit link is worth noticing, but no metric exists
// for it and inventing one is not this change's business.
func parseReasyLinkSpeed(conSt string) *uint64 {
	value := strings.TrimSpace(conSt)
	if value == "" || value == "-" {
		return nil
	}
	match := reasyLinkSpeed.FindStringSubmatch(strings.ToUpper(value))
	if match == nil {
		return nil
	}
	mbps, err := strconv.ParseUint(match[1], 10, 64)
	if err != nil {
		return nil
	}
	return &mbps
}
