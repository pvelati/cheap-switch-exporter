package switchclient

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func loadDoc(t *testing.T, name string) *goquery.Document {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("opening fixture: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })

	doc, err := goquery.NewDocumentFromReader(f)
	if err != nil {
		t.Fatalf("parsing fixture: %v", err)
	}
	return doc
}

func docFromString(t *testing.T, html string) *goquery.Document {
	t.Helper()
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	if err != nil {
		t.Fatalf("parsing html: %v", err)
	}
	return doc
}

// fixtureCase describes the statistics page of one device.
//
// Adding support for a new switch starts here: drop its page in testdata and add
// an entry. See "Adding a new device" in the README.
type fixtureCase struct {
	// device is the model the page came from.
	device string
	// file is the fixture inside testdata.
	file string
	// wantPorts is how many rows the parser must recognise.
	wantPorts int
	// wantFirst is the expected content of the first row. A nil field means the
	// exporter must publish no sample for it.
	wantFirst Port
	// extra holds any assertion specific to this device.
	extra func(t *testing.T, ports []Port)
	// parse is the parser the fixture goes through. Nil means the HTML parser;
	// a family with its own payload format provides its own.
	parse func(data []byte) ([]Port, error)
}

var fixtures = []fixtureCase{
	{
		device:    "Horaco ZX-SWTGW218AS and friends",
		file:      "port_stats.html",
		wantPorts: 4,
		wantFirst: Port{
			Name: "1", Enabled: ptr(true), LinkUp: ptr(true),
			TxGoodPkt: ptr(uint64(1234567)), TxBadPkt: ptr(uint64(0)),
			RxGoodPkt: ptr(uint64(7654321)), RxBadPkt: ptr(uint64(3)),
		},
		extra: func(t *testing.T, ports []Port) {
			// Names must be reduced to the bare identifier, and the decoy
			// navigation table must not be read as data.
			for i, want := range []string{"1", "2", "3", "4"} {
				if ports[i].Name != want {
					t.Errorf("ports[%d].Name = %q, want %q", i, ports[i].Name, want)
				}
			}
			if !boolEq(ports[2].Enabled, false) || !boolEq(ports[2].LinkUp, false) {
				t.Errorf("port 3 = %s, want disabled and link down", formatPort(ports[2]))
			}
			// Port 4 has whitespace, a non-breaking space, a grouped number and
			// a dash. The dash must produce no counter at all.
			if !uintEq(ports[3].TxGoodPkt, 1234) {
				t.Errorf("port 4 tx_good_pkt = %s, want 1234", fmtUint(ports[3].TxGoodPkt))
			}
			if ports[3].TxBadPkt != nil {
				t.Errorf("port 4 TxBadPkt = %d, want no sample for a dash", *ports[3].TxBadPkt)
			}
		},
	},
	{
		device:    "KeepLink KP-9000-9XHPML-X",
		file:      "port_stats_keeplink.html",
		wantPorts: 2,
		wantFirst: Port{
			Name: "1", Enabled: ptr(true), LinkUp: ptr(true),
			TxGoodPkt: ptr(uint64(999)), TxBadPkt: ptr(uint64(0)),
			RxGoodPkt: ptr(uint64(888)), RxBadPkt: ptr(uint64(1)),
		},
		extra: func(t *testing.T, ports []Port) {
			// Every cell is prefixed with "0-" on this firmware.
			if !boolEq(ports[1].Enabled, false) || !boolEq(ports[1].LinkUp, false) {
				t.Errorf("port 2 = %s, want disabled and link down", formatPort(ports[1]))
			}
		},
	},
	{
		device:    "9-column layout with byte counters",
		file:      "port_stats_bytes.html",
		wantPorts: 2,
		wantFirst: Port{
			Name: "1", Enabled: ptr(true), LinkUp: ptr(true),
			TxGoodPkt: ptr(uint64(1000)), TxBadPkt: ptr(uint64(0)),
			RxGoodPkt: ptr(uint64(2000)), RxBadPkt: ptr(uint64(1)),
			TxBytes: ptr(uint64(1000000)), RxBytes: ptr(uint64(2000000)),
		},
		extra: func(t *testing.T, ports []Port) {
			// Dashes in the byte cells must mean "no sample", exactly like a
			// dash in a packet counter.
			if ports[1].TxBytes != nil || ports[1].RxBytes != nil {
				t.Errorf("port 2 bytes = %s / %s, want no sample for dashes",
					fmtUint(ports[1].TxBytes), fmtUint(ports[1].RxBytes))
			}
		},
	},
	{
		device:    "Horaco HC-SWTGW218AS (issue #19)",
		file:      "port_stats_hcswtgw218as.html",
		wantPorts: 9,
		wantFirst: Port{
			Name: "1", Enabled: ptr(true), LinkUp: ptr(true),
			TxGoodPkt: ptr(uint64(493681129)),
			RxGoodPkt: ptr(uint64(593226318)),
			TxBytes:   ptr(uint64(200221113039)),
			RxBytes:   ptr(uint64(351332015369)),
		},
		extra: func(t *testing.T, ports []Port) {
			// This layout has no bad-packet columns; they must stay nil.
			for i, p := range ports {
				if p.TxBadPkt != nil || p.RxBadPkt != nil {
					t.Errorf("ports[%d] bad pkts = %s / %s, want no sample",
						i, fmtUint(p.TxBadPkt), fmtUint(p.RxBadPkt))
				}
			}
			// A "0-0" high-low pair is a real zero, not a missing value.
			if !uintEq(ports[1].TxBytes, 0) || !uintEq(ports[1].RxBytes, 0) {
				t.Errorf("port 2 bytes = %s / %s, want 0",
					fmtUint(ports[1].TxBytes), fmtUint(ports[1].RxBytes))
			}
			if !boolEq(ports[1].LinkUp, false) {
				t.Errorf("port 2 link = %s, want down", formatPort(ports[1]))
			}
		},
	},
	{
		device:    "UGREEN CM933 (reasy)",
		file:      "reasy_getstatis_ugreen_cm933.json",
		wantPorts: 5,
		parse: func(data []byte) ([]Port, error) {
			return parseReasyPortStatistics(data, discardLogger())
		},
		wantFirst: Port{
			Name:          "1",
			LinkUp:        ptr(true),
			LinkSpeedMbps: ptr(uint64(1000)),
			TxBadPkt:      ptr(uint64(0)),
			RxBadPkt:      ptr(uint64(0)),
			TxBytes:       ptr(uint64(359370199)),
			RxBytes:       ptr(uint64(4505265229)),
			// Enabled, TxGoodPkt and RxGoodPkt are nil: this firmware reports
			// no administrative state, and its "Sent"/"Received" counters do
			// not say whether errored frames are included.
		},
		extra: func(t *testing.T, ports []Port) {
			for i, want := range []string{"1", "2", "3", "4", "5"} {
				if ports[i].Name != want {
					t.Errorf("ports[%d].Name = %q, want %q", i, ports[i].Name, want)
				}
			}
		},
	},
}

func TestParsePortStatisticsFixtures(t *testing.T) {
	for _, tc := range fixtures {
		t.Run(tc.file, func(t *testing.T) {
			var ports []Port
			var err error
			if tc.parse != nil {
				ports, err = tc.parse(loadJSON(t, tc.file))
			} else {
				ports, err = parsePortStatistics(loadDoc(t, tc.file), discardLogger())
			}
			if err != nil {
				t.Fatalf("%s: %v", tc.device, err)
			}
			if len(ports) != tc.wantPorts {
				t.Fatalf("got %d ports, want %d: %+v", len(ports), tc.wantPorts, ports)
			}
			if !reflect.DeepEqual(ports[0], tc.wantFirst) {
				t.Errorf("first port = %s\n           want %s",
					formatPort(ports[0]), formatPort(tc.wantFirst))
			}
			if tc.extra != nil {
				tc.extra(t, ports)
			}
		})
	}
}

// A wrong password makes these devices answer the login page with HTTP 200. The
// parser has to turn that into an error instead of reporting zero ports.
func TestParsePortStatisticsLoginPage(t *testing.T) {
	_, err := parsePortStatistics(loadDoc(t, "port_stats_login.html"), discardLogger())
	if !errors.Is(err, ErrNoData) {
		t.Fatalf("err = %v, want ErrNoData", err)
	}
}

func TestParsePortStatisticsDeduplicatesPorts(t *testing.T) {
	const html = `<table>
<tr><td>1</td><td>Enable</td><td>Link Up</td><td>1</td><td>0</td><td>1</td><td>0</td></tr>
<tr><td>1</td><td>Enable</td><td>Link Up</td><td>2</td><td>0</td><td>2</td><td>0</td></tr>
</table>`
	ports, err := parsePortStatistics(docFromString(t, html), discardLogger())
	if err != nil {
		t.Fatalf("parsePortStatistics: %v", err)
	}
	// Duplicate label sets make the whole registry Gather fail, so the second
	// row has to be dropped.
	if len(ports) != 1 {
		t.Fatalf("got %d ports, want 1 after de-duplication", len(ports))
	}
	if !uintEq(ports[0].TxGoodPkt, 1) {
		t.Errorf("kept the wrong row: %s", formatPort(ports[0]))
	}
}

func TestParsePortStatisticsBoundsRowCount(t *testing.T) {
	var b strings.Builder
	b.WriteString("<table>")
	for i := 0; i < maxRows+50; i++ {
		fmt.Fprintf(&b, "<tr><td>%d</td><td>Enable</td><td>Link Up</td>"+
			"<td>1</td><td>0</td><td>1</td><td>0</td></tr>", i)
	}
	b.WriteString("</table>")

	ports, err := parsePortStatistics(docFromString(t, b.String()), discardLogger())
	if err != nil {
		t.Fatalf("parsePortStatistics: %v", err)
	}
	if len(ports) != maxRows {
		t.Fatalf("got %d ports, want the %d row cap", len(ports), maxRows)
	}
}

func TestParsePoEPorts(t *testing.T) {
	ports, err := parsePoEPorts(loadDoc(t, "pse_port.html"), discardLogger())
	if err != nil {
		t.Fatalf("parsePoEPorts: %v", err)
	}
	if len(ports) != 4 {
		t.Fatalf("got %d ports, want 4", len(ports))
	}

	if got := ports[0]; got.Name != "1" || !boolEq(got.Enabled, true) || !boolEq(got.PowerOn, true) ||
		!classEq(got.Class, 3) || !floatEq(got.Watts, 3.2) || !floatEq(got.Voltage, 53.1) || !floatEq(got.Current, 60) {
		t.Errorf("poe port 1 = %+v", got)
	}
	// Dashes mean "no powered device": zero watts is the right reading.
	if got := ports[1]; !boolEq(got.PowerOn, false) || !classEq(got.Class, 0) ||
		!floatEq(got.Watts, 0) || !floatEq(got.Current, 0) {
		t.Errorf("poe port 2 = %+v", got)
	}
	// 802.3bt classes above 4 and a unit suffix must both be understood.
	if got := ports[3]; !classEq(got.Class, 6) || !floatEq(got.Watts, 25.5) {
		t.Errorf("poe port 4 = %+v", got)
	}
}

func TestParsePoESystem(t *testing.T) {
	system, err := parsePoESystem(loadDoc(t, "pse_system.html"))
	if err != nil {
		t.Fatalf("parsePoESystem: %v", err)
	}
	if system.ConsumptionWatts != 28.7 {
		t.Errorf("ConsumptionWatts = %v, want 28.7", system.ConsumptionWatts)
	}
}

func TestParsePoESystemErrors(t *testing.T) {
	tests := []struct {
		name    string
		html    string
		wantErr error
	}{
		{"missing input", `<html><body><table></table></body></html>`, ErrNoData},
		{"empty value", `<html><body><input name="pse_con_pwr" value=""></body></html>`, ErrNoData},
		{"not a number", `<html><body><input name="pse_con_pwr" value="abc"></body></html>`, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parsePoESystem(docFromString(t, tc.html))
			if err == nil {
				t.Fatal("want an error")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestNormalizePortName(t *testing.T) {
	tests := map[string]string{
		"Port 1":  "1",
		"port 12": "12",
		"PORT3":   "3",
		" 7 ":     "7",
		"1":       "1",
		"Port":    "",
		"Trunk1":  "Trunk1",
		"Port  9": "9",
	}
	for in, want := range tests {
		if got := normalizePortName(in); got != want {
			t.Errorf("normalizePortName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCleanNumber(t *testing.T) {
	tests := map[string]string{
		"1234":      "1234",
		"1,234,567": "1234567",
		"12.5 W":    "12.5",
		"480mA":     "480",
		"-":         "-",
		"":          "",
		"TxGoodPkt": "",
		"-5":        "-5",
	}
	for in, want := range tests {
		if got := cleanNumber(in); got != want {
			t.Errorf("cleanNumber(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseUintRejectsUnreadableCells(t *testing.T) {
	for _, in := range []string{"-", "", "n/a", "TxGoodPkt", "1.5"} {
		if got := parseUint(in); got != nil {
			t.Errorf("parseUint(%q) = %d, want nil", in, *got)
		}
	}
	if got := parseUint("42"); !uintEq(got, 42) {
		t.Errorf("parseUint(%q) did not return 42", "42")
	}
}

func TestParseClass(t *testing.T) {
	tests := []struct {
		in   string
		want *uint8
	}{
		{"Class0", ptr(uint8(0))},
		{"Class1", ptr(uint8(1))},
		{"Class4", ptr(uint8(4))},
		{"class 8", ptr(uint8(8))},
		{"-", ptr(uint8(0))},
		{"", ptr(uint8(0))},
		{"n/a", ptr(uint8(0))},
		{"Type", nil},
		{"Class9", nil},
		{"Class A", nil},
	}
	for _, tc := range tests {
		got := parseClass(tc.in)
		switch {
		case tc.want == nil && got != nil:
			t.Errorf("parseClass(%q) = %d, want nil", tc.in, *got)
		case tc.want != nil && !classEq(got, *tc.want):
			t.Errorf("parseClass(%q) = %v, want %d", tc.in, got, *tc.want)
		}
	}
}

func TestParseEnabledAndLinkUp(t *testing.T) {
	for _, in := range []string{"Enable", "enabled", "ENABLE"} {
		if !boolEq(parseEnabled(in), true) {
			t.Errorf("parseEnabled(%q) is not true", in)
		}
	}
	for _, in := range []string{"Disable", "disabled"} {
		if !boolEq(parseEnabled(in), false) {
			t.Errorf("parseEnabled(%q) is not false", in)
		}
	}
	// An unknown spelling must stay unknown so no sample is published.
	if got := parseEnabled("State"); got != nil {
		t.Errorf("parseEnabled(%q) = %t, want nil", "State", *got)
	}
	if !boolEq(parseLinkUp("Link Up"), true) || !boolEq(parseLinkUp("down"), false) {
		t.Error("parseLinkUp did not recognise the usual spellings")
	}
	if got := parseLinkUp("Link Status"); got != nil {
		t.Errorf("parseLinkUp(header) = %t, want nil", *got)
	}
}

func boolEq(got *bool, want bool) bool        { return got != nil && *got == want }
func uintEq(got *uint64, want uint64) bool    { return got != nil && *got == want }
func classEq(got *uint8, want uint8) bool     { return got != nil && *got == want }
func floatEq(got *float64, want float64) bool { return got != nil && *got == want }

func formatPort(p Port) string {
	return fmt.Sprintf("{Name:%s Enabled:%v LinkUp:%v Tx:%v/%v Rx:%v/%v}",
		p.Name, fmtBool(p.Enabled), fmtBool(p.LinkUp),
		fmtUint(p.TxGoodPkt), fmtUint(p.TxBadPkt), fmtUint(p.RxGoodPkt), fmtUint(p.RxBadPkt))
}

func fmtBool(b *bool) string {
	if b == nil {
		return "nil"
	}
	return fmt.Sprint(*b)
}

func fmtUint(v *uint64) string {
	if v == nil {
		return "nil"
	}
	return fmt.Sprint(*v)
}

// Lianguo ZX-SWTGW215AS, firmware V1.9.1. The settings form above the status table
// must not be read as data, and down ports have a dash for their role and cost.
func TestParseSTPPorts(t *testing.T) {
	ports, err := parseSTPPorts(loadDoc(t, "stp_port.html"), discardLogger())
	if err != nil {
		t.Fatalf("parseSTPPorts: %v", err)
	}
	if len(ports) != 6 {
		t.Fatalf("got %d ports, want 6: %+v", len(ports), ports)
	}
	want := map[int]STPPort{
		0: {Name: "1", State: ptr(STPStateForwarding), Role: "root", PathCost: ptr(uint64(20000))},
		1: {Name: "2", State: ptr(STPStateForwarding), Role: "designated", PathCost: ptr(uint64(17000))},
		4: {Name: "5", State: ptr(STPStateDisabled)},
	}
	for i, w := range want {
		if !reflect.DeepEqual(ports[i], w) {
			t.Errorf("ports[%d] = %+v, want %+v", i, ports[i], w)
		}
	}
}

func TestParseSTPPortsLoginPage(t *testing.T) {
	_, err := parseSTPPorts(loadDoc(t, "port_stats_login.html"), discardLogger())
	if !errors.Is(err, ErrNoData) {
		t.Fatalf("err = %v, want ErrNoData", err)
	}
}

func TestParseSTPState(t *testing.T) {
	for in, want := range map[string]uint8{
		"Disabled": STPStateDisabled, "Discarding": STPStateDiscarding, "Blocking": STPStateDiscarding,
		"Listening": STPStateDiscarding, "Learning": STPStateLearning, "FORWARDING": STPStateForwarding,
	} {
		if got := parseSTPState(in); got == nil || *got != want {
			t.Errorf("parseSTPState(%q) = %v, want %d", in, got, want)
		}
	}
	if got := parseSTPState("-"); got != nil {
		t.Errorf("parseSTPState(\"-\") = %d, want nil: an unknown state has no sample", *got)
	}
	// A state the exporter does not know stays unknown, not a fabricated sample.
	if got := parseSTPState("Bogus"); got != nil {
		t.Errorf("parseSTPState(\"Bogus\") = %d, want nil", *got)
	}
}

func TestAllDigits(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"", false},    // empty is not a number
		{"0", true},    // single zero
		{"123", true},  // all digits
		{"12a", false}, // a letter is not a digit
		{"1-2", false}, // a dash splits the cell, it is not a digit
		{"1 2", false}, // a space is not a digit
		{"-1", false},  // a sign is not a digit
	}
	for _, tc := range tests {
		if got := allDigits(tc.in); got != tc.want {
			t.Errorf("allDigits(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestLooksHighLow(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"46-2652617423", true}, // two 32-bit halves
		{"1-1", true},           // the minimal split
		{"-", false},            // a bare dash is "no value", not a split
		{"123", false},          // no dash at all
		{"-123", false},         // a leading dash is not a high half
		{"123-", false},         // a trailing dash is not a low half
		{"abc-def", false},      // neither half is numeric
		{"12-abc", false},       // the low half is not numeric
	}
	for _, tc := range tests {
		if got := looksHighLow(tc.in); got != tc.want {
			t.Errorf("looksHighLow(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestParsePowerOn(t *testing.T) {
	for _, in := range []string{"On", "POWER ON", "power on", "true", "1"} {
		if !boolEq(parsePowerOn(in), true) {
			t.Errorf("parsePowerOn(%q) is not true", in)
		}
	}
	for _, in := range []string{"Off", "Power Off", "false", "0", "-"} {
		if !boolEq(parsePowerOn(in), false) {
			t.Errorf("parsePowerOn(%q) is not false", in)
		}
	}
	// An unrecognised reading yields no sample rather than a guess.
	if got := parsePowerOn("Bogus"); got != nil {
		t.Errorf("parsePowerOn(\"Bogus\") = %v, want nil", *got)
	}
}

func TestParseCounter(t *testing.T) {
	// A plain counter.
	if got := parseCounter("12345"); !uintEq(got, 12345) {
		t.Errorf("parseCounter(\"12345\") = %v, want 12345", got)
	}
	// A "high-low" split: high*2^32 + low, as the device's web UI computes it.
	if got := parseCounter("1-1"); !uintEq(got, 1<<32+1) {
		t.Errorf("parseCounter(\"1-1\") = %v, want %d", got, 1<<32+1)
	}
	// A dash is the "no value" marker, not a split, so it yields no sample.
	if got := parseCounter("-"); got != nil {
		t.Errorf("parseCounter(\"-\") = %v, want nil", *got)
	}
	// A malformed split yields no sample instead of a partial read.
	if got := parseCounter("1-abc"); got != nil {
		t.Errorf("parseCounter(\"1-abc\") = %v, want nil", *got)
	}
}

// A row that repeats a port already seen must not create a second sample, and a
// row whose cells are all unrecognised has no value to publish.
func TestParsePoEPortsSkipsDuplicatesAndValuelessRows(t *testing.T) {
	html := `
	<table>
		<tr><th>Port</th><th>State</th><th>Power</th><th>Type</th><th>Watts</th><th>Voltage</th><th>Current(mA)</th></tr>
		<tr><td>Port 1</td><td>Enable</td><td>On</td><td>Class3</td><td>3.2</td><td>53.1</td><td>60</td></tr>
		<tr><td>Port 1</td><td>Enable</td><td>On</td><td>Class3</td><td>3.2</td><td>53.1</td><td>60</td></tr>
		<tr><td>Port 2</td><td>Bogus</td><td>Bogus</td><td>Bogus</td><td>Bogus</td><td>Bogus</td><td>Bogus</td></tr>
	</table>`
	ports, err := parsePoEPorts(docFromString(t, html), discardLogger())
	if err != nil {
		t.Fatalf("parsePoEPorts: %v", err)
	}
	if len(ports) != 1 {
		t.Fatalf("got %d ports, want 1 (duplicate and valueless rows dropped): %+v", len(ports), ports)
	}
	if ports[0].Name != "1" || !classEq(ports[0].Class, 3) {
		t.Errorf("surviving port = %+v, want port 1 class 3", ports[0])
	}
}

// A repeating spanning tree port row must not create a second sample; a state the
// exporter does not recognise is kept with a nil state, not dropped.
func TestParseSTPPortsSkipsDuplicatesAndKeepsUnknownState(t *testing.T) {
	html := `
	<table>
		<tr><th>Port</th><th>State</th><th>Role</th><th>Config</th><th>Actual</th><th>Priority</th><th>Config</th><th>Actual</th><th>Config</th><th>Actual</th></tr>
		<tr><td>Port 1</td><td>Forwarding</td><td>Root</td><td>Auto</td><td>20000</td><td>128</td><td>Auto</td><td>TRUE</td><td>False</td><td>False</td></tr>
		<tr><td>Port 1</td><td>Forwarding</td><td>Root</td><td>Auto</td><td>20000</td><td>128</td><td>Auto</td><td>TRUE</td><td>False</td><td>False</td></tr>
		<tr><td>Port 2</td><td>Weird</td><td>-</td><td>Auto</td><td>19000</td><td>128</td><td>Auto</td><td>TRUE</td><td>False</td><td>False</td></tr>
	</table>`
	ports, err := parseSTPPorts(docFromString(t, html), discardLogger())
	if err != nil {
		t.Fatalf("parseSTPPorts: %v", err)
	}
	if len(ports) != 2 {
		t.Fatalf("got %d ports, want 2 (duplicate dropped, unknown state kept): %+v", len(ports), ports)
	}
	if ports[0].Name != "1" || ports[0].State == nil || *ports[0].State != STPStateForwarding {
		t.Errorf("ports[0] = %+v, want port 1 forwarding", ports[0])
	}
	// Port 2 has an unrecognised state: the row is kept but State is nil.
	if ports[1].Name != "2" || ports[1].State != nil {
		t.Errorf("ports[1] = %+v, want port 2 with a nil state", ports[1])
	}
}

func TestParseFloat(t *testing.T) {
	// A dash or an empty cell is how these devices report "nothing attached",
	// which for a PoE reading is zero, not "no sample".
	if !floatEq(parseFloat("-"), 0) {
		t.Errorf("parseFloat(\"-\") = %v, want 0", parseFloat("-"))
	}
	if !floatEq(parseFloat(""), 0) {
		t.Errorf("parseFloat(\"\") = %v, want 0", parseFloat(""))
	}
	// A normal reading, with and without a unit suffix.
	if !floatEq(parseFloat("3.2"), 3.2) {
		t.Errorf("parseFloat(\"3.2\") = %v, want 3.2", parseFloat("3.2"))
	}
	if !floatEq(parseFloat("25.5 W"), 25.5) {
		t.Errorf("parseFloat(\"25.5 W\") = %v, want 25.5", parseFloat("25.5 W"))
	}
	// A value that survives cleanNumber but is not a number yields no sample.
	if got := parseFloat("1.2.3"); got != nil {
		t.Errorf("parseFloat(\"1.2.3\") = %v, want nil", *got)
	}
	// A cell with no digits at all yields no sample.
	if got := parseFloat("Bogus"); got != nil {
		t.Errorf("parseFloat(\"Bogus\") = %v, want nil", *got)
	}
}

// A port with an unrecognised state or link status is still kept, but the
// unrecognised field is published as no sample rather than a guess.
func TestParsePortStatisticsUnrecognisedStateAndLink(t *testing.T) {
	html := `
	<table>
		<tr><th>Port</th><th>State</th><th>Link</th><th>TxGood</th><th>TxBad</th><th>RxGood</th><th>RxBad</th></tr>
		<tr><td>Port 1</td><td>Bogus</td><td>Link Up</td><td>100</td><td>0</td><td>200</td><td>0</td></tr>
		<tr><td>Port 2</td><td>Enable</td><td>Bogus</td><td>100</td><td>0</td><td>200</td><td>0</td></tr>
	</table>`
	ports, err := parsePortStatistics(docFromString(t, html), discardLogger())
	if err != nil {
		t.Fatalf("parsePortStatistics: %v", err)
	}
	if len(ports) != 2 {
		t.Fatalf("got %d ports, want 2: %+v", len(ports), ports)
	}
	// Port 1 has an unrecognised state: Enabled is nil but the row is kept.
	if ports[0].Enabled != nil {
		t.Errorf("port 1 Enabled = %v, want nil for an unrecognised state", *ports[0].Enabled)
	}
	// Port 2 has an unrecognised link status: LinkUp is nil but the row is kept.
	if ports[1].LinkUp != nil {
		t.Errorf("port 2 LinkUp = %v, want nil for an unrecognised link", *ports[1].LinkUp)
	}
}

// A PoE page with no data rows is "no data", not an empty-but-successful answer.
func TestParsePoEPortsNoData(t *testing.T) {
	html := `
	<table>
		<tr><th>Port</th><th>State</th><th>Power</th><th>Type</th><th>Watts</th><th>Voltage</th><th>Current(mA)</th></tr>
	</table>`
	_, err := parsePoEPorts(docFromString(t, html), discardLogger())
	if !errors.Is(err, ErrNoData) {
		t.Fatalf("err = %v, want ErrNoData", err)
	}
}

// A spanning tree row with no state, no role and no cost has nothing to publish
// and must be dropped, leaving the remaining ports intact.
func TestParseSTPPortsSkipsValuelessRow(t *testing.T) {
	html := `
	<table>
		<tr><th>Port</th><th>State</th><th>Role</th><th>Config</th><th>Actual</th><th>Priority</th><th>Config</th><th>Actual</th><th>Config</th><th>Actual</th></tr>
		<tr><td>Port 1</td><td>Forwarding</td><td>Root</td><td>Auto</td><td>20000</td><td>128</td><td>Auto</td><td>TRUE</td><td>False</td><td>False</td></tr>
		<tr><td>Port 9</td><td>Weird</td><td>-</td><td>Auto</td><td>-</td><td>128</td><td>Auto</td><td>TRUE</td><td>False</td><td>False</td></tr>
	</table>`
	ports, err := parseSTPPorts(docFromString(t, html), discardLogger())
	if err != nil {
		t.Fatalf("parseSTPPorts: %v", err)
	}
	if len(ports) != 1 {
		t.Fatalf("got %d ports, want 1 (valueless row dropped): %+v", len(ports), ports)
	}
	if ports[0].Name != "1" {
		t.Errorf("port name = %q, want 1", ports[0].Name)
	}
}
