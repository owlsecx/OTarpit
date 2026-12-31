package main

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// OTarpit DOMAIN ENGINE — TCP Tarpit / Sticky Honeypot
// Accept connections and stall them with tiny receive windows / delayed ACKs,
// rate-limit accepts, log attackers, emit policy configs, analyse logs for
// scanner behaviour and grade the tarpit posture. Safe limits enforced.
// ============================================================================

type TarpitPolicy struct {
	Listen       string
	WindowBytes  int
	DelayMS      int
	MaxConns     int
	MaxPerIP     int
	IdleTimeoutS int
	Banner       string
	LogPath      string
	DryRun       bool
}

type AttackerStat struct {
	IP        string
	Attempts  int
	Accepted  int
	BytesSent int64
	FirstSeen time.Time
	LastSeen  time.Time
	Ports     map[int]int
	UA        string
}

type ConnEvent struct {
	Time    time.Time
	SrcIP   string
	SrcPort int
	DstPort int
	Action  string // accept|reject|timeout|close
	Bytes   int64
	Note    string
}

func defaultPolicy() TarpitPolicy {
	return TarpitPolicy{
		Listen: "0.0.0.0:2222", WindowBytes: 1, DelayMS: 500,
		MaxConns: 64, MaxPerIP: 4, IdleTimeoutS: 300,
		Banner: "SSH-2.0-OpenSSH_7.4\r\n", DryRun: true,
	}
}

func validatePolicy(p TarpitPolicy) []Finding {
	var fs []Finding
	add := func(id, title, sev, desc, rem string) {
		fs = append(fs, Finding{ID: id, Title: title, Severity: sev, Score: sevWeight(sev),
			Category: "tarpit-policy", Description: desc, Remediation: rem, ATTCK: []string{"T1205", "T1499"}})
	}
	if p.WindowBytes <= 0 || p.WindowBytes > 64 {
		add("TP-WIN", "Unsafe window size", SevMedium,
			fmt.Sprintf("WindowBytes=%d; tarpits use 1..8 bytes to stall.", p.WindowBytes),
			"Set WindowBytes between 1 and 8.")
	}
	if p.MaxConns > 512 {
		add("TP-MAX", "Very high MaxConns", SevHigh,
			fmt.Sprintf("MaxConns=%d risks resource exhaustion of the host itself.", p.MaxConns),
			"Cap MaxConns at <=256 and monitor memory/fds.")
	}
	if p.MaxPerIP < 1 {
		add("TP-PERIP", "No per-IP limit", SevMedium,
			"Without MaxPerIP a single scanner can fill the pool.",
			"Set MaxPerIP to 2..8.")
	}
	if p.IdleTimeoutS > 3600 {
		add("TP-IDLE", "Very long idle timeout", SevLow,
			fmt.Sprintf("IdleTimeout=%ds keeps sockets open too long.", p.IdleTimeoutS),
			"Use 60..600 seconds.")
	}
	if !p.DryRun {
		add("TP-LIVE", "Live mode enabled", SevInfo,
			"DryRun=false — tool will bind and accept. Confirm authorisation.",
			"Keep DryRun=true for planning; enable live only in a lab.")
	}
	if p.DelayMS < 50 {
		add("TP-DELAY", "Very short stall delay", SevLow,
			"DelayMS too small reduces tarpit effectiveness.",
			"Use 200..2000 ms between tiny writes.")
	}
	host, port, err := net.SplitHostPort(p.Listen)
	if err != nil {
		add("TP-LISTEN", "Invalid listen address", SevHigh, err.Error(), "Use host:port form.")
	} else {
		_ = host
		if !validPort(atoiSafe(port)) {
			add("TP-PORT", "Invalid listen port", SevHigh, "port="+port, "Choose 1..65535.")
		}
	}
	fs = append(fs, Finding{ID: "TP-SCORE", Title: "Tarpit policy posture", Severity: SevInfo,
		Score: float64(100 - len(fs)*8), Category: "scoring",
		Description: fmt.Sprintf("window=%d delay=%dms max=%d perIP=%d", p.WindowBytes, p.DelayMS, p.MaxConns, p.MaxPerIP)})
	return fs
}

// parseEventLine reads: TIME SRC[:PORT] DSTPORT ACTION [BYTES] [NOTE...]
func parseEventLine(line string) (ConnEvent, bool) {
	f := strings.Fields(line)
	if len(f) < 4 {
		return ConnEvent{}, false
	}
	e := ConnEvent{Action: strings.ToLower(f[3])}
	switch e.Action {
	case "accept", "reject", "timeout", "close":
	default:
		return ConnEvent{}, false
	}
	t, err := time.Parse(time.RFC3339, f[0])
	if err != nil {
		return ConnEvent{}, false
	}
	e.Time, e.SrcIP = t, strings.Trim(f[1], "[]")
	if host, port, err := net.SplitHostPort(f[1]); err == nil {
		e.SrcIP, e.SrcPort = host, atoiSafe(port)
	}
	if net.ParseIP(e.SrcIP) == nil {
		return ConnEvent{}, false
	}
	e.DstPort = atoiSafe(f[2])
	if len(f) >= 5 {
		e.Bytes = int64(atoiSafe(f[4]))
	}
	if len(f) >= 6 {
		e.Note = strings.Join(f[5:], " ")
	}
	return e, true
}

// loadEvents reads an event log; a file without a single event is an error.
func loadEvents(path string) ([]ConnEvent, error) {
	lines, err := readLinesFromFile(path)
	if err != nil {
		return nil, err
	}
	var ev []ConnEvent
	for _, ln := range lines {
		if e, ok := parseEventLine(ln); ok {
			ev = append(ev, e)
		}
	}
	if len(ev) == 0 {
		return nil, fmt.Errorf("%s: no event in it (expected TIME SRC:PORT DSTPORT accept|reject|timeout|close [BYTES])", path)
	}
	return ev, nil
}

func aggregateAttackers(events []ConnEvent) []AttackerStat {
	m := map[string]*AttackerStat{}
	for _, e := range events {
		a := m[e.SrcIP]
		if a == nil {
			a = &AttackerStat{IP: e.SrcIP, FirstSeen: e.Time, Ports: map[int]int{}}
			m[e.SrcIP] = a
		}
		a.Attempts++
		a.LastSeen = e.Time
		a.Ports[e.DstPort]++
		a.BytesSent += e.Bytes
		if e.Action == "accept" {
			a.Accepted++
		}
	}
	var out []AttackerStat
	for _, a := range m {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Attempts > out[j].Attempts })
	return out
}

func analyseEvents(events []ConnEvent) []Finding {
	var fs []Finding
	atts := aggregateAttackers(events)
	for _, a := range atts {
		sev := SevInfo
		if a.Attempts >= 50 {
			sev = SevHigh
		} else if a.Attempts >= 10 {
			sev = SevMedium
		}
		fs = append(fs, Finding{ID: "TP-ATT", Title: fmt.Sprintf("Source %s — %d attempts", a.IP, a.Attempts),
			Severity: sev, Score: float64(a.Attempts), Category: "attacker", Subject: a.IP,
			Description: fmt.Sprintf("accepted=%d bytes=%s ports=%d first=%s last=%s",
				a.Accepted, humanBytes(float64(a.BytesSent)), len(a.Ports),
				a.FirstSeen.Format(time.RFC3339), a.LastSeen.Format(time.RFC3339)),
			Evidence:    fmt.Sprintf("attempts=%d", a.Attempts),
			ATTCK:       []string{"T1046", "T1110", "T1499"},
			Remediation: "Feed IP into blocklist / fail2ban; correlate with other sensors."})
	}
	// scanning heuristic: many distinct dst ports
	for _, a := range atts {
		if len(a.Ports) >= 5 {
			fs = append(fs, Finding{ID: "TP-SCAN", Title: "Multi-port scanner", Severity: SevHigh,
				Score: sevWeight(SevHigh), Category: "scanner", Subject: a.IP,
				Description: fmt.Sprintf("Source touched %d distinct ports on the tarpit.", len(a.Ports)),
				ATTCK:       []string{"T1046", "T1595.001"}})
		}
	}
	if len(fs) == 0 {
		fs = append(fs, Finding{ID: "TP-NONE", Title: "No attacker activity", Severity: SevInfo,
			Score: sevWeight(SevInfo), Category: "attacker", Description: "Log contained no events."})
	}
	return fs
}

// renderSystemdUnit: every hour the service writes its report to the journal
// and starts again.
func renderSystemdUnit(p TarpitPolicy) string {
	return fmt.Sprintf(`[Unit]
Description=OTarpit sticky honeypot
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/OTarpit --listen %s --window %d --delay %d --max %d --per-ip %d --idle %d --live --seconds 3600
Restart=always
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
`, p.Listen, p.WindowBytes, p.DelayMS, p.MaxConns, p.MaxPerIP, p.IdleTimeoutS)
}

func renderNftRedirect(p TarpitPolicy, fromPort int) string {
	_, port, _ := net.SplitHostPort(p.Listen)
	return fmt.Sprintf(`# Redirect scanned port %d into the tarpit on %s
table inet tarpit {
  chain prerouting {
    type nat hook prerouting priority -100;
    tcp dport %d redirect to :%s
  }
}
`, fromPort, p.Listen, fromPort, port)
}

func renderBannerVariants() []string {
	return []string{
		"SSH-2.0-OpenSSH_7.4\r\n",
		"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4\r\n",
		"220 (vsFTPd 3.0.3)\r\n",
		"220 ProFTPD 1.3.5 Server ready.\r\n",
		"+OK POP3 ready\r\n",
		"* OK IMAP4 ready\r\n",
		"220 smtp.example.com ESMTP\r\n",
		"HTTP/1.0 200 OK\r\nServer: Apache\r\n\r\n",
	}
}

// simulateTarpit produces synthetic events for demo / dry-run planning.
func simulateTarpit(p TarpitPolicy, seconds int) []ConnEvent {
	var ev []ConnEvent
	base := time.Now()
	scanners := []string{"203.0.113.9", "198.51.100.4", "192.0.2.66", "203.0.113.50"}
	for t := 0; t < seconds; t++ {
		src := scanners[t%len(scanners)]
		action := "accept"
		if t%7 == 0 {
			action = "reject"
		}
		ev = append(ev, ConnEvent{
			Time:  base.Add(time.Duration(t) * time.Second),
			SrcIP: src, SrcPort: 40000 + t, DstPort: 2222,
			Action: action, Bytes: int64(p.WindowBytes * (1 + t%5)),
			Note: "simulated",
		})
		if t%11 == 0 {
			ev = append(ev, ConnEvent{Time: base.Add(time.Duration(t) * time.Second),
				SrcIP: "192.0.2.66", SrcPort: 50000 + t, DstPort: 22 + (t % 10),
				Action: "accept", Bytes: 1, Note: "scan"})
		}
	}
	return ev
}

// liveAccept is the guarded accept loop (only when DryRun=false and caller opts in).
func liveAccept(p TarpitPolicy, stopAfter time.Duration) ([]ConnEvent, error) {
	if p.DryRun {
		return nil, errors.New("refusing live accept while DryRun=true")
	}
	if p.MaxConns <= 0 || p.MaxConns > 256 {
		return nil, errors.New("MaxConns out of safe range (1..256)")
	}
	if p.WindowBytes < 1 || p.WindowBytes > 64 {
		return nil, errors.New("window out of range (1..64 bytes)")
	}
	ln, err := net.Listen("tcp", p.Listen)
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	_, portText, _ := net.SplitHostPort(ln.Addr().String())
	port := atoiSafe(portText)
	var mu sync.Mutex // the connections count and write into the events, too
	var events []ConnEvent
	deadline := time.Now().Add(stopAfter)
	perIP := map[string]int{}
	active := 0
	for time.Now().Before(deadline) {
		ln.(*net.TCPListener).SetDeadline(time.Now().Add(min(500*time.Millisecond, time.Until(deadline))))
		conn, err := ln.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			break
		}
		host, srcPort, _ := net.SplitHostPort(conn.RemoteAddr().String())
		e := ConnEvent{Time: time.Now(), SrcIP: host, SrcPort: atoiSafe(srcPort), DstPort: port, Action: "accept"}
		mu.Lock()
		if active >= p.MaxConns || perIP[host] >= p.MaxPerIP {
			conn.Close()
			e.Action, e.Note = "reject", "limit"
			events = append(events, e)
			mu.Unlock()
			continue
		}
		active++
		perIP[host]++
		events = append(events, e)
		go func(c net.Conn, h string, at int) {
			defer func() {
				c.Close()
				mu.Lock()
				active--
				perIP[h]--
				mu.Unlock()
			}()
			send := func(b []byte) bool {
				c.SetWriteDeadline(time.Now().Add(time.Second))
				n, err := c.Write(b)
				mu.Lock()
				events[at].Bytes += int64(n)
				mu.Unlock()
				return err == nil
			}
			if p.Banner != "" {
				send([]byte(p.Banner))
			}
			buf := make([]byte, p.WindowBytes)
			end := time.Now().Add(time.Duration(p.IdleTimeoutS) * time.Second)
			for time.Now().Before(end) {
				if !send(buf) {
					return
				}
				time.Sleep(time.Duration(p.DelayMS) * time.Millisecond)
			}
		}(conn, host, len(events)-1)
		mu.Unlock()
	}
	mu.Lock()
	defer mu.Unlock()
	return append([]ConnEvent(nil), events...), nil
}

func demoEvents() []ConnEvent { return simulateTarpit(defaultPolicy(), 40) }

func rateFromEvents(events []ConnEvent, windowSec int) float64 {
	if len(events) == 0 || windowSec <= 0 {
		return 0
	}
	return float64(len(events)) / float64(windowSec)
}

func uniqueIPs(events []ConnEvent) int {
	m := map[string]bool{}
	for _, e := range events {
		m[e.SrcIP] = true
	}
	return len(m)
}

func bytesStalled(events []ConnEvent) int64 {
	var n int64
	for _, e := range events {
		n += e.Bytes
	}
	return n
}

func renderReportCard(p TarpitPolicy, events []ConnEvent) string {
	var b strings.Builder
	b.WriteString("  Tarpit Report Card\n")
	fmt.Fprintf(&b, "  listen      : %s\n", p.Listen)
	fmt.Fprintf(&b, "  window/delay: %d B / %d ms\n", p.WindowBytes, p.DelayMS)
	fmt.Fprintf(&b, "  events      : %d\n", len(events))
	fmt.Fprintf(&b, "  unique IPs  : %d\n", uniqueIPs(events))
	fmt.Fprintf(&b, "  bytes stalled: %s\n", humanBytes(float64(bytesStalled(events))))
	fmt.Fprintf(&b, "  rate        : %.2f events/s\n", rateFromEvents(events, maxInt(1, len(events))))
	return b.String()
}

func policyGrade(p TarpitPolicy) string {
	fs := validatePolicy(p)
	s := summarize(fs)
	return s.Grade
}

func safeLimitsOK(p TarpitPolicy) bool {
	return p.MaxConns > 0 && p.MaxConns <= 256 && p.WindowBytes >= 1 && p.WindowBytes <= 8 && p.MaxPerIP >= 1
}

func recommendPolicy() TarpitPolicy {
	p := defaultPolicy()
	p.WindowBytes = 1
	p.DelayMS = 750
	p.MaxConns = 32
	p.MaxPerIP = 2
	p.IdleTimeoutS = 180
	return p
}

func eventActionCounts(events []ConnEvent) map[string]int {
	m := map[string]int{}
	for _, e := range events {
		m[e.Action]++
	}
	return m
}

func formatPolicy(p TarpitPolicy) string {
	return fmt.Sprintf("listen=%s window=%d delay=%dms max=%d/%d idle=%ds dry=%v",
		p.Listen, p.WindowBytes, p.DelayMS, p.MaxConns, p.MaxPerIP, p.IdleTimeoutS, p.DryRun)
}
