// ============================================================================
// OTarpit — TCP Tarpit / Sticky Honeypot
// Author  : khaled.s.haddad
// Website : owlsec.org
// Language: Go (stdlib only, CGO disabled, static build)
// Category: ONet
// ============================================================================
package main

import (
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const APPNAME = "OTarpit"

const TAGLINE = "TCP Tarpit / Sticky Honeypot"

const VERSION = "2.0.0"

const CATEGORY = "ONet"

// ============================================================================
// CLI
// ============================================================================

var (
	fListen  = flag.String("listen", "0.0.0.0:2222", "listen address")
	fWindow  = flag.Int("window", 1, "tiny window bytes per write")
	fDelay   = flag.Int("delay", 500, "delay between writes (ms)")
	fMax     = flag.Int("max", 64, "max concurrent tarpit connections")
	fPerIP   = flag.Int("per-ip", 4, "max connections per source IP")
	fIdle    = flag.Int("idle", 300, "idle timeout seconds")
	fLog     = flag.String("log", "", "analyse a tarpit event log")
	fEmit    = flag.String("emit", "", "emit config: systemd|nft")
	fLive    = flag.Bool("live", false, "actually bind and tarpit (lab only)")
	fSeconds = flag.Int("seconds", 10, "live accept duration seconds")
	fFormat  = flag.String("format", "", "report format")
	fOutput  = flag.String("output", "", "write to FILE")
	fNoColor = flag.Bool("no-color", false, "disable colour")
	fDemo    = flag.Bool("demo", false, "run demonstration")
	fSelf    = flag.Bool("selftest", false, "run self-test")
	fVersion = flag.Bool("version", false, "print version")
)

func usage() {
	banner()
	fmt.Println("  " + col("USAGE", R+B) + "  OTarpit [flags]           (no flags -> interactive TUI)")
	fmt.Println()
	fmt.Println("  " + col("DESCRIPTION", R+B))
	fmt.Println("    TCP tarpit / sticky honeypot. Design a safe stall policy, simulate")
	fmt.Println("    attacker engagement, analyse tarpit logs for scanners, and optionally")
	fmt.Println("    (lab only) accept+stall connections with tiny windows. Emits systemd")
	fmt.Println("    and nftables redirect helpers. Dry-run by default.")
	fmt.Println()
	fmt.Println("  " + col("FLAGS", R+B))
	fmt.Println("    --listen ADDR     default 0.0.0.0:2222")
	fmt.Println("    --window N        bytes per write (default 1)")
	fmt.Println("    --delay MS        stall delay (default 500)")
	fmt.Println("    --max N --per-ip N --idle SEC")
	fmt.Println("    --log FILE        analyse event log: TIME SRC:PORT DSTPORT ACTION [BYTES]")
	fmt.Println("    --emit WHICH      systemd|nft")
	fmt.Println("    --live            actually bind (requires lab authorisation)")
	fmt.Println("    --seconds N       live duration (default 10)")
	fmt.Println("    --format FMT      txt|md|json|csv|sarif|html (default: ending of --output)")
	fmt.Println("    --output FILE     write the report to FILE")
	fmt.Println("    --no-color/--demo/--selftest/--version/-h")
	fmt.Println()
	fmt.Println("  " + col("ATT&CK", R+B) + "  T1499 Endpoint DoS · T1046 Service Discovery · T1110 Brute Force")
	line(64)
}

func policyFromFlags() TarpitPolicy {
	p := defaultPolicy()
	p.Listen, p.WindowBytes, p.DelayMS = *fListen, *fWindow, *fDelay
	p.MaxConns, p.MaxPerIP, p.IdleTimeoutS = *fMax, *fPerIP, *fIdle
	p.DryRun = !*fLive
	return p
}

func main() {
	usePackages()
	netUseAll()
	extraUseAll()
	flag.Usage = usage
	for _, a := range os.Args[1:] {
		if a == "-h" || a == "--help" || a == "help" {
			usage()
			return
		}
	}
	flag.Parse()
	if *fNoColor {
		noColor = true
	}
	if f, err := chooseFormat(*fFormat, *fOutput); err != nil {
		errMsg(err.Error())
		os.Exit(2)
	} else {
		*fFormat = f
	}
	if *fVersion {
		fmt.Printf("%s %s (%s)\n", APPNAME, VERSION, CATEGORY)
		return
	}
	if *fSelf {
		os.Exit(runSelfTest())
	}
	if *fDemo {
		if *fOutput != "" {
			emitReport(analyseEvents(demoEvents()), "synthetic demo")
			okMsg("wrote " + *fOutput)
			return
		}
		runDemo()
		return
	}
	if *fLog != "" || *fEmit != "" || *fLive {
		runCLI()
		return
	}
	// if any policy flag explicitly set, audit policy
	set := false
	flag.Visit(func(fl *flag.Flag) {
		if fl.Name == "listen" || fl.Name == "window" || fl.Name == "delay" || fl.Name == "max" || fl.Name == "per-ip" || fl.Name == "idle" {
			set = true
		}
	})
	if set {
		runCLI()
		return
	}
	interactive()
}

func emitReport(fs []Finding, target string) {
	r := buildReport(target, fs)
	if err := writeOutput(*fOutput, renderReport(*fFormat, r)); err != nil {
		errMsg(err.Error())
		os.Exit(1)
	}
}

func runCLI() {
	p := policyFromFlags()
	if *fEmit != "" {
		var out string
		switch *fEmit {
		case "systemd":
			out = renderSystemdUnit(p)
		case "nft":
			out = renderNftRedirect(p, 22)
		default:
			errMsg("unknown emit")
			os.Exit(2)
		}
		if err := writeOutput(*fOutput, out); err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		return
	}
	if *fLog != "" {
		ev, err := loadEvents(*fLog)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		emitReport(analyseEvents(ev), *fLog)
		return
	}
	if *fLive {
		warnMsg("LIVE tarpit on " + p.Listen + " for " + strconv.Itoa(*fSeconds) + "s (authorised lab only)")
		p.DryRun = false
		ev, err := liveAccept(p, time.Duration(*fSeconds)*time.Second)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		emitReport(analyseEvents(ev), p.Listen)
		return
	}
	emitReport(validatePolicy(p), p.Listen)
}

func runDemo() {
	banner()
	okMsg("OTarpit demonstration (fully offline)")
	p := defaultPolicy()
	info("1) policy validation")
	fs := validatePolicy(p)
	printFindingsTable(fs)
	printSummary(summarize(fs))
	fmt.Println()
	info("2) simulated engagement (40s)")
	ev := simulateTarpit(p, 40)
	af := analyseEvents(ev)
	printFindingsTable(af)
	printSummary(summarize(af))
	fmt.Println()
	info("3) top attackers")
	atts := aggregateAttackers(ev)
	var rows [][]string
	for i, a := range atts {
		if i >= 5 {
			break
		}
		rows = append(rows, []string{a.IP, fmt.Sprintf("%d", a.Attempts), fmt.Sprintf("%d", a.Accepted), humanBytes(float64(a.BytesSent)), fmt.Sprintf("%d", len(a.Ports))})
	}
	table([]string{"IP", "ATTEMPTS", "ACCEPTED", "BYTES", "PORTS"}, rows)
	fmt.Println()
	info("4) systemd unit")
	fmt.Println(renderSystemdUnit(p))
	info("5) banner variants")
	for _, b := range renderBannerVariants() {
		fmt.Printf("  %q\n", strings.TrimSpace(b))
	}
	fmt.Println()
	info("6) report card")
	fmt.Print(renderReportCard(p, ev))
	okMsg("demo complete")
}
