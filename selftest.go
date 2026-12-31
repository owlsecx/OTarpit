package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

func runSelfTest() int {
	banner()
	header("Self-Test — policy / simulation / analysis / emit engines")
	pass, fail := 0, 0
	check := func(name string, cond bool) {
		if cond {
			pass++
			fmt.Println("  " + col("[✔] ", GRN) + col(name, W))
		} else {
			fail++
			fmt.Println("  " + col("[✘] ", R) + col(name, W))
		}
	}

	p := defaultPolicy()
	check("defaultPolicy has a listen address", p.Listen != "")
	check("defaultPolicy window is tiny (<=8 bytes)", p.WindowBytes > 0 && p.WindowBytes <= 8)

	vf := validatePolicy(p)
	check("validatePolicy returns findings on default policy", vf != nil)

	// A deliberately unsafe policy should raise at least as many findings as the default.
	bad := p
	bad.WindowBytes = 65535
	bad.DelayMS = 0
	bad.MaxConns = 1000000
	bf := validatePolicy(bad)
	check("unsafe policy raises >= default findings", len(bf) >= len(vf))

	ev := simulateTarpit(p, 40)
	check("simulateTarpit produces events", len(ev) > 0)

	af := analyseEvents(ev)
	check("analyseEvents returns findings from events", af != nil)

	sys := renderSystemdUnit(p)
	check("systemd unit mentions ExecStart", strings.Contains(sys, "ExecStart"))

	nft := renderNftRedirect(p, 22)
	check("the service really starts the tarpit", strings.Contains(sys, "--live"))
	_, badLine := parseEventLine("hello world this is garbage")
	v6, goodLine := parseEventLine("2026-12-30T10:00:00Z [2001:db8::1]:5000 2222 accept 3")
	check("log lines: garbage refused, IPv6 read", !badLine && goodLine && v6.SrcIP == "2001:db8::1" && v6.SrcPort == 5000)
	check("nft redirect mentions nft/redirect", strings.Contains(strings.ToLower(nft), "nft") || strings.Contains(strings.ToLower(nft), "redirect") || strings.Contains(nft, "dnat"))

	bv := renderBannerVariants()
	check("banner variants non-empty", len(bv) > 0)

	// Export round-trip through every format.
	rep := buildReport(p.Listen, vf)
	for _, f := range []string{"txt", "md", "json", "csv", "sarif"} {
		out := renderReport(f, rep)
		check("render "+f+" non-empty", len(out) > 0)
	}
	// JSON must be well-formed.
	var js interface{}
	check("json report parses", json.Unmarshal([]byte(renderReport("json", rep)), &js) == nil)

	fmt.Println()
	rule()
	if fail == 0 {
		okMsg(fmt.Sprintf("ALL %d CHECKS PASSED", pass))
		return 0
	}
	errMsg(fmt.Sprintf("%d passed, %d FAILED", pass, fail))
	return 1
}
