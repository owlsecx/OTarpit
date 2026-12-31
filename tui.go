package main

import (
	"fmt"
	"strings"
)

func interactive() {
	p := defaultPolicy()
	for {
		choice := menu("OTarpit — Sticky Honeypot", []string{
			"Show policy",
			"Validate policy",
			"Simulate engagement",
			"Analyse event log",
			"Emit systemd unit",
			"Emit nftables redirect",
			"Show banner variants",
			"Export the policy report",
		})
		switch strings.ToLower(choice) {
		case "0", "00", "q", "exit":
			clear()
			okMsg("Goodbye — owlsec.org")
			return
		case "h", "help", "?":
			tuiHelp()
		case "1":
			clear()
			banner()
			kv("listen", p.Listen)
			kv("window", fmt.Sprintf("%d B", p.WindowBytes))
			kv("delay", fmt.Sprintf("%d ms", p.DelayMS))
			kv("max", fmt.Sprintf("%d", p.MaxConns))
			kv("per-ip", fmt.Sprintf("%d", p.MaxPerIP))
			kv("idle", fmt.Sprintf("%d s", p.IdleTimeoutS))
			kv("dry-run", boolStr(p.DryRun))
			pause()
		case "2":
			clear()
			banner()
			printFindingsTable(validatePolicy(p))
			printSummary(summarize(validatePolicy(p)))
			pause()
		case "3":
			clear()
			banner()
			ev := simulateTarpit(p, 30)
			printFindingsTable(analyseEvents(ev))
			printSummary(summarize(analyseEvents(ev)))
			pause()
		case "4":
			clear()
			banner()
			path := prompt("event log (blank=demo)")
			var ev []ConnEvent
			if path == "" {
				warnMsg("made-up demo events")
				ev = demoEvents()
			} else {
				var err error
				if ev, err = loadEvents(path); err != nil {
					errMsg(err.Error())
					pause()
					continue
				}
			}
			printFindingsTable(analyseEvents(ev))
			pause()
		case "5":
			clear()
			banner()
			fmt.Println(renderSystemdUnit(p))
			pause()
		case "6":
			clear()
			banner()
			fmt.Println(renderNftRedirect(p, 22))
			pause()
		case "7":
			clear()
			banner()
			for _, b := range renderBannerVariants() {
				fmt.Printf("  %q\n", strings.TrimSpace(b))
			}
			pause()
		case "8":
			clear()
			banner()
			f, err := chooseFormat(prompt("format txt/md/json/csv/sarif/html"), "")
			if err == nil {
				path := prompt("output (blank=print)")
				if err = writeOutput(path, renderReport(f, buildReport(p.Listen, validatePolicy(p)))); err == nil && path != "" {
					okMsg("wrote " + path)
				}
			}
			if err != nil {
				errMsg(err.Error())
			}
			pause()
		default:
			errMsg("invalid")
			pause()
		}
	}
}
