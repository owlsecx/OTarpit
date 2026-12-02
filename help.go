package main

import (
	"fmt"
	"strings"
)

// ---- OWL house help (shared layout) ----
type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return []string{""}
	}
	out := []string{}
	cur := ""
	for _, w := range words {
		if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
			out = append(out, cur)
			cur = w
		} else if cur == "" {
			cur = w
		} else {
			cur += " " + w
		}
	}
	out = append(out, cur)
	return out
}

func owlHelpTitle(t string) { fmt.Println(); fmt.Println("  " + col("▸ "+t, B+CY)) }

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func tuiHelp() {
	clear()
	banner()
	rule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	rule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	rule()
	fmt.Println("  " + col("Next page: command-line flags & examples", DIM))
	pause()
	clear()
	usage()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

// ---------------------------------------------------------------------------
// Help content + self-test (OWL house additions)
// ---------------------------------------------------------------------------

var owlHelpAbout = []string{
	"OTarpit designs and tests a TCP tarpit / sticky honeypot: a listener that accepts scanner connections and stalls them with tiny TCP windows and slow writes, wasting an attacker's time and tying up their scan threads.",
	"It builds a safe stall policy, validates it for footguns, simulates attacker engagement, analyses real tarpit event logs for scanning behaviour, and emits systemd and nftables helpers. It is dry-run by default; actually binding a socket requires the explicit --live flag and lab authorisation.",
}

var owlHelpFlow = []string{
	"Type the number of an option and press Enter. Start by showing or editing the policy, validate it, then simulate an engagement to see how the stall behaves. [H] opens this help, [0] or q quits.",
	"Everything is also available from the command line (see page 2) for scripting and for the lab-only live mode.",
}

var owlHelpMenu = []owlHelpItem{
	{"1", "Edit / show policy: the current tarpit parameters (listen address, window bytes, write delay, connection caps, idle timeout)."},
	{"2", "Validate policy: checks the policy for unsafe or ineffective settings and prints graded findings with a severity summary."},
	{"3", "Simulate engagement: models scanner connections against the policy and shows the resulting accept/stall/drop events."},
	{"4", "Analyse event log: reads a tarpit event log and flags scanning sources and abnormal patterns as findings."},
	{"5", "Emit systemd unit: prints a ready-to-install systemd service for running the tarpit."},
	{"6", "Emit nftables redirect: prints an nft rule that redirects a port range into the tarpit listener."},
	{"7", "Show banner variants: sample service banners the tarpit can present to engaged clients."},
	{"8", "Export report: writes the current findings as txt / md / json / csv / sarif."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "Dry-run is the default. --live actually binds a socket and stalls real connections — only use it in an authorised lab."},
	{"*", "A 1-byte window with a 500 ms delay is a strong, safe default: it stalls scanners hard without consuming local resources."},
	{"*", "Feed a real log with --log FILE to turn OTarpit into a quick scanner-triage tool."},
	{"*", "Run --selftest to exercise the policy, simulation, analysis and config-emit engines end to end."},
}
