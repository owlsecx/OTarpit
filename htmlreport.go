package main

import (
	"fmt"
	"html"
	"strings"
)

// ---------------------------------------------------------------------------
// HTML report
// ---------------------------------------------------------------------------

var reportFormats = []string{"txt", "md", "json", "csv", "sarif", "html"}

// chooseFormat: --format, else the ending of the output file, else text.
func chooseFormat(format, output string) (string, error) {
	f := strings.ToLower(strings.TrimSpace(format))
	if f == "" {
		if i := strings.LastIndex(output, "."); i >= 0 {
			f = strings.ToLower(output[i+1:])
		}
		if f == "htm" {
			f = "html"
		}
		for _, k := range reportFormats {
			if f == k {
				return f, nil
			}
		}
		return "txt", nil
	}
	if f == "markdown" {
		f = "md"
	}
	for _, k := range reportFormats {
		if f == k {
			return f, nil
		}
	}
	return "", fmt.Errorf("unknown --format %s (one of %s)", format, strings.Join(reportFormats, ", "))
}

func htmlFinding(f Finding) string {
	e := html.EscapeString
	var b strings.Builder
	head := e(f.Title)
	if f.Subject != "" {
		head += " — " + e(f.Subject)
	}
	b.WriteString(`<details class="find"><summary>` + htmlChip(strings.ToLower(f.Severity), f.Severity) + " " + e(f.ID) + " " + head + "</summary>")
	if f.Description != "" {
		b.WriteString("<p>" + e(f.Description) + "</p>")
	}
	if f.Evidence != "" {
		b.WriteString("<p><b>Evidence:</b> <code>" + e(f.Evidence) + "</code></p>")
	}
	if f.Remediation != "" {
		b.WriteString("<p><b>Fix:</b> " + e(f.Remediation) + "</p>")
	}
	refs := append([]string{}, f.ATTCK...)
	for _, x := range []string{f.CWE, f.Reference} {
		if x != "" {
			refs = append(refs, x)
		}
	}
	if len(refs) > 0 {
		b.WriteString("<p>" + e(strings.Join(refs, " / ")) + "</p>")
	}
	b.WriteString("</details>\n")
	return b.String()
}

func exportHTML(r Report) string {
	s := r.Summary
	body := htmlTiles([][3]string{
		{"Grade", s.Grade, fmt.Sprintf("risk score %.1f", s.RiskScore)},
		{"Critical", fmt.Sprint(s.Critical), "findings"}, {"High", fmt.Sprint(s.High), "findings"},
		{"Medium", fmt.Sprint(s.Medium), "findings"}, {"Low", fmt.Sprint(s.Low), "findings"},
		{"Info", fmt.Sprint(s.Info), "notes"}}) + reportExtra(r)
	if len(r.Findings) == 0 {
		body += "<h2>No findings</h2>"
	} else {
		body += "<h2>Findings</h2>" + htmlSearch("Filter by severity, name, text…")
		for _, f := range r.Findings {
			body += htmlFinding(f)
		}
	}
	return htmlPage(APPNAME, VERSION, "khaled.s.haddad · owlsec.org", TAGLINE,
		[][2]string{{"Target", r.Target}, {"Generated", r.Generated}}, body, "")
}

// reportExtra is the part of the page that only this tool has.
func reportExtra(r Report) string { return "" }
