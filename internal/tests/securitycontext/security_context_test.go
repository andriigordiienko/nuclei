package securitycontext

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func readContext(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "SECURITY_CONTEXT.md"))
	if err != nil {
		t.Fatalf("read SECURITY_CONTEXT.md: %v", err)
	}
	return string(data)
}

func section(t *testing.T, content, start, end string) string {
	t.Helper()
	i := strings.Index(content, start)
	if i < 0 {
		t.Fatalf("section %q not found", start)
	}
	rest := content[i+len(start):]
	j := strings.Index(rest, end)
	if j < 0 {
		t.Fatalf("section end %q not found", end)
	}
	return rest[:j]
}

func TestRestoresShippedFixesAdvisoriesAndDetails(t *testing.T) {
	content := readContext(t)
	rows := section(t, content, "## Security fix rows", "### Fix details")
	for _, commit := range []string{
		"4fed40f75a57c7c414aac62d213d772cc3f430d3",
		"82d5a8acc2c756394c7fa92eae08b41330e89d69",
		"d43c1f547f98ac56654f4335ad20af0cca4c229c",
		"fac0b7196d2fbca56c8af8ff8e1899c111041a37",
		"3a8b65cb45f121fcdf418f60e5177ed9f250c122",
		"e5154d362af900e83b30fb79028bfab1a7f0c648",
	} {
		if !strings.Contains(rows, commit) {
			t.Errorf("restored fix %s missing from security fix rows", commit)
		}
	}
	advisories := section(t, content, "## Known advisories", "")
	advStart := strings.Index(content, "## Known advisories")
	if advStart < 0 {
		t.Fatal("known advisories section missing")
	}
	advisories = content[advStart:]
	for _, cve := range []string{"CVE-2026-76819", "CVE-2026-76804", "CVE-2024-40641", "CVE-2023-37896"} {
		if !strings.Contains(advisories, cve) {
			t.Errorf("restored advisory %s missing from known advisories", cve)
		}
	}
	for _, detail := range []string{
		"rule.evaluateVarsWithInteractsh",
		"DialTLS",
		"net.DialTimeout",
		"t.HasJavascriptRequest",
		"OutputFile",
		"loadPayloads",
		"sink `os.ReadFile`",
		"Nuclei Template Signature Verification Bypass",
		"Unsigned code template execution through workflows",
	} {
		if !strings.Contains(content, detail) {
			t.Errorf("fix or advisory detail %q missing", detail)
		}
	}
}

func TestClassesMatchFixRows(t *testing.T) {
	content := readContext(t)
	rows := section(t, content, "## Security fix rows", "### Fix details")
	rowClasses := map[string]int{}
	rowCount := 0
	for _, line := range strings.Split(rows, "\n") {
		if !strings.Contains(line, "/commit/") || !strings.HasPrefix(line, "|") {
			continue
		}
		cols := strings.Split(line, "|")
		if len(cols) < 7 {
			t.Fatalf("malformed fix row: %q", line)
		}
		rowCount++
		rowClasses[strings.TrimSpace(cols[5])]++
	}
	fixesMatch := regexp.MustCompile(`(?m)^- Fixes: (\d+)$`).FindStringSubmatch(content)
	if fixesMatch == nil {
		t.Fatal("Fixes count not found")
	}
	fixes, err := strconv.Atoi(fixesMatch[1])
	if err != nil {
		t.Fatal(err)
	}
	if fixes != rowCount {
		t.Errorf("Fixes: %d, rows: %d", fixes, rowCount)
	}
	classes := section(t, content, "### Classes", "### Recurring files")
	tableClasses := map[string]int{}
	sum := 0
	for _, line := range strings.Split(classes, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cols := strings.Split(line, "|")
		if len(cols) != 4 {
			continue
		}
		name := strings.TrimSpace(cols[1])
		n, err := strconv.Atoi(strings.TrimSpace(cols[2]))
		if err != nil {
			continue
		}
		tableClasses[name] = n
		sum += n
	}
	if sum != fixes {
		t.Errorf("classes table sums to %d, Fixes reports %d", sum, fixes)
	}
	for class, n := range rowClasses {
		if tableClasses[class] != n {
			t.Errorf("class %q: table has %d, rows have %d", class, tableClasses[class], n)
		}
	}
	for class, n := range tableClasses {
		if rowClasses[class] != n {
			t.Errorf("class %q: rows have %d, table has %d", class, rowClasses[class], n)
		}
	}
}

func TestCorrectedEntries(t *testing.T) {
	content := readContext(t)
	if !strings.Contains(content, "- Newest cve: CVE-2026-76805") {
		t.Error("newest CVE should be CVE-2026-76805, published 2026-09-22")
	}
	var pqRow, certRow string
	for _, line := range strings.Split(content, "\n") {
		if strings.Contains(line, "68daef44a7eafd41c39690924620e418762909ef |") {
			pqRow = line
		}
		if strings.Contains(line, "82d5a8acc2c756394c7fa92eae08b41330e89d69 |") {
			certRow = line
		}
	}
	if !strings.Contains(pqRow, "| SQL Injection | CWE-89 |") {
		t.Errorf("68daef44a7 row should be SQL Injection CWE-89: %s", pqRow)
	}
	if !strings.Contains(certRow, "| Certificate Validation Bypass | CWE-295 |") {
		t.Errorf("82d5a8acc2 row should be Certificate Validation Bypass CWE-295: %s", certRow)
	}
}

func TestVulnerableDependenciesAndContributors(t *testing.T) {
	content := readContext(t)
	for _, want := range []string{
		"golang.org/x/net@v0.63.0",
		"v0.64.0",
		"GO-2026-7051",
		"GO-2026-7052",
		"github.com/gobwas/ws@v1.4.0",
		"v1.5.0",
		"GO-2026-6940",
		"Contributors total: not reported by this scan (GitHub lists more than 300)",
		"Pushers: 24 (repository metadata)",
		"Contributors with write access: not reported by this scan",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(content, "Checked, none or zero: contributors total") {
		t.Error("contributors total should not be reported as checked none or zero")
	}
	if strings.Contains(content, "contributors with write access, leaked push access") {
		t.Error("contributors with write access should not be reported as checked none or zero")
	}
}
