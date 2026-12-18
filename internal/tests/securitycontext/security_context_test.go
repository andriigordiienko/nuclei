package securitycontext

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

func readContext(t *testing.T) string {
	t.Helper()
	return readFile(t, filepath.Join("..", "..", "..", "SECURITY_CONTEXT.md"))
}

func TestReadFileNormalizesCRLF(t *testing.T) {
	path := filepath.Join(t.TempDir(), "context.md")
	if err := os.WriteFile(path, []byte("line one\r\nline two\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, path); got != "line one\nline two\n" {
		t.Fatalf("readFile normalized to %q", got)
	}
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
	advStart := strings.Index(content, "## Known advisories")
	if advStart < 0 {
		t.Fatal("known advisories section missing")
	}
	advisories := content[advStart:]
	for _, cve := range []string{"CVE-2026-76819", "CVE-2026-76804", "CVE-2024-40641", "CVE-2023-37896"} {
		if !strings.Contains(advisories, cve) {
			t.Errorf("restored advisory %s missing from known advisories", cve)
		}
	}
	for _, advisory := range []string{
		"CVE-2026-76819 / GHSA-vxg7-f2jj-jmqm (high 8.6, CWE-94, CWE-787, published 2026-07-16) — Arbitrary Code Execution via Goja JavaScript Engine Vulnerability.",
		"CVE-2026-76804 / GHSA-qgw5-7j4f-fg97 (medium 5.5, CWE-284, published 2026-07-16) — Local File Read via Workflow File-Protocol Gate Bypass.",
		"CVE-2024-40641 / GHSA-c3q9-c27p-cw9h (high 7.4, CWE-78, published 2024-07-17) — Unsigned code template execution through workflows in projectdiscovery/nuclei. Not linked to a fix commit in this history.",
		"CVE-2023-37896 / GHSA-2xx4-jj5v-6mff (medium 5.9, CWE-22, published 2023-08-04) — Nuclei < 2.9.9 Sandbox restriction bypass. Fixed in e5154d362a.",
	} {
		if !strings.Contains(advisories, advisory) {
			t.Errorf("restored advisory description %q missing", advisory)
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

func TestFixRowsNewestFirst(t *testing.T) {
	content := readContext(t)
	rows := section(t, content, "## Security fix rows", "### Fix details")
	prevDate := ""
	for _, line := range strings.Split(rows, "\n") {
		if !strings.Contains(line, "/commit/") || !strings.HasPrefix(line, "|") {
			continue
		}
		cols := strings.Split(line, "|")
		if len(cols) < 5 {
			t.Fatalf("malformed fix row: %q", line)
		}
		date := strings.TrimSpace(cols[3])
		if prevDate != "" && date > prevDate {
			t.Errorf("fix row %s date %s is newer than previous %s", strings.TrimSpace(cols[1]), date, prevDate)
		}
		prevDate = date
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
	for _, line := range strings.Split(content, "\n") {
		if !strings.HasPrefix(line, "- Checked, none or zero:") {
			continue
		}
		if strings.Contains(line, "contributors total") {
			t.Error("contributors total should not be reported as checked none or zero")
		}
		if strings.Contains(line, "contributors with write access") {
			t.Error("contributors with write access should not be reported as checked none or zero")
		}
	}
}
