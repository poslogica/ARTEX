package db

import "strings"

// IsXSSFinding reports whether a finding is a client-side script-execution
// (XSS) finding. It reads the vulnerability class first and falls back to the
// human-readable name only when the class is empty or a generic label
// ("injection", "input_validation", ...). A specific non-XSS class (CORS, SQLi,
// ...) is not overridden by a title that happens to mention XSS.
//
// Accepted class spellings: the xss token ("XSS", "DOM_XSS", "Reflected XSS"),
// "cross site scripting", CWE-79, and "script injection". The match is token
// based, so "xss" cannot match inside another word (XSSI is not XSS).
//
// The finding verification path uses this to require a recorded browser
// execution receipt: a reflected payload in an HTML response body proves
// reflection, not that a browser executed any script.
func IsXSSFinding(vulnClass, name string) bool {
	cls := strings.ToLower(strings.TrimSpace(vulnClass))
	if isXSSLabel(cls) {
		return true
	}
	if cls == "" || isGenericVulnClass(cls) {
		return isXSSLabel(name)
	}
	return false
}

// isGenericVulnClass reports whether a class label does not name a specific
// defect family. Only these labels let the title decide: "CORS_Misconfiguration"
// is specific and must keep its own verification path even if the title says XSS.
func isGenericVulnClass(s string) bool {
	joined := strings.Join(labelTokens(s), " ")
	switch joined {
	case "injection", "input validation", "input handling", "client side", "client side script",
		"html injection", "web", "app", "application", "other", "general", "unknown", "misc",
		"miscellaneous", "misconfiguration", "vulnerability", "vuln":
		return true
	}
	return false
}

func isXSSLabel(s string) bool {
	tokens := labelTokens(s)
	for i, t := range tokens {
		if t == "xss" || t == "cwe79" {
			return true
		}
		// CWE-79 exactly: CWE-790 is a different weakness.
		if t == "cwe" && i+1 < len(tokens) && tokens[i+1] == "79" {
			return true
		}
	}
	joined := strings.Join(tokens, " ")
	return strings.Contains(joined, "cross site scripting") ||
		strings.Contains(joined, "client side script execution") ||
		strings.Contains(joined, "script injection")
}

func labelTokens(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
}
