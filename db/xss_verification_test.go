package db

import "testing"

func TestIsXSSFinding(t *testing.T) {
	cases := []struct {
		name      string
		vulnClass string
		title     string
		want      bool
	}{
		{name: "short class", vulnClass: "XSS", want: true},
		{name: "lowercase class", vulnClass: "xss", want: true},
		{name: "qualified class", vulnClass: "Reflected XSS", want: true},
		{name: "stored class", vulnClass: "Stored XSS (DOM)", want: true},
		{name: "long class with abbreviation", vulnClass: "Cross-Site Scripting (XSS)", want: true},
		{name: "long class only", vulnClass: "cross site scripting", want: true},
		{name: "class in title only", vulnClass: "injection", title: "Stored XSS in product reviews", want: true},
		{name: "cwe 79", vulnClass: "CWE-79", title: "Input handling issue", want: true},
		{name: "script injection", vulnClass: "Script Injection", title: "Search page", want: true},
		{name: "specific cors class is not overridden by an xss title", vulnClass: "CORS_Misconfiguration", title: "Wildcard CORS combined with reflected XSS", want: false},
		{name: "client side script execution", vulnClass: "client-side script execution", title: "Search page", want: true},
		{name: "cwe 790 is not cwe 79", vulnClass: "CWE-790", title: "Input handling issue", want: false},
		{name: "html injection is generic and a title may name xss", vulnClass: "HTML Injection", title: "Reflected XSS in search", want: true},
		{name: "html injection alone is not xss", vulnClass: "HTML Injection", title: "HTML injection in profile field", want: false},
		{name: "title long form", vulnClass: "input_validation", title: "Cross-Site Scripting in search", want: true},
		{name: "sql injection is not xss", vulnClass: "SQL Injection", title: "SQL Injection in login", want: false},
		{name: "csrf is not xss", vulnClass: "CSRF", title: "Cross-Site Request Forgery", want: false},
		{name: "xssi is not xss", vulnClass: "XSSI", title: "Cross-site script inclusion", want: false},
		{name: "empty", vulnClass: "", title: "", want: false},
		{name: "generic fixture class", vulnClass: "TEST", title: "Evidence API", want: false},
		{name: "cors", vulnClass: "CORS", title: "Permissive CORS", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsXSSFinding(tc.vulnClass, tc.title); got != tc.want {
				t.Errorf("IsXSSFinding(%q, %q) = %v, want %v", tc.vulnClass, tc.title, got, tc.want)
			}
		})
	}
}
