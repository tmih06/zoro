package zoro

// CWE-to-category deterministic mapping — Go port of omp-strix src/cwe.ts.
// The 2076-entry table lives in cwe_data.go (generated from the TS source).

// CweToClass maps a CWE id to one of the 6 core vulnerability classes used
// for hunter routing. Unknown ids fall back to MISC.
func CweToClass(cwe int) string {
	if cls, ok := cweClassMap[cwe]; ok {
		return cls
	}
	return "MISC"
}

// ClassToSkill maps a vulnerability class to its methodology skill name.
func ClassToSkill(cls string) string {
	switch cls {
	case "INJECTION":
		return "vulnerabilities/sql_injection"
	case "XSS":
		return "vulnerabilities/xss"
	case "AUTH":
		return "vulnerabilities/authentication_jwt"
	case "AUTHZ":
		return "vulnerabilities/broken_function_level_authorization"
	case "SSRF":
		return "vulnerabilities/ssrf"
	default:
		return "vulnerabilities/business_logic"
	}
}
