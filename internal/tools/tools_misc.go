package tools

// Runtime state integrations that cannot be represented as plain scan-file
// edits: scope-guard egress registration and MFA code generation.

import (
	"strings"

	"github.com/tmih06/zoro/internal/store"
)

func regEgress(reg registrar) {
	reg.ScanTool("register_egress", "Register Egress", `Declare third-party infrastructure endpoints the bash scope guard should allow (proxies, proxy-list sources, OOB validators).

Egress endpoints are infrastructure, never targets: public hosts only — internal/metadata addresses are refused. The declaration is runtime state for the egress guard; read the scan's egress/*.json files directly when you only need to inspect existing registrations.`,
		objSchema(map[string]any{
			"hosts":   strArrProp("Hosts/IPs to allow as egress infrastructure."),
			"purpose": sProp("Why the scan needs it: proxy, proxy_list_source, oob_validator, …"),
		}, "hosts", "purpose"),
		func(c Call, st *store.Scan) string {
			hosts := c.StrList("hosts")
			purpose := strings.TrimSpace(c.Str("purpose"))
			if len(hosts) == 0 {
				return c.Fail("hosts is required")
			}
			regs, skipped, err := st.RegisterEgress(hosts, purpose, c.Caller())
			if err != nil {
				return c.Fail(err.Error())
			}
			var registered []map[string]any
			for _, r := range regs {
				row := map[string]any{"id": r.Endpoint.ID, "host": r.Endpoint.Host, "purpose": r.Endpoint.Purpose}
				if r.Deduped {
					row["deduped"] = true
				}
				registered = append(registered, row)
			}
			resp := map[string]any{"success": true, "registered": registered}
			if len(skipped) > 0 {
				resp["skipped"] = skipped
				resp["note"] = "Hosts that are not public (internal, metadata, or malformed) are refused."
			}
			return c.JSON(resp)
		})
}

func regTOTP(reg registrar) {
	reg.Tool("totp", "TOTP", `Generate a time-based one-time password (TOTP) from a base32 secret — for MFA-protected target logins.

Uses the current wall clock. Returns the zero-padded numeric code.`,
		objSchema(map[string]any{
			"secret":    sProp("Base32-encoded TOTP secret."),
			"time_step": numProp("Time step in seconds (default 30)."),
			"digits":    numProp("Code length (default 6)."),
		}, "secret"),
		func(c Call) string {
			secret := strings.TrimSpace(c.Str("secret"))
			if secret == "" {
				return c.Fail("secret is required")
			}
			code := GenerateTOTP(secret, int(c.Num("time_step", 30)), int(c.Num("digits", 6)))
			return c.JSON(map[string]any{"success": true, "code": code})
		})
}
