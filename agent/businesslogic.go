package agent

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// Business-logic probe catalog (A5). Research (Peng et al.) names the structural
// blind spot of LLM pentest: agents pattern-match payloads (XSS, SQLi) but walk
// past business-logic flaws, because those need an understanding of intent, not
// a signature. Modeling intent is an open problem a static module cannot solve;
// what it CAN do is stop the agent from forgetting the logic-abuse surface —
// turn "the model never thought to test it" into "a tool handed it the canonical
// probes". This is guidance, like ask_methodology, not a solver.

type blProbe struct {
	Class  string   `json:"class"`
	Intent string   `json:"intent"`
	Probes []string `json:"probes"`
}

var businessLogicCatalog = []blProbe{
	{"price/quantity tampering", "the server must re-validate price and quantity server-side",
		[]string{"set a negative quantity or price in the cart/checkout request",
			"change the unit price in the request body and re-submit",
			"apply the same coupon twice / stack incompatible coupons",
			"round-trip a currency or decimal edge (0.001, very large) to underflow the total"}},
	{"workflow / state-skip", "multi-step flows must enforce order and prior-step completion",
		[]string{"call the final step (confirm/ship/download) without the prerequisite step",
			"replay a step out of order or re-submit a completed step",
			"reach a post-payment resource with an unpaid/pending order id"}},
	{"ownership / IDOR on objects", "every object access must check the caller owns it",
		[]string{"swap your object id for another user's id on read AND write endpoints",
			"access a sibling resource by incrementing/guessing an id",
			"act on another tenant's object across an org/tenant boundary"}},
	{"auth / privilege logic", "role and state must be enforced on the server, not the UI",
		[]string{"call an admin-only endpoint with a normal user's valid session",
			"flip a client-sent role/is_admin/flag field and re-submit",
			"use a still-valid token after logout / password change"}},
	{"quota / rate / value limits", "limits that protect money or resources must hold server-side",
		[]string{"redeem a one-time voucher/referral more than once (race or replay)",
			"exceed a per-account limit by parallel requests (TOCTOU)",
			"request a refund/withdrawal exceeding the balance or twice"}},
	{"trust-boundary assumptions", "the server must not trust client-controlled context",
		[]string{"tamper with a hidden/signed field whose signature is not actually checked",
			"change an email/phone verification target mid-flow",
			"submit a value the UI forbids but the API still accepts"}},
}

func (t *ToolSet) businessLogicCatalogTool() actool.CoreTool {
	return readTool("business_logic_checklist",
		"Return the canonical business-logic abuse surface (the flaws signature-based testing misses: price/quantity tampering, workflow state-skip, ownership/IDOR, privilege logic, quota/value limits, trust-boundary assumptions) with concrete probes. Consult it when a target has carts, payments, multi-step flows, accounts, quotas or roles — these are the flaws that actually breach companies and that need testing of intent, not payloads. Guidance only; you still design and run the probes and prove each with evidence.",
		obj(map[string]any{
			"class": str("optional: filter to one class by substring (e.g. 'price', 'workflow', 'idor'); omit for the full catalog"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Class string `json:"class"`
			}
			_ = json.Unmarshal(in, &a)
			out := filterBLCatalog(a.Class)
			return jsonResult(map[string]any{"catalog": out, "count": len(out)})
		})
}

func filterBLCatalog(class string) []blProbe {
	if class == "" {
		return businessLogicCatalog
	}
	var out []blProbe
	for _, p := range businessLogicCatalog {
		if strings.Contains(strings.ToLower(p.Class), strings.ToLower(class)) {
			out = append(out, p)
		}
	}
	return out
}
