package traffic

import (
	"fmt"
	"sync/atomic"
)

// Proportionality caps (B4-5): per-host ceilings on request count and response
// bytes, enforced at the proxy — outside the model, like the egress allowlist.
// They keep a run proportionate (no mass exfiltration, no hammering a target)
// without trusting the agent to stop itself. Scope decided 2026-12-30: per-host
// only in v1; per-task aggregates would need task attribution the proxy does not
// carry. Counters reset when a new egress policy is installed (≈ run start).
const (
	defaultReqPerHost   = 1000
	defaultBytesPerHost = 50 << 20 // 50 MiB
)

type hostUsage struct {
	req   atomic.Int64
	bytes atomic.Int64
}

func (t *Traffic) usageFor(host string) *hostUsage {
	v, _ := t.propUsage.LoadOrStore(host, &hostUsage{})
	return v.(*hostUsage)
}

// SetProportionalityLimits sets the per-host request and response-byte ceilings
// (0 = unlimited) and clears the counters.
func (t *Traffic) SetProportionalityLimits(reqPerHost, bytesPerHost int64) {
	t.propReqPerHost.Store(reqPerHost)
	t.propBytesPerHost.Store(bytesPerHost)
	t.resetProportionality()
}

func (t *Traffic) resetProportionality() {
	t.propUsage.Range(func(k, _ any) bool { t.propUsage.Delete(k); return true })
}

// proportionalityBlock counts one request to host and returns a block body when a
// per-host ceiling is exceeded, else "". Checked before egress so it applies even
// when the allowlist is off.
func (t *Traffic) proportionalityBlock(host string) string {
	reqCap, byteCap := t.propReqPerHost.Load(), t.propBytesPerHost.Load()
	if reqCap <= 0 && byteCap <= 0 {
		return ""
	}
	u := t.usageFor(host)
	if byteCap > 0 && u.bytes.Load() >= byteCap {
		return proportionalityBlockBody(host, fmt.Sprintf("response-volume cap reached (%d bytes already read from this host)", byteCap))
	}
	if n := u.req.Add(1); reqCap > 0 && n > reqCap {
		return proportionalityBlockBody(host, fmt.Sprintf("request cap reached (%d requests to this host)", reqCap))
	}
	return ""
}

// addResponseBytes accrues a response body size against its host's byte ceiling.
func (t *Traffic) addResponseBytes(host string, n int) {
	if n <= 0 || t.propBytesPerHost.Load() <= 0 {
		return
	}
	t.usageFor(host).bytes.Add(int64(n))
}

func proportionalityBlockBody(host, reason string) string {
	return fmt.Sprintf(`{"error":"PROPORTIONALITY DENIED","host":%q,"reason":%q,"guidance":"The platform capped activity against this host to keep the test proportionate — no mass exfiltration or hammering. You have enough to prove the finding: stop enumerating, record it, and move on."}`, host, reason)
}
