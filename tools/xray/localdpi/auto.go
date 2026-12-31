package localdpi

import "slices"

// AutoPolicy is the executor's per-connection input to the common selector.
// The executor owns network epochs and any observation or exploration state.
type AutoPolicy struct {
	Preferred       string
	Baseline        bool
	Rotation        int
	SkipRanking     bool
	SampleAlternate bool
	OnCooldown      func(string) bool
	Rank            func([]string) (string, bool)
}

type AutoChoice struct {
	Method   string
	Retained bool
}

// ChooseAuto admits methods against the runtime executor's capabilities first.
// A retained result only applies to the already confirmed preference. A model
// may rank available candidates, but may never add a method or displace the
// direct control when it is this connection's turn.
func (c Capabilities) ChooseAuto(t Transport, candidates []string, policy AutoPolicy) AutoChoice {
	var storage [len(methods)]string
	admitted := storage[:0]
	for _, id := range candidates {
		if c.Allows(t, id) && !slices.Contains(admitted, id) {
			admitted = append(admitted, id)
		}
	}
	if len(admitted) == 0 {
		return AutoChoice{}
	}
	available := func(id string) bool {
		return policy.OnCooldown == nil || !policy.OnCooldown(id)
	}
	if slices.Contains(admitted, policy.Preferred) && available(policy.Preferred) {
		if policy.SampleAlternate {
			for _, id := range admitted {
				if id != policy.Preferred && available(id) {
					return AutoChoice{Method: id}
				}
			}
		}
		return AutoChoice{Method: policy.Preferred, Retained: true}
	}
	if policy.Baseline && slices.Contains(admitted, "pass") && available("pass") {
		return AutoChoice{Method: "pass"}
	}

	start := policy.Rotation % len(admitted)
	if start < 0 {
		start += len(admitted)
	}
	// If all candidates are cooled, preserve rotation so a new connection
	// can still try a method that the executor knows how to run.
	fallback := admitted[start]
	var rankStorage [len(methods)]string
	eligible := rankStorage[:0]
	for _, id := range admitted {
		if available(id) {
			eligible = append(eligible, id)
		}
	}
	if len(eligible) == 0 {
		return AutoChoice{Method: fallback}
	}
	for offset := 0; offset < len(admitted); offset++ {
		id := admitted[(start+offset)%len(admitted)]
		if slices.Contains(eligible, id) {
			fallback = id
			break
		}
	}
	if fallback != "pass" && !policy.SkipRanking && policy.Rank != nil {
		if ranked, ok := policy.Rank(eligible); ok && slices.Contains(admitted, ranked) && available(ranked) {
			return AutoChoice{Method: ranked}
		}
	}
	return AutoChoice{Method: fallback}
}
