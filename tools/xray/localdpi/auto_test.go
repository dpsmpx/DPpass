package localdpi

import (
	"slices"
	"testing"
)

func TestRuntimeCapabilitiesMatchExecutor(t *testing.T) {
	for _, tc := range []struct {
		kind ExecutorKind
		tls  []string
		quic []string
	}{
		{VPNSocket, Candidates(TLS), Candidates(QUIC)},
		{RootSocket, []string{"split", "pass"}, nil},
		{RootPacket, []string{"pass"}, []string{"pass"}},
	} {
		caps, err := RuntimeCapabilities(tc.kind, true)
		if err != nil {
			t.Fatal(err)
		}
		if tls, quic := caps.Candidates(TLS), caps.Candidates(QUIC); !slices.Equal(tls, tc.tls) || !slices.Equal(quic, tc.quic) {
			t.Fatalf("executor %d: unexpected TLS %v or QUIC %v candidates", tc.kind, tls, quic)
		}
	}
}

func TestAutoSelectsOnlyRuntimeCandidates(t *testing.T) {
	caps, err := RuntimeCapabilities(RootSocket, true)
	if err != nil {
		t.Fatal(err)
	}
	options := []string{"tlsrec-split", "split", "pass"}
	policy := AutoPolicy{
		Preferred: "tlsrec-split",
		Rank: func(eligible []string) (string, bool) {
			if !slices.Equal(eligible, []string{"split", "pass"}) {
				t.Fatalf("ranker received unregistered choices: %v", eligible)
			}
			return "tlsrec-split", true
		},
	}
	if got := caps.ChooseAuto(TLS, options, policy); got != (AutoChoice{Method: "split"}) {
		t.Fatalf("external method affected the selection: %+v", got)
	}
	if got := caps.ChooseAuto(QUIC, options, policy); got != (AutoChoice{}) {
		t.Fatalf("ROOT socket inherited QUIC support: %+v", got)
	}
}

func TestAutoKeepsControlAndCooldown(t *testing.T) {
	caps, err := RuntimeCapabilities(VPNSocket, false)
	if err != nil {
		t.Fatal(err)
	}
	options := []string{"split", "pass", "tlsrec-split"}
	policy := AutoPolicy{
		Baseline:   true,
		Preferred:  "split",
		OnCooldown: func(id string) bool { return id == "split" },
		Rank:       func([]string) (string, bool) { t.Fatal("ranker displaced the control"); return "", false },
	}
	if got := caps.ChooseAuto(TLS, options, policy); got != (AutoChoice{Method: "pass"}) {
		t.Fatalf("control did not win: %+v", got)
	}

	policy.Baseline = false
	policy.Rotation = 2
	policy.Rank = func(eligible []string) (string, bool) {
		if slices.Contains(eligible, "split") {
			t.Fatal("cooled method was offered to the ranker")
		}
		return "split", true
	}
	if got := caps.ChooseAuto(TLS, options, policy); got != (AutoChoice{Method: "tlsrec-split"}) {
		t.Fatalf("cooled method displaced the available choice: %+v", got)
	}
}
