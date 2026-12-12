package bridge

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

func servicePipe() *transport.Link {
	r, _ := pipe.New(pipe.WithSizeLimit(64 * 1024))
	_, w := pipe.New(pipe.WithSizeLimit(64 * 1024))
	return &transport.Link{Reader: r, Writer: w}
}

func TestServiceAdmissionRevokesExistingAndLateLink(t *testing.T) {
	a := &serviceAdmission{scope: "local"}
	ctx := serviceContext(localTag)
	target := xnet.TCPDestination(xnet.ParseAddress("example.org"), 443)
	other := xnet.TCPDestination(xnet.ParseAddress("other.org"), 443)
	blockCtx, blocked, err := a.admit(ctx, target)
	if err != nil || blocked == nil { t.Fatal("register", err) }
	link := servicePipe()
	if !blocked.attach(link) { t.Fatal("attach") }
	wrapped := blocked.wrap(link)
	_, late, err := a.admit(ctx, target)
	if err != nil || late == nil { t.Fatal("pending", err) }
	_, allowed, err := a.admit(ctx, other)
	if err != nil || allowed == nil { t.Fatal("unrelated", err) }
	defer allowed.abort()
	if err := a.replace([]byte("v1\t0\t1\tlocal\nf:example.org\t-\t-\t-")); err != nil { t.Fatal(err) }
	if !blocked.revoked.Load() || !late.revoked.Load() || allowed.revoked.Load() || blockCtx.Err() == nil { t.Fatal("wrong revocation") }
	if _, err := wrapped.Reader.ReadMultiBuffer(); !errors.Is(err, errServiceAdmission) { t.Fatal("revoked read", err) }
	if err := wrapped.Writer.WriteMultiBuffer(mbOf(8)); !errors.Is(err, errServiceAdmission) { t.Fatal("revoked write", err) }
	if late.attach(servicePipe()) { t.Fatal("late link exposed") }
	if _, _, err := a.admit(ctx, target); !errors.Is(err, errServiceAdmission) { t.Fatal("new flow admitted", err) }
	if err := a.replace([]byte("v1\t1\t2\tlocal")); err != nil { t.Fatal(err) }
	_, next, err := a.admit(ctx, target)
	if err != nil || next == nil { t.Fatal("clear failed", err) }
	defer next.abort()
	if !blocked.revoked.Load() { t.Fatal("revoked flow resurrected") }
}

func TestServiceAdmissionHalfCloseAndLifecycle(t *testing.T) {
	a := &serviceAdmission{scope: "tun"}
	ctx, cancel := context.WithCancel(serviceContext("tun-in"))
	defer cancel()
	dest := xnet.TCPDestination(xnet.ParseAddress("203.0.113.8"), 443)
	_, flow, err := a.admit(ctx, dest)
	if err != nil || flow == nil { t.Fatal(err) }
	flow.readEnded()
	if flow.finished.Load() { t.Fatal("half-close forgot live writer") }
	flow.writeEnded()
	if !flow.finished.Load() { t.Fatal("fully ended flow retained") }
	_, next, err := a.admit(ctx, dest)
	if err != nil || next == nil { t.Fatal(err) }
	a.close()
	if !next.revoked.Load() || !next.finished.Load() { t.Fatal("close did not retire flow") }
	if _, _, err := a.admit(ctx, dest); err == nil { t.Fatal("closed instance admitted") }
	if a.replace([]byte("v1\t0\t1\ttun")) == nil { t.Fatal("closed instance accepted revision") }
}

func TestServiceAdmissionCapacityNeverClaimsUntrackedCoverage(t *testing.T) {
	a := &serviceAdmission{scope: "tun", live: make(map[*serviceFlow]struct{})}
	dest := xnet.TCPDestination(xnet.ParseAddress("203.0.113.8"), 443)
	// Synthetic occupied slots, no goroutines or sockets.
	for i := 0; i < maxServiceLive; i++ { a.live[&serviceFlow{}] = struct{}{} }
	if _, flow, err := a.admit(serviceContext("tun-in"), dest); err != nil || flow != nil || !a.overflow {
		t.Fatal("baseline overflow behavior", err)
	}
	if err := a.replace([]byte("v1\t0\t1\ttun\n-\t203.0.113.0/24\t-\t-")); err == nil { t.Fatal("false coverage") }
	b := &serviceAdmission{scope: "tun"}
	if err := b.replace([]byte("v1\t0\t1\ttun\n-\t192.0.2.0/24\t-\t-")); err != nil { t.Fatal(err) }
	b.live = a.live
	if _, _, err := b.admit(serviceContext("tun-in"), dest); err == nil { t.Fatal("active policy overflow admitted") }
}

func TestServiceAdmissionRegistrationRace(t *testing.T) {
	a := &serviceAdmission{scope: "local"}
	ctx := serviceContext(localTag)
	dest := xnet.TCPDestination(xnet.ParseAddress("example.org"), 443)
	var wg sync.WaitGroup
	var lock sync.Mutex
	var flows []*serviceFlow
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_, f, err := a.admit(ctx, dest)
				if err != nil { continue }
				if f == nil { t.Error("unexpected untracked flow"); continue }
				lock.Lock(); flows = append(flows, f); lock.Unlock()
			}
		}()
	}
	if err := a.replace([]byte("v1\t0\t1\tlocal\nf:example.org\t-\t-\t-")); err != nil { t.Fatal(err) }
	wg.Wait()
	for i, f := range flows {
		if !f.revoked.Load() || !f.finished.Load() { t.Error(fmt.Sprintf("flow %d escaped update", i)) }
	}
	a.mu.Lock(); n := len(a.live); a.mu.Unlock()
	if n != 0 { t.Fatal("registry retained revoked flows", n) }
}

// A concurrent read may already have obtained a buffer. It must not
// deliver that buffer after the revocation flag is visible.
func TestServiceAdmissionRejectsLateBuffer(t *testing.T) {
	f := &serviceFlow{}
	f.revoked.Store(true)
	r := &serviceFlowReader{flow: f}
	mb, err := r.after(mbOf(16), nil)
	if !errors.Is(err, errServiceAdmission) || !mb.IsEmpty() { buf.ReleaseMulti(mb); t.Fatal("late data exposed") }
}
