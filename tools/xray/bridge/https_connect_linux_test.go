//go:build linux

package bridge

import "testing"

func TestHTTPSConnectRejectedTLSReleasesSocket(t *testing.T) {
	p := newConnectPeer(t)
	p.start(t, true, p.outbound("proxy", p.WrongName, "test-password"))
	owner := activeTransport.Load()
	if owner == nil {
		t.Fatal("у HTTPS CONNECT отсутствует владелец")
	}
	for i := range 3 {
		exchangeConnect(t, "proxy", p.Target, false)
		if live := snapshotTransportSockets(t, owner, false); len(live) != 0 {
			t.Fatalf("после отказа TLS %d осталось открытых сокетов %d", i+1, len(live))
		}
	}
}
