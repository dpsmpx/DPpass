package localdpi

import "fmt"

// ContractVersion changes only for incompatible executor/evidence semantics.
const ContractVersion = 1

// SocketPayloadEvidenceBytes is the high transport-reward threshold, not
// application-level verification. Socket executors share the same boundary.
const SocketPayloadEvidenceBytes = 128 * 1024

type ExecutorKind uint8

const (
    VPNSocket ExecutorKind = iota + 1
    RootSocket
    RootPacket
)

func (k ExecutorKind) valid(rootAuthorized bool) bool {
    switch k {
    case VPNSocket:
        return true
    case RootSocket, RootPacket:
        return rootAuthorized
    default:
        return false
    }
}

// Support is an explicit assertion by a runtime executor, not inferred
// from the existence of a method in the catalog. Root consent must be
// checked by the caller; the contract cannot acquire privileges.
type Support struct {
    Transport Transport
    MethodID string
}

type Capabilities struct {
    kind ExecutorKind
    supported map[Support]struct{}
}

// RuntimeCapabilities registers the methods implemented by the compiled
// executor. The caller still owns OS permission checks and session admission.
func RuntimeCapabilities(kind ExecutorKind, rootAuthorized bool) (Capabilities, error) {
    var entries []Support
    for _, transport := range []Transport{TLS, HTTP, QUIC} {
        for _, id := range Candidates(transport) {
            entry := Support{Transport: transport, MethodID: id}
            if executorImplements(kind, entry) {
                entries = append(entries, entry)
            }
        }
    }
    return NewCapabilities(kind, rootAuthorized, entries)
}

func executorImplements(kind ExecutorKind, entry Support) bool {
    if !kind.valid(true) || (kind == RootSocket && entry.Transport == QUIC) {
        return false
    }
    for _, m := range methods {
        if m.id == entry.MethodID {
            return m.executors & (1 << (kind - 1)) != 0
        }
    }
    return false
}

// NewCapabilities fails closed for unknown methods, incompatible transport,
// duplicates and unauthorized root. The input slice is not retained.
func NewCapabilities(kind ExecutorKind, rootAuthorized bool, entries []Support) (Capabilities, error) {
    if !kind.valid(rootAuthorized) {
        return Capabilities{}, fmt.Errorf("executor unavailable or unauthorized")
    }
    out := Capabilities{kind: kind, supported: make(map[Support]struct{}, len(entries))}
    for _, entry := range entries {
        if !SupportsMethod(entry.Transport,entry.MethodID) || !executorImplements(kind, entry) {
            return Capabilities{}, fmt.Errorf("unsupported executor/method/transport")
        }
        if _, duplicate := out.supported[entry]; duplicate {
            return Capabilities{}, fmt.Errorf("duplicate method/transport")
        }
        out.supported[entry] = struct{}{}
    }
    return out,nil
}

func (c Capabilities) Kind() ExecutorKind { return c.kind }

func (c Capabilities) Allows(t Transport, id string) bool {
    _, ok := c.supported[Support{Transport:t, MethodID:id}]
    return ok
}

// Candidates preserves catalog order, rather than executor registration order.
func (c Capabilities) Candidates(t Transport) []string {
    out := []string{}
    for _, id := range Candidates(t) {
        if c.Allows(t,id) { out = append(out,id) }
    }
    return out
}

// FlowIdentity belongs to the local engine only. It contains no addresses,
// domain names, account data or application payload. An executor change or
// network generation change invalidates old results.
type FlowIdentity struct {
    Executor ExecutorKind
    Generation uint64
    Transport Transport
    MethodID string
}

func (f FlowIdentity) Matches(c Capabilities, generation uint64) bool {
    return f.Executor == c.Kind() && generation != 0 && f.Generation == generation &&
        c.Allows(f.Transport,f.MethodID)
}

type EvidenceKind uint8

const (
    Unknown EvidenceKind = iota
    Downstream
    FirstReplyTimeout
    Cancelled
    RouteUnavailable
    VerifiedContent
)

// Evidence records only a classification and byte count. VerifiedContent
// must be supplied by an independent application-level verifier, never by
// a generic socket read or a successful handshake.
type Evidence struct {
    Kind EvidenceKind
    Bytes int64
}

// ValidSocketObservation admits only coherent observations from the socket
// executor. Content, cancellation and route state are separate evidence.
func (e Evidence) ValidSocketObservation() bool {
    switch e.Kind {
    case Downstream:
        return e.Bytes > 0
    case FirstReplyTimeout:
        return e.Bytes == 0
    default:
        return false
    }
}

// SocketDownstream is a read-side transport observation. It does not
// claim verified content, even for a large number of received bytes.
func SocketDownstream(received int64) Evidence {
    if received > 0 { return Evidence{Kind:Downstream, Bytes:received} }
    return Evidence{Kind:Unknown}
}

func SocketClose(received int64) Evidence {
    if received > 0 { return SocketDownstream(received) }
    if received == 0 { return Evidence{Kind:Cancelled} }
    return Evidence{Kind:Unknown}
}

// A timeout is first-reply evidence only when the initial request was
// sent, nothing has replied, and no downstream data has been observed.
// Callers must separately confirm an actual timeout, not a normal close.
func SocketFirstReplyTimeout(sent, replied bool, received int64) Evidence {
    if sent && !replied && received == 0 { return Evidence{Kind:FirstReplyTimeout} }
    return Evidence{Kind:Unknown}
}
