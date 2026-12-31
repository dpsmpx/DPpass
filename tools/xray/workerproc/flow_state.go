package workerproc

import "sync"

// FlowSide identifies the sender, not the receiver, of a data frame.
type FlowSide byte

const (
	ParentSide FlowSide = iota + 1
	WorkerSide
)

const MaxActiveFlows = 256

type flowState struct {
	kind                       FrameKind
	opened                     bool
	parentFIN, workerFIN       bool
	parentClosed, workerClosed bool
}

// FlowTable validates the ordered frames of one private channel generation.
// IDs increase strictly, including after closure. Both sides close before
// retiring an ID, so already in-flight frames in the reverse direction can
// be consumed without confusing them with a new flow. It stores no payload.
// Callers serialize frame application with their respective I/O ordering.
// On ErrProtocol the caller must tear down the channel, not retry the frame.
type FlowTable struct {
	mu      sync.Mutex
	flows   map[uint32]flowState
	last    uint32
	aborted bool
}

func (t *FlowTable) Apply(side FlowSide, f Frame) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.aborted || (side != ParentSide && side != WorkerSide) || !validFrame(f) {
		return ErrProtocol
	}
	if f.Kind == OpenTCP || f.Kind == OpenUDP {
		if side != ParentSide || f.Flow <= t.last || len(t.flows) >= MaxActiveFlows {
			return ErrProtocol
		}
		if t.flows == nil {
			t.flows = make(map[uint32]flowState)
		}
		t.last = f.Flow
		t.flows[f.Flow] = flowState{kind: f.Kind}
		return nil
	}
	s, ok := t.flows[f.Flow]
	if !ok || (side == ParentSide && s.parentClosed) || (side == WorkerSide && s.workerClosed) {
		return ErrProtocol
	}
	switch f.Kind {
	case Opened, Failed:
		if side != WorkerSide || s.opened {
			return ErrProtocol
		}
		if f.Kind == Opened {
			s.opened = true
		} else {
			s.workerClosed = true
		}
	case TCPData, UDPData, FinishTCP:
		if !s.opened || (f.Kind == UDPData && s.kind != OpenUDP) || (f.Kind != UDPData && s.kind != OpenTCP) {
			return ErrProtocol
		}
		if (side == ParentSide && s.parentFIN) || (side == WorkerSide && s.workerFIN) {
			return ErrProtocol
		}
		if f.Kind == FinishTCP {
			if side == ParentSide {
				s.parentFIN = true
			} else {
				s.workerFIN = true
			}
		}
	case CloseFlow:
		if side == ParentSide {
			s.parentClosed = true
		} else {
			s.workerClosed = true
		}
	default:
		return ErrProtocol
	}
	if s.parentClosed && s.workerClosed {
		delete(t.flows, f.Flow)
	} else {
		t.flows[f.Flow] = s
	}
	return nil
}

func (t *FlowTable) Active() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.flows)
}

// Abort permanently retires the channel; a new generation needs a new table.
func (t *FlowTable) Abort() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.aborted = true
	t.flows = nil
}
