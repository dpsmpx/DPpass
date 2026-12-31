package workerproc

import (
	"errors"
	"sync"
	"testing"
)

func flowOpen(kind FrameKind, id uint32) Frame {
	return Frame{kind, id, []byte{192, 0, 2, 1, 0, 53}}
}

func applyFlow(t *testing.T, table *FlowTable, side FlowSide, f Frame, wantOK bool) {
	t.Helper()
	err := table.Apply(side, f)
	if (wantOK && err != nil) || (!wantOK && !errors.Is(err, ErrProtocol)) {
		t.Fatalf("side %d kind %d id %d: %v", side, f.Kind, f.Flow, err)
	}
}

func TestFlowTableTCPAndUDP(t *testing.T) {
	var table FlowTable
	apply := func(side FlowSide, kind FrameKind, id uint32, data []byte, ok bool) {
		applyFlow(t, &table, side, Frame{kind, id, data}, ok)
	}
	applyFlow(t, &table, WorkerSide, flowOpen(OpenTCP, 1), false)
	applyFlow(t, &table, ParentSide, flowOpen(OpenTCP, 1), true)
	applyFlow(t, &table, ParentSide, flowOpen(OpenUDP, 2), true)
	apply(ParentSide, TCPData, 1, []byte{1}, false)
	apply(ParentSide, Opened, 1, nil, false)
	apply(WorkerSide, Opened, 1, nil, true)
	apply(WorkerSide, Opened, 2, nil, true)
	apply(WorkerSide, Opened, 1, nil, false)
	apply(ParentSide, UDPData, 1, nil, false)
	apply(ParentSide, TCPData, 2, []byte{1}, false)
	apply(ParentSide, FinishTCP, 2, nil, false)
	apply(ParentSide, UDPData, 2, nil, true)
	apply(ParentSide, TCPData, 1, []byte{1}, true)
	apply(ParentSide, FinishTCP, 1, nil, true)
	apply(ParentSide, FinishTCP, 1, nil, false)
	apply(ParentSide, TCPData, 1, []byte{1}, false)
	apply(WorkerSide, TCPData, 1, []byte{2}, true)
	apply(WorkerSide, FinishTCP, 1, nil, true)
	apply(ParentSide, CloseFlow, 1, nil, true)
	apply(WorkerSide, CloseFlow, 1, nil, true)
	apply(WorkerSide, UDPData, 2, nil, true)
	apply(WorkerSide, CloseFlow, 2, nil, true)
	apply(ParentSide, CloseFlow, 2, nil, true)
	if table.Active() != 0 {
		t.Fatal("flows not retired")
	}
	applyFlow(t, &table, ParentSide, flowOpen(OpenTCP, 1), false)
	apply(WorkerSide, TCPData, 1, []byte{1}, false)
}

func TestFlowTableCancellationAndCrossedClose(t *testing.T) {
	for _, parentFirst := range []bool{false, true} {
		var table FlowTable
		applyFlow(t, &table, ParentSide, flowOpen(OpenTCP, 1), true)
		parentClose := func() { applyFlow(t, &table, ParentSide, Frame{CloseFlow, 1, nil}, true) }
		workerFail := func() { applyFlow(t, &table, WorkerSide, Frame{Failed, 1, nil}, true) }
		if parentFirst {
			parentClose()
			workerFail()
		} else {
			workerFail()
			parentClose()
		}
		if table.Active() != 0 {
			t.Fatal("failed flow retained")
		}
		applyFlow(t, &table, ParentSide, flowOpen(OpenTCP, 2), true)
		applyFlow(t, &table, WorkerSide, Frame{Opened, 2, nil}, true)
		applyFlow(t, &table, ParentSide, Frame{CloseFlow, 2, nil}, true)
		applyFlow(t, &table, WorkerSide, Frame{TCPData, 2, []byte{1}}, true)
		applyFlow(t, &table, ParentSide, Frame{TCPData, 2, []byte{1}}, false)
		applyFlow(t, &table, WorkerSide, Frame{CloseFlow, 2, nil}, true)
	}
}

func TestFlowTableLimitAndAbort(t *testing.T) {
	var table FlowTable
	for id := uint32(1); id <= MaxActiveFlows; id++ {
		applyFlow(t, &table, ParentSide, flowOpen(OpenTCP, id), true)
	}
	applyFlow(t, &table, ParentSide, flowOpen(OpenTCP, MaxActiveFlows+1), false)
	var wg sync.WaitGroup
	for id := uint32(1); id <= MaxActiveFlows; id++ {
		wg.Add(1)
		go func(id uint32) {
			defer wg.Done()
			if err := table.Apply(WorkerSide, Frame{Opened, id, nil}); err != nil {
				t.Error(err)
			}
		}(id)
	}
	wg.Wait()
	applyFlow(t, &table, ParentSide, Frame{CloseFlow, 1, nil}, true)
	applyFlow(t, &table, ParentSide, flowOpen(OpenTCP, MaxActiveFlows+1), false)
	applyFlow(t, &table, WorkerSide, Frame{CloseFlow, 1, nil}, true)
	applyFlow(t, &table, ParentSide, flowOpen(OpenTCP, MaxActiveFlows+1), true)
	table.Abort()
	table.Abort()
	if table.Active() != 0 {
		t.Fatal("abort retained state")
	}
	applyFlow(t, &table, ParentSide, flowOpen(OpenTCP, MaxActiveFlows+2), false)
}
