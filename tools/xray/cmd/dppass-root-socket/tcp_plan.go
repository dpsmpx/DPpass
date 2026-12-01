//go:build linux

package main

import (
	"context"
	"errors"
	"io"

	"github.com/dpsmpx/dppass/tools/xray/localdpi"
	"github.com/dpsmpx/dppass/tools/xray/zapret2"
)

// tcpPlanner uses the shared catalog order, restricted to the TCP writes
// implemented by this helper. One plan is chosen for each new connection.
type tcpPlanner struct {
	candidates   [localdpi.HTTP + 1][]string
	capabilities localdpi.Capabilities
}

func newTCPPlanner(rootAuthorized bool) (*tcpPlanner, error) {
	caps, err := localdpi.NewCapabilities(localdpi.RootSocket, rootAuthorized, []localdpi.Support{
		{Transport: localdpi.TLS, MethodID: "split"},
		{Transport: localdpi.TLS, MethodID: "pass"},
		{Transport: localdpi.HTTP, MethodID: "split"},
		{Transport: localdpi.HTTP, MethodID: "pass"},
	})
	if err != nil {
		return nil, err
	}
	p := &tcpPlanner{capabilities: caps}
	for _, transport := range []localdpi.Transport{localdpi.TLS, localdpi.HTTP} {
		p.candidates[transport] = caps.Candidates(transport)
	}
	return p, nil
}

func firstTransport(first []byte) localdpi.Transport {
	if size, complete := localdpi.CompleteTLSClientHelloRecordLen(first); complete {
		if _, _, ok := localdpi.SNIRange(first[:5+size]); ok {
			return localdpi.TLS
		}
	}
	if _, _, ok := localdpi.HTTPHostRange(first); ok {
		return localdpi.HTTP
	}
	return 0
}

type firstDecision struct {
	transport localdpi.Transport
	method    string
	cut       int
}

func (p *tcpPlanner) decide(first []byte, flow *observedFlow) (firstDecision, error) {
	transport := firstTransport(first)
	candidates := p.candidates[transport]
	if len(candidates) == 0 {
		return firstDecision{}, nil
	}
	if candidates[0] == "pass" ||
		(flow != nil && p.capabilities.Allows(transport, "pass") && flow.preferPass(transport)) {
		return firstDecision{transport: transport, method: "pass"}, nil
	}
	if candidates[0] != "split" {
		return firstDecision{}, errors.New("unsupported ROOT socket TCP plan")
	}
	plan, err := zapret2.BuildValidatedPlan(zapret2.TagPrefix+"split", "tcp", first)
	if err != nil {
		return firstDecision{}, err
	}
	if !plan.Applied || plan.Cut <= 0 || plan.Cut >= len(first) ||
		len(plan.Fake) != 0 || len(plan.Rewrite) != 0 {
		return firstDecision{}, errors.New("invalid ROOT socket TCP plan")
	}
	return firstDecision{transport, "split", plan.Cut}, nil
}

// Read only once before deciding. Incomplete or unknown data passes through
// immediately, while the reverse direction can relay a server-first reply.
func (p *tcpPlanner) copy(ctx context.Context, dst io.Writer, src io.Reader, flow *observedFlow) error {
	var buf [zapret2.MaxFirst]byte
	n, readErr := src.Read(buf[:])
	if n > 0 {
		first := buf[:n]
		decision, err := p.decide(first, flow)
		if err != nil {
			return err
		}
		if decision.cut > 0 {
			if err := writeChunk(ctx, dst, first[:decision.cut]); err != nil {
				return err
			}
		}
		if err := writeChunk(ctx, dst, first[decision.cut:]); err != nil {
			return err
		}
		if flow != nil && flow.epoch.generation != 0 && decision.method != "" && ctx.Err() == nil {
			flow.applied(decision)
		}
	}
	if readErr == io.EOF {
		return nil
	}
	if readErr != nil {
		return readErr
	}
	_, err := io.Copy(dst, src)
	return err
}

func writeChunk(ctx context.Context, dst io.Writer, chunk []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	n, err := dst.Write(chunk)
	if err != nil {
		return err
	}
	if n != len(chunk) {
		return io.ErrShortWrite
	}
	return nil
}
