//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dpsmpx/dppass/tools/xray/localdpi"
	"golang.org/x/sys/unix"
)

const maxObservations = 64

// The minority action is sampled on every eighth eligible new flow.
const rootExplorationPeriod = 8

type networkEpoch struct {
	generation uint64
	category   string
}

type observation struct {
	Sequence   uint64             `json:"sequence"`
	Transport  localdpi.Transport `json:"transport"`
	Method     string             `json:"method"`
	Downstream int64              `json:"downstream_bytes"`
	FirstReplyTimeout bool        `json:"first_reply_timeout"`
}

type evidenceSnapshot struct {
	Version      int                   `json:"version"`
	Executor     localdpi.ExecutorKind `json:"executor"`
	Session      string                `json:"session"`
	Generation   uint64                `json:"generation"`
	Network      string                `json:"network"`
	Observations []observation         `json:"observations"`
}

// Both listeners read one app-owned epoch, and each publishes its own bounded
// journal. The collector never retains names, addresses or packet bytes.
type evidenceJournal struct {
	epochPath, session, snapshotPath string
	capabilities                     localdpi.Capabilities
	mu                               sync.Mutex
	epoch                            networkEpoch
	observations                     []observation
	sequence                         uint64
	published                        uint64 // only the periodic flusher uses this
	rankingGeneration                uint64
	rankMask                         uint8
	selections                       [localdpi.HTTP + 1]uint8
}

type observedFlow struct {
	journal    *evidenceJournal
	epoch      networkEpoch
	initial    atomic.Pointer[firstDecision]
	earlyReply bool // only the downstream relay reads and writes it
	reported   bool // downstream relay owns all reply flags
	seenReply  bool
	readTimedOut bool
}

func (j *evidenceJournal) begin() *observedFlow {
	return &observedFlow{journal: j, epoch: j.current()}
}

func (f *observedFlow) preferPass(transport localdpi.Transport) bool {
	j := f.journal
	current, mask := j.readEpoch()
	if current.generation == 0 || current != f.epoch ||
		(transport != localdpi.TLS && transport != localdpi.HTTP) {
		return true
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	// Revalidate under the counter lock: a delayed selection must not
	// change the cadence of a new network or a newly published ranking.
	latest, latestMask := j.readEpoch()
	if current != latest || current.generation < j.rankingGeneration {
		return true
	}
	mask = latestMask
	if current.generation != j.rankingGeneration {
		j.rankingGeneration = current.generation
		j.selections = [localdpi.HTTP + 1]uint8{}
		j.rankMask = mask
	}
	// Restart only the changed transport's cadence. The other transport
	// retains its own exploration history when a ranking is updated.
	for _, t := range []localdpi.Transport{localdpi.TLS, localdpi.HTTP} {
		bit := uint8(1 << (t-localdpi.TLS))
		if (j.rankMask ^ mask)&bit != 0 {
			j.selections[t] = 0
		}
	}
	j.rankMask = mask
	j.selections[transport] = (j.selections[transport] + 1) % rootExplorationPeriod
	preferredPass := mask&(1<<(transport-localdpi.TLS)) != 0
	// Sample both registered actions in either ranking direction.
	// Each registered action supplies evidence only for its own model output.
	if j.selections[transport] == 0 {
		return !preferredPass
	}
	return preferredPass
}

func (f *observedFlow) applied(decision firstDecision) {
	f.initial.Store(&decision)
}

type observedReply struct {
	io.Reader
	flow *observedFlow
}

func (r observedReply) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	if n > 0 {
		r.flow.seenReply = true
		if r.flow.initial.Load() == nil {
			r.flow.earlyReply = true
		}
	}
	// Only a real upstream read error with the kernel timeout code,
	// never the destination writer's error or a locally imposed deadline.
	if n == 0 && errors.Is(err, unix.ETIMEDOUT) && r.flow.initial.Load() != nil {
		r.flow.readTimedOut = true
	}
	return n, err
}

// observedDelivery counts only bytes successfully delivered to the local
// client, not bytes merely read from the upstream socket. The writer wraps
// the actual socket and does not modify the stream or deadlines.
type observedDelivery struct {
	io.Writer
	ctx       context.Context
	flow      *observedFlow
	delivered int64
}

func (w *observedDelivery) Write(b []byte) (int, error) {
	n, err := w.Writer.Write(b)
	if err == nil && n == len(b) && !w.flow.reported {
		// Saturate at the shared high-reward threshold. Additional bytes
		// cannot improve this observation and must not overflow the counter.
		w.delivered = min(int64(localdpi.SocketPayloadEvidenceBytes), w.delivered+int64(n))
		if w.delivered == localdpi.SocketPayloadEvidenceBytes {
			w.flow.finish(w.ctx, w.delivered)
		}
	}
	return n, err
}

// Emit at most one observation per connection. High-volume delivery can
// be reported while the stream is still open; shorter responses retain the
// previous clean-half-close rule. Neither is verified application content.
func (f *observedFlow) finish(ctx context.Context, received int64) {
	if decision := f.initial.Load(); !f.reported && decision != nil && !f.earlyReply &&
		ctx.Err() == nil && received > 0 {
		f.reported = true
		f.journal.record(f.epoch, *decision, received)
	}
}

// A timeout is a separate negative transport observation. No new deadline
// is imposed, and normal EOF, local write errors and cancellation are neutral.
func (f *observedFlow) finishTimeout(ctx context.Context) {
	decision := f.initial.Load()
	if f.reported || decision == nil || f.earlyReply || f.seenReply ||
		!f.readTimedOut || ctx.Err() != nil {
		return
	}
	f.reported = true
	f.journal.recordEvidence(f.epoch, *decision, localdpi.SocketFirstReplyTimeout(true, false, 0))
}

func newEvidenceJournal(epochPath, session, snapshotPath string, caps localdpi.Capabilities) (*evidenceJournal, error) {
	for _, path := range []string{epochPath, snapshotPath} {
		if !filepath.IsAbs(path) || path == "/" || filepath.Clean(path) != path {
			return nil, errors.New("invalid ROOT socket evidence path")
		}
	}
	if epochPath == snapshotPath || len(session) != 32 || strings.IndexFunc(session, func(c rune) bool {
		return !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f')
	}) >= 0 {
		return nil, errors.New("invalid ROOT socket evidence session")
	}
	return &evidenceJournal{epochPath: epochPath, session: session, snapshotPath: snapshotPath, capabilities: caps}, nil
}

func (j *evidenceJournal) current() networkEpoch {
	epoch, _ := j.readEpoch()
	return epoch
}

func (j *evidenceJournal) readEpoch() (networkEpoch, uint8) {
	fd, err := unix.Open(j.epochPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return networkEpoch{}, 0
	}
	file := os.NewFile(uintptr(fd), j.epochPath)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 80 {
		return networkEpoch{}, 0
	}
	raw, err := io.ReadAll(io.LimitReader(file, 81))
	if err != nil || len(raw) > 80 || !strings.HasSuffix(string(raw), "\n") {
		return networkEpoch{}, 0
	}
	fields := strings.Split(strings.TrimSuffix(string(raw), "\n"), " ")
	var mask uint8
	switch {
	case len(fields) == 4 && fields[0] == "v1":
	case len(fields) == 5 && fields[0] == "v2" && len(fields[4]) == 1 &&
		fields[4][0] >= '0' && fields[4][0] <= '3':
		mask = fields[4][0] - '0'
	default:
		return networkEpoch{}, 0
	}
	if fields[1] != j.session {
		return networkEpoch{}, 0
	}
	generation, err := strconv.ParseUint(fields[2], 10, 63)
	if err != nil || generation == 0 || strconv.FormatUint(generation, 10) != fields[2] {
		return networkEpoch{}, 0
	}
	switch fields[3] {
	case "MOBILE", "WIFI", "OTHER":
		return networkEpoch{generation, fields[3]}, mask
	default:
		return networkEpoch{}, 0
	}
}

func (j *evidenceJournal) record(start networkEpoch, decision firstDecision, received int64) {
	j.recordEvidence(start, decision, localdpi.SocketDownstream(received))
}

func (j *evidenceJournal) recordEvidence(start networkEpoch, decision firstDecision, evidence localdpi.Evidence) {
	if start.generation == 0 || !evidence.ValidSocketObservation() {
		return
	}
	flow := localdpi.FlowIdentity{
		Executor: localdpi.RootSocket, Generation: start.generation,
		Transport: decision.transport, MethodID: decision.method,
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	current := j.current()
	if current != start || !flow.Matches(j.capabilities, current.generation) ||
		(start != j.epoch && start.generation <= j.epoch.generation) {
		return
	}
	if j.epoch != start {
		j.observations = j.observations[:0]
		j.epoch = start
	}
	j.sequence++
	if len(j.observations) == maxObservations {
		copy(j.observations, j.observations[1:])
		j.observations = j.observations[:maxObservations-1]
	}
	j.observations = append(j.observations, observation{j.sequence, decision.transport, decision.method, evidence.Bytes, evidence.Kind == localdpi.FirstReplyTimeout})
}

func (j *evidenceJournal) publish() error {
	j.mu.Lock()
	if j.current() != j.epoch {
		j.mu.Unlock()
		if j.published != 0 {
			if err := os.Remove(j.snapshotPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			j.published = 0
		}
		return nil
	}
	if j.sequence == j.published {
		j.mu.Unlock()
		return nil
	}
	seq := j.sequence
	snapshot := evidenceSnapshot{
		Version: 2, Executor: localdpi.RootSocket, Session: j.session, Generation: j.epoch.generation,
		Network: j.epoch.category, Observations: append([]observation(nil), j.observations...),
	}
	j.mu.Unlock()
	temp, err := os.CreateTemp(filepath.Dir(j.snapshotPath), ".root-socket-evidence-")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	err = json.NewEncoder(temp).Encode(snapshot)
	closeErr := temp.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	if j.current() != (networkEpoch{snapshot.Generation, snapshot.Network}) {
		return nil
	}
	if err := os.Rename(temp.Name(), j.snapshotPath); err != nil {
		return err
	}
	j.published = seq
	return nil
}

func (j *evidenceJournal) flush(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// Evidence is optional. Retain the bounded journal and retry if
			// the output cannot be written, without affecting the sockets.
			_ = j.publish()
		}
	}
}
