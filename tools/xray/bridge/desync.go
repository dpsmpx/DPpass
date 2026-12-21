//go:build linux

package bridge

// Эксперимент с началом соединения (D-116, docs/research/FAKE_PACKETS.md,
// вариант «а»): перестановка частей и подделка с малым TTL — только для
// замера А/Б (§6.2), за выключенным по умолчанию переключателем. Обычное
// подключение этого кода не касается: приём получают только соединения
// исходящих с тегом [expTagPrefix], а такие компилятор собирает лишь для
// попыток замера.
//
// Как соединение попадает сюда: Xray зовёт системный «набиратель»
// (`internet.UseAlternativeSystemDialer`). Наш — обёртка над стандартным
// `internet.DefaultSystemDialer`: тот по-прежнему применяет хуки
// `RegisterDialerController`, и защита сокетов (D-25, protect.go) не
// меняется. Тег исходящего — из контекста соединения
// (`session.OutboundsFromContext`): последний — тот, кто набирает сокет.
//
// Что делается с первой записью — ClientHello TLS, в котором найдено имя
// (SNI); иначе запись уходит как есть, а попытка считается «пропущенной»:
// - перестановка: начало до середины имени — с TTL 1 (гибнет на первом
//   узле), остальное — с обычным TTL; потерянное начало ядро ОС повторит
//   само, уже с обычным TTL;
// - подделка с TTL n: начало до середины имени уходит из страницы памяти
//   вне кучи Go через vmsplice и splice — ядро ОС ссылается на эту
//   страницу, не копируя; в ней сначала подложные байты (имя заменено
//   случайными буквами той же длины), TTL — n; как сегмент ушёл, на ту же
//   страницу пишутся настоящие байты и TTL возвращается. Подделка гибнет в
//   пути, и ядро ОС повторяет сегмент — уже с настоящими байтами.
// Свой код по публичному описанию приёма (FAKE_PACKETS.md, §2; D-20).

import (
    "bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
    "strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/dpsmpx/dppass/tools/xray/zapret2"
	"github.com/dpsmpx/dppass/tools/xray/localdpi"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
)

// expTagPrefix — тег исходящего эксперимента; дальше — вид приёма:
// "disorder", "split" или "fake-<ttl>". Договор с XrayBackend.TAG_EXPERIMENT (Kotlin).
const expTagPrefix = "dppass:exp-"
const diagnosticTagPrefix = "dppass:diag-exp-"

func isDiagnosticDialerTag(tag string) bool {
    return strings.HasPrefix(tag,diagnosticTagPrefix)
}

// Check the complete outbound chain, since a plain diagnostic has no
// experimental adapter and a non-plain probe uses a nested dialer.
func isDiagnosticOutbound(ctx context.Context) bool {
    if diagnosticRequestFromContext(ctx)!=nil {return true}
    for _,outbound:=range session.OutboundsFromContext(ctx) {
        if outbound!=nil && (isDiagnosticDialerTag(outbound.Tag) || strings.HasPrefix(outbound.Tag,"dppass:test-")) {
            return true
        }
    }
    return false
}

func socketPlan(diagnostic bool,tag,network string,first []byte) (zapret2.Plan,error) {
    if diagnostic {return zapret2.PlanForDiagnostic(tag,network,first)}
    return zapret2.PlanFor(tag,network,first)
}

// desyncKind — вид приёма.
type desyncKind uint8

const (
	desyncDisorder desyncKind = 1
	desyncFake     desyncKind = 2
	desyncSplit    desyncKind = 3
	desyncSplitFirst desyncKind = 4
	desyncAuto desyncKind = 5
    desyncTLSRecordSplit desyncKind = 6
    desyncPass desyncKind = 7
    desyncSplitSecond desyncKind = 8
    desyncHTTPHostCase desyncKind = 9
    desyncMultiSplit desyncKind = 10
    desyncHTTPHostOWS desyncKind = 11
    desyncHTTPHostCombined desyncKind = 12
    desyncTLSRecordChain desyncKind = 13
)

type desyncMode struct {
	kind desyncKind
	ttl  int // TTL подделки; у перестановки — 1
}

// Пределы TTL подделки: 1 гибнет на первом узле; больше 64 — дальше любого
// пути, подделка дошла бы до сервера.
const (
	minFakeTTL = 1
	maxFakeTTL = 64
)

// sentWait — сколько ждать, пока ядро ОС отправит первую часть, прежде чем
// вернуть TTL: иначе первая отправка могла бы уйти уже с обычным TTL.
const (
	sentWait = 200 * time.Millisecond
	sentPoll = time.Millisecond
)

// fakeHold — сколько держать подделку на странице после того, как очередь
// сокета опустела. Ядро ОС не копирует байты при splice: сегмент ссылается
// на страницу, и драйвер (или, на стенде, соседний конец veth) читает её
// позже, чем TCP считает сегмент отправленным. Перезаписать страницу сразу —
// и в сеть ушли бы настоящие байты с малым TTL (стенд это ловит). Выдержка —
// параметр эксперимента, а не гарантия: на телефоне очередь модема может
// быть длиннее (D-116).
const fakeHold = 30 * time.Millisecond

var (
	desyncApplied atomic.Int64
	desyncSkipped atomic.Int64
    diagnosticApplied atomic.Int64
    diagnosticSkipped atomic.Int64
	dialerOnce    sync.Once
)

// DesyncStats — сколько соединений эксперимента получили приём и сколько
// ушли как есть (не ClientHello, имени нет, отказ системы) с запуска
// процесса. Замер А/Б сверяет по ним, что приём действительно был.
func DesyncStats() (applied, skipped int64) {
	return desyncApplied.Load(), desyncSkipped.Load()
}

// Diagnostic counters are not included in live strategy statistics.
func diagnosticDesyncStats() (int64,int64) {
    return diagnosticApplied.Load(),diagnosticSkipped.Load()
}

func recordDesyncApplied(diagnostic bool, request *diagnosticRequestCounters) {
    if diagnostic {
        diagnosticApplied.Add(1)
        request.record(true)
    } else {desyncApplied.Add(1)}
}

func recordDesyncSkipped(diagnostic bool, request *diagnosticRequestCounters) {
    if diagnostic {
        diagnosticSkipped.Add(1)
        request.record(false)
    } else {desyncSkipped.Add(1)}
}

// parseDesyncTag adapts the single shared Zapret2 strategy registry to
// the Xray bridge's legacy transport fields.
func parseDesyncTag(tag string) (desyncMode, bool, error) {
    if suffix,ok:=strings.CutPrefix(tag,diagnosticTagPrefix);ok {
        tag=zapret2.TagPrefix+suffix
    }
    mode, ok, err := zapret2.ParseTag(tag)
    if !ok || err != nil { return desyncMode{}, ok, err }
    switch mode.Kind {
    case zapret2.Disorder: return desyncMode{kind: desyncDisorder, ttl: mode.TTL}, true, nil
    case zapret2.Fake: return desyncMode{kind: desyncFake, ttl: mode.TTL}, true, nil
    case zapret2.Split: return desyncMode{kind: desyncSplit}, true, nil
    case zapret2.SplitFirst: return desyncMode{kind: desyncSplitFirst}, true, nil
    case zapret2.SplitSecond: return desyncMode{kind: desyncSplitSecond}, true, nil
    case zapret2.MultiSplit: return desyncMode{kind: desyncMultiSplit}, true, nil
    case zapret2.TLSRecordSplit: return desyncMode{kind: desyncTLSRecordSplit}, true, nil
    case zapret2.TLSRecordChain: return desyncMode{kind: desyncTLSRecordChain}, true, nil
    case zapret2.HTTPHostCase: return desyncMode{kind: desyncHTTPHostCase}, true, nil
    case zapret2.HTTPHostOWS: return desyncMode{kind: desyncHTTPHostOWS}, true, nil
    case zapret2.HTTPHostCombined: return desyncMode{kind: desyncHTTPHostCombined}, true, nil
    case zapret2.Pass: return desyncMode{kind: desyncPass}, true, nil
    case zapret2.Auto: return desyncMode{kind: desyncAuto}, true, nil
    default: return desyncMode{}, true, fmt.Errorf("unknown Zapret2 mode %v", mode.Kind)
    }
}

// installDesyncDialer ставит обёртку набирателя — один раз на процесс,
// после хука защиты: хук регистрируется, пока набиратель стандартный.
func installDesyncDialer() {
	dialerOnce.Do(func() {
		internet.UseAlternativeSystemDialer(transportDialer{&desyncDialer{base: &internet.DefaultSystemDialer{}}})
	})
}

type desyncDialer struct {
	base internet.SystemDialer
}

func (d *desyncDialer) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
    if handled, conn, err := dialPersonalRelay(ctx, d.base, dest, sockopt); handled {
        return conn, err
    }
	generation := passiveQualityGeneration()
    diagnostic := isDiagnosticOutbound(ctx)
    request := diagnosticRequestFromContext(ctx)
    // Read the final adapter identity once. An empty or nil final outbound
    // is not an experimental adapter, even if earlier hops have tags.
    tag:=""
    obs:=session.OutboundsFromContext(ctx)
    if len(obs)>0 && obs[len(obs)-1]!=nil {tag=obs[len(obs)-1].Tag}
    mode, tagged, perr := parseDesyncTag(tag)
    var adaptiveGeneration uint64
    if tagged && !diagnostic && (dest.Network == xnet.Network_TCP || dest.Network == xnet.Network_UDP) {
        // Snapshot before dialing, which may span a network handover.
        adaptiveGeneration = zapret2Auto.generationSnapshot()
    }
    ip := net.ParseIP(dest.Address.String())
    checkIPv6 := adaptiveGeneration != 0 && dest.Network == xnet.Network_TCP && isIPv6Peer(ip)
    if checkIPv6 && liveIPv6.skip(ip, adaptiveGeneration, time.Now()) {
        return nil, syscall.ENETUNREACH
    }
    conn, err := d.base.Dial(ctx, src, dest, sockopt)
    if checkIPv6 {
        liveIPv6.result(ip, adaptiveGeneration, time.Now(), err)
    }
	if err != nil {
        // Count failed experimental dials, never ordinary Xray or DoH sockets.
        if tagged && dest.Network == xnet.Network_TCP {
            stagesFor(diagnostic).recordDialFailure(err, ip)
        }
		return conn, err
	}
	if dest.Network == xnet.Network_TCP {
        if tcp, ok := conn.(*net.TCPConn); ok && !diagnostic && !tcp.RemoteAddr().(*net.TCPAddr).IP.IsLoopback() {
            trackPassiveTCP(tcp, generation)
        }
    }
	// Experimental tag is only consulted on TCP/UDP outbound sockets.
	// Ordinary subscriptions, DNS and other traffic retain the stock dialer.
	if dest.Network != xnet.Network_TCP && dest.Network != xnet.Network_UDP {
		return conn, nil
	}
	if !tagged {
		return conn, nil
	}
	if perr != nil {
		// An explicitly selected but invalid DPI profile must never be
		// interpreted as an ordinary unmodified direct connection.
		recordDesyncSkipped(diagnostic,request)
		_ = conn.Close()
		return nil, fmt.Errorf("invalid Zapret2 strategy: %w", perr)
	}
    // The new HTTP method is available only to an explicitly owned
    // diagnostic request, never a live subscription or AUTO candidate.
    if mode.kind==desyncTLSRecordChain {
        _=conn.Close()
        return nil,errors.New("TLS record chain requires fixed local fixture")
    }
    if (mode.kind == desyncHTTPHostCase || mode.kind == desyncHTTPHostOWS || mode.kind == desyncHTTPHostCombined || mode.kind == desyncMultiSplit) && (!diagnostic || request == nil || dest.Network != xnet.Network_TCP) {
        recordDesyncSkipped(diagnostic,request)
        _ = conn.Close()
        return nil, errors.New("method requires an explicit TCP diagnostic request")
    }
	if dest.Network == xnet.Network_TCP {
		tcp, isTCP := conn.(*net.TCPConn)
		if !isTCP {
			recordDesyncSkipped(diagnostic,request)
			return conn, nil
		}
		// Use the actual protected socket destination only as fallback when
		// TLS ECH or a fragmented ClientHello hides the SNI. No names logged.
        stagesFor(diagnostic).tcpDialOK.Add(1)
        stagesFor(diagnostic).recordDialSuccessFamily(tcp.RemoteAddr().(*net.TCPAddr).IP)
		return &desyncConn{TCPConn: tcp, mode: mode, diagnostic:diagnostic, request:request, adaptiveGeneration: adaptiveGeneration, host: tcp.RemoteAddr().(*net.TCPAddr).IP.String()}, nil
	}
	udp, isUDP := conn.(*net.UDPConn)
	if !isUDP {
		recordDesyncSkipped(diagnostic,request)
		return conn, nil
	}
	return &desyncUDPConn{UDPConn: udp, mode: mode, diagnostic:diagnostic, request:request, adaptiveGeneration: adaptiveGeneration, host: udp.RemoteAddr().(*net.UDPAddr).IP.String()}, nil
}

func (d *desyncDialer) DestIpAddress() net.IP { return d.base.DestIpAddress() }

// desyncConn — соединение эксперимента: приём — только на первой записи.
type desyncConn struct {
	*net.TCPConn
	mode  desyncMode
    adaptiveGeneration uint64 // set before dialing production experimental sockets
    diagnostic bool
    localTLSFixture bool
    request *diagnosticRequestCounters
	// Only the first complete ClientHello is eligible for a strategy. TLS
	// writers may split that record across several Write calls; accumulate
	// it briefly instead of consuming the one-shot hook on an incomplete
	// fragment. writeMu also serializes the pending timer and actual writes.
	writeMu sync.Mutex
	firstDone bool
    // Published only after successful completion of the initial write path.
    // Established reads and closes must not wait for an unrelated writer.
    initialReady atomic.Bool
    lifetimeOnce sync.Once
    lifetime context.Context
    cancelLifetime context.CancelFunc
	pending []byte
	pendingTimer *time.Timer
	plannerErr error
    host string
    adaptiveSelection atomic.Pointer[adaptivePick]
    received atomic.Int64
    evidence socketEvidenceGate
    stageHelloSent atomic.Bool
    stageFirstReply atomic.Bool
    readMu sync.Mutex
    firstReply firstReplyHeader
    stageReadTimedOut atomic.Bool
    stageCloseRecorded atomic.Bool
}

// net.TCPConn promotes io.ReaderFrom and io.WriterTo through embedding.
// io.Copy in Xray is allowed to select these optimized methods instead of
// calling our Write/Read overrides. That would silently bypass the first
// ClientHello strategy *and* downstream evidence collection. Hide both
// optimizations behind interface-only wrappers so all bytes go through the
// adapter's interception and counters.
func (c *desyncConn) ReadFrom(r io.Reader) (int64, error) {
    return io.Copy(struct{ io.Writer }{c}, r)
}

func (c *desyncConn) WriteTo(w io.Writer) (int64, error) {
    return io.Copy(w, struct{ io.Reader }{c})
}

// Read observes actual downstream bytes, not mere TCP dial/TLS readiness.
// It does not consume data; Xray receives every byte normally.
func (c *desyncConn) Read(b []byte) (int, error) {
    // Avoid deadlocking a peer that waits for our first partial record before
    // replying: a Read is a request to send any pending handshake fragments.
    if err := c.flushFirstBeforeRead(); err != nil { return 0, err }
    // Serialize reads so fragmented first-response bytes are classified
    // in their actual stream order, without buffering or delaying delivery.
    c.readMu.Lock()
    defer c.readMu.Unlock()
    n, err := c.TCPConn.Read(b)
    if n > 0 {
        if c.stageFirstReply.CompareAndSwap(false, true) {
            stagesFor(c.diagnostic).tcpFirstReply.Add(1)
        }
        switch c.firstReply.observe(b[:n]) {
        case replyAlert:
            stagesFor(c.diagnostic).tcpFirstTLSAlert.Add(1)
        case replyOther:
            if pick := c.adaptiveSelection.Load(); !c.diagnostic && socketPickAdmissible(pick) && pick.flow.MethodID == "pass" {
                c.evidence.retain(pick,zapret2Auto.retainSocketReply)
            }
        }
        total := c.received.Add(int64(n))
        if !c.diagnostic && c.firstReply.admitsDownstream() && total >= adaptivePayloadThreshold {
            if selected := c.adaptiveSelection.Load(); selected != nil {
                // Learn from long-lived HTTP/2/QUIC streams before Close.
                c.evidence.submit(selected,localdpi.SocketDownstream(total),false,recordLocalSocketEvidence)
            }
        }
    }
    if err != nil && c.stageHelloSent.Load() && !c.stageFirstReply.Load() &&
        isZapret2Timeout(err) && c.stageReadTimedOut.CompareAndSwap(false, true) {
        stagesFor(c.diagnostic).tcpReadTimeout.Add(1)
        // A timed-out ClientHello can remain open indefinitely. Teach AUTO
        // about the zero-byte stall for future flows, not the current stream.
        if !c.diagnostic && c.received.Load() == 0 {
            if pick := c.adaptiveSelection.Load(); pick != nil {
                // Distinguish an actual first-reply timeout from a benign
                // application Close: only the former triggers AUTO backoff.
                c.evidence.submit(pick,localdpi.SocketFirstReplyTimeout(true,false,0),false,recordLocalSocketEvidence)
            }
        }
    }
    return n, err
}

// Both socket transports feed the same evidence contract. A transport
// reply is not verified application content; ordinary closes are neutral.
func recordLocalSocketEvidence(pick *adaptivePick, evidence localdpi.Evidence) {
    zapret2Auto.observeSocketEvidence(pick,evidence)
}

// CloseWrite must not use the promoted TCPConn method: Write may have
// already accepted a partial first record into our own buffer. Flush it
// before the FIN, while serializing against Write and the pending timer.
// The read side remains open. Even a failed plan must terminate the send
// side without allowing a later retry to escape the sticky planner error.
func (c *desyncConn) CloseWrite() error {
    c.writeMu.Lock()
    defer c.writeMu.Unlock()
    pendingErr:=c.flushFirstLocked()
    // No subsequent Write may start a new buffer after an empty half-close.
    c.firstDone=true
    if pendingErr==nil {c.initialReady.Store(true)}
    closeErr:=c.TCPConn.CloseWrite()
    if pendingErr!=nil {return pendingErr}
    return closeErr
}

// A connection-owned context is initialized once, including when Close
// wins before the first Write. It does not affect other planner clients.
func (c *desyncConn) lifetimeContext() context.Context {
    c.lifetimeOnce.Do(func(){c.lifetime,c.cancelLifetime=context.WithCancel(context.Background())})
    return c.lifetime
}

func (c *desyncConn) discardPendingLocked() {
    if c.pendingTimer!=nil {c.pendingTimer.Stop();c.pendingTimer=nil}
    c.pending=nil
    c.firstDone=true
}

func (c *desyncConn) Close() error {
    // Full close is cancellation, not a flush. Release the real socket
    // before waiting for any evidence lock; cancel an outstanding IPC too.
    _=c.lifetimeContext()
    c.cancelLifetime()
    closeErr:=c.TCPConn.Close()
    if c.writeMu.TryLock() {
        c.discardPendingLocked()
        c.writeMu.Unlock()
    }
    if c.stageHelloSent.Load() && !c.stageFirstReply.Load() && c.stageCloseRecorded.CompareAndSwap(false, true) {
        stagesFor(c.diagnostic).tcpClosedNoReply.Add(1)
    }
    // Seal even an ambiguous close, but publish only coherent evidence.
    if c.diagnostic || !c.initialReady.Load() || !c.firstReply.admitsDownstream() {
        c.evidence.seal()
    } else {
        c.evidence.submit(c.adaptiveSelection.Load(),localdpi.SocketClose(c.received.Load()),true,recordLocalSocketEvidence)
    }
    return closeErr
}

// An incomplete ClientHello can be spread over many TCP Write calls.
// Buffer a bounded first TLS record or plausible HTTP request header for
// a short time. Raw TCP is immediately forwarded. No payload is logged.
const (
    maxFirstTLSRecord = 5 + 16*1024
    firstTLSBufferTimeout = 50 * time.Millisecond
)

func needsMoreFirstTLS(b []byte) bool {
    if len(b) == 0 || len(b) > maxFirstTLSRecord || b[0] != 22 { return false }
    if len(b) >= 2 && b[1] != 3 { return false }
    if len(b) >= 3 && b[2] > 4 { return false }
    if len(b) >= 6 && b[5] != 1 { return false }
    if len(b) < 5 { return true }
    size := int(binary.BigEndian.Uint16(b[3:5]))
    if size < 4 || size > 16*1024 { return false }
    return len(b) < 5+size
}

// Only known HTTP/1 methods may trigger a bounded header wait. The
// strict shared parser still decides whether a complete request qualifies.
func needsMoreFirstHTTP(b []byte) bool {
    if len(b)==0 || len(b)>=16*1024 || bytes.Contains(b,[]byte("\r\n\r\n")) {return false}
    for _,method:=range []string{"GET ","POST ","HEAD ","PUT ","PATCH ","DELETE ","OPTIONS "} {
        if len(b)<len(method) && strings.HasPrefix(method,string(b)) {return true}
        if bytes.HasPrefix(b,[]byte(method)) {
            // Binary/control input is not a plausible header.
            for _,ch:=range b {
                if ch<32 && ch!='\r' && ch!='\n' && ch!='\t' || ch==127 {return false}
            }
            return true
        }
    }
    return false
}

// flushFirstLocked sends the entire buffered record at most once and never
// retries a failed DPI write as plain TCP. The caller holds writeMu.
func (c *desyncConn) flushFirstLocked() error {
    if c.plannerErr != nil { return c.plannerErr }
    if c.lifetimeContext().Err()!=nil {c.discardPendingLocked();return net.ErrClosed}
    if c.firstDone || len(c.pending) == 0 { return nil }
    c.firstDone = true
    if c.pendingTimer != nil { c.pendingTimer.Stop(); c.pendingTimer = nil }
    payload := c.pending
    c.pending = nil
    isHello := zapret2.IsTLSClientHelloPrefix(payload)
    // The HTTP parser bounds the header inspection, not the size of the
    // caller's body. Only a complete header inside that bound is planned.
    // For TLS and other TCP payloads retain the existing bounded prefix.
    first := payload
    if !isHello && len(payload)>16*1024 {
        if end:=bytes.Index(payload[:16*1024],[]byte("\r\n\r\n"));end>=0 {
            header:=payload[:end+4]
            if _,_,ok:=localdpi.HTTPHostRange(header);ok {first=header}
        }
    }
    n, err := c.desyncFirst(first)
    if err == nil && n != len(first) { err = io.ErrShortWrite }
    if err == nil && len(first)<len(payload) {
        tail:=payload[len(first):]
        n,err=c.TCPConn.Write(tail)
        if err==nil && n!=len(tail) {err=io.ErrShortWrite}
    }
    if isHello {
        if err == nil {
            c.stageHelloSent.Store(true)
            stagesFor(c.diagnostic).tcpHelloSent.Add(1)
        } else {
            stagesFor(c.diagnostic).tcpHelloFailed.Add(1)
        }
    }
    if err != nil {
        c.adaptiveSelection.Store(nil)
        c.plannerErr = fmt.Errorf("Zapret2 first TCP record failed: %w", err)
    }
    return c.plannerErr
}

func (c *desyncConn) flushFirstBeforeRead() error {
    if c.lifetimeContext().Err()!=nil {return net.ErrClosed}
    if c.initialReady.Load() {return nil}
    c.writeMu.Lock()
    defer c.writeMu.Unlock()
    err:=c.flushFirstLocked()
    if err==nil && c.firstDone {c.initialReady.Store(true)}
    return err
}

func (c *desyncConn) Write(b []byte) (int, error) {
    c.writeMu.Lock()
    defer c.writeMu.Unlock()
    if c.plannerErr != nil { return 0, c.plannerErr }
    if c.lifetimeContext().Err()!=nil {return 0,net.ErrClosed}
    if len(b) == 0 { return 0, nil }
    if c.firstDone { return c.TCPConn.Write(b) }
    // Never copy an arbitrarily large caller Write into the first-packet
    // buffer or send it through the planner IPC. Plan at most one maximum
    // TLS record; everything beyond that prefix is ordinary stream data.
    take := min(len(b),maxFirstTLSRecord-len(c.pending))
    c.pending = append(c.pending, b[:take]...)
    waitHTTP := c.mode.kind==desyncAuto || c.mode.kind==desyncSplit ||
        c.mode.kind==desyncDisorder || c.mode.kind==desyncFake || c.mode.kind==desyncHTTPHostCase || c.mode.kind==desyncHTTPHostOWS || c.mode.kind==desyncHTTPHostCombined
    if take==len(b) && (needsMoreFirstTLS(c.pending) || waitHTTP && needsMoreFirstHTTP(c.pending)) {
        if c.pendingTimer == nil {
            c.pendingTimer = time.AfterFunc(firstTLSBufferTimeout, func() {
                c.writeMu.Lock()
                defer c.writeMu.Unlock()
                if err:=c.flushFirstLocked();err==nil && c.firstDone {c.initialReady.Store(true)}
            })
        }
        return len(b), nil
    }
    if err := c.flushFirstLocked(); err != nil { return 0, err }
    if take==len(b) {
        c.initialReady.Store(true)
        return take,nil
    }
    n,err:=c.TCPConn.Write(b[take:])
    if err==nil && n!=len(b)-take {err=io.ErrShortWrite}
    if err!=nil {
        c.adaptiveSelection.Store(nil)
        c.plannerErr=fmt.Errorf("Zapret2 initial TCP tail failed: %w",err)
        return take+n,c.plannerErr
    }
    c.initialReady.Store(true)
    return take+n,nil
}

// desyncFirst — первая запись с приёмом; не вышло до отправки хоть байта —
// запись как есть.
func (c *desyncConn) desyncFirst(b []byte) (written int, writeErr error) {
    var selected *adaptivePick
    var matched bool
    // Read flushes under writeMu; full Close cancels independently.
    // Publish only after the selected action actually completed.
    defer func() {
        if !c.diagnostic && selected!=nil && matched && writeErr==nil && written==len(b) && c.lifetimeContext().Err()==nil {
            c.adaptiveSelection.Store(selected)
        }
    }()
    // Adaptive mode is strictly per *new* protected TCP connection; live
    // streams must not change their packet strategy after ClientHello.
    // Only recognized TLS/HTTP headers can safely enter auto-selection.
    s, e, hostnameFound := zapret2.FirstHostRange(b)
    if hostnameFound {
        c.host = canonicalAdaptiveHost(string(b[s:e]))
    }
    eligible := hostnameFound || zapret2.IsTLSClientHelloPrefix(b)
    if c.mode.kind == desyncAuto && !eligible {
        recordDesyncSkipped(c.diagnostic,c.request)
        return c.TCPConn.Write(b)
    }
    if eligible && (c.mode.kind == desyncAuto || !c.diagnostic && zapret2Auto.wants(c.host)) {
        // HTTP/1 Host can use the five original TCP strategies. A new TLS
        // record split candidate is meaningful only for TLS ClientHello.
        // Avoid selecting an HTTP no-op when both protocols share a host.
        key := c.host + "|" + c.TCPConn.RemoteAddr().(*net.TCPAddr).IP.String()
        transport:=localdpi.TLS
        if !zapret2.IsTLSClientHelloPrefix(b) { key="http:"+key;transport=localdpi.HTTP }
        if c.diagnostic {
            selected=zapret2Auto.chooseDiagnosticSocket(key,transport)
        } else {
            selected=zapret2Auto.chooseSocketAtGeneration(key, transport, c.adaptiveGeneration)
        }
        resolved, ok, err := parseDesyncTag(zapret2.TagPrefix + selected.flow.MethodID)
        if !ok || err != nil || resolved.kind == desyncAuto {
            c.plannerErr = fmt.Errorf("adaptive strategy selection rejected: %v", err)
            return 0, c.plannerErr
        }
        c.mode = resolved
    }
    // Strategy decisions and offsets still come from the shared Go planner,
    // including Alpine over its app-private Unix socket.
    if c.mode.kind==desyncHTTPHostCombined {
        local,lok:=c.LocalAddr().(*net.TCPAddr)
        remote,rok:=c.RemoteAddr().(*net.TCPAddr)
        if !c.diagnostic || c.request==nil || !lok || !rok ||
            !local.IP.IsLoopback() || !remote.IP.IsLoopback() || !zapret2.IsLocalHTTPFixture(b) {
            return 0,errors.New("combined HTTP operation requires fixed loopback fixture")
        }
    }
    if c.mode.kind==desyncTLSRecordChain {
        local,lok:=c.LocalAddr().(*net.TCPAddr)
        remote,rok:=c.RemoteAddr().(*net.TCPAddr)
        if !c.localTLSFixture || !c.diagnostic || c.request==nil || !lok || !rok ||
            !local.IP.IsLoopback() || !remote.IP.IsLoopback() {
            c.plannerErr=errors.New("TLS record chain outside fixed local fixture")
            return 0,c.plannerErr
        }
    }
    var plan zapret2.Plan
    var err error
    if c.mode.kind==desyncTLSRecordChain {
        plan,err=zapret2.PlanForLocalTLSChainContext(c.lifetimeContext(),b)
    } else if c.localTLSFixture && c.mode.kind==desyncTLSRecordSplit {
        // This flag is set only by probeLocalTLS. Require the actual socket
        // endpoints to be loopback as a second, independent guard.
        local,lok:=c.LocalAddr().(*net.TCPAddr)
        remote,rok:=c.RemoteAddr().(*net.TCPAddr)
        if !c.diagnostic || c.request==nil || !lok || !rok || !local.IP.IsLoopback() || !remote.IP.IsLoopback() {
            c.plannerErr=errors.New("local TLS fixture outside diagnostic loopback")
            return 0,c.plannerErr
        }
        plan,err=zapret2.PlanForLocalTLSFixtureContext(c.lifetimeContext(),b)
    } else {
        plan,err=zapret2.PlanForContext(c.lifetimeContext(),modeTag(c.mode),"tcp",b,c.diagnostic)
    }
    if err != nil {
        // Do not silently pass original TLS if the chosen Alpine daemon dies.
        c.plannerErr = err
        return 0, err
    }
    if c.lifetimeContext().Err()!=nil {return 0,net.ErrClosed}
    matched = tcpPlanMatchesSelection(selected, plan)
    if !plan.Applied {
        if c.localTLSFixture && (c.mode.kind==desyncTLSRecordSplit || c.mode.kind==desyncTLSRecordChain) {
            c.plannerErr=errors.New("local TLS fixture plan was not applied")
            recordDesyncSkipped(c.diagnostic,c.request)
            return 0,c.plannerErr
        }
        // A TLS client may write an incomplete first record. Never modify
        // an incomplete TLS record or break a legitimate connection merely
        // because of its buffering. Reuse the existing first-byte TCP split
        // on this flow; it preserves all application bytes.
        if c.mode.kind == desyncTLSRecordSplit && zapret2.IsTLSClientHelloPrefix(b) {
            return c.splitFirstTLS(b)
        }
        recordDesyncSkipped(c.diagnostic,c.request)
        return c.TCPConn.Write(b)
    }
    if c.mode.kind == desyncMultiSplit {
        if !c.diagnostic || c.request==nil {
            c.plannerErr=errors.New("multi-split outside explicit diagnostic request")
            return 0,c.plannerErr
        }
        return c.writeMultiSplit(b,plan.Cut,plan.Cut2)
    }
    if c.mode.kind == desyncHTTPHostCase || c.mode.kind == desyncHTTPHostOWS || c.mode.kind == desyncHTTPHostCombined {
        if !c.diagnostic || c.request==nil {
            c.plannerErr = errors.New("HTTP Host rewrite outside explicit diagnostic request")
            return 0,c.plannerErr
        }
        n,err:=c.TCPConn.Write(plan.Rewrite)
        if err!=nil || n!=len(b) {
            if err==nil {err=io.ErrShortWrite}
            recordDesyncSkipped(c.diagnostic,c.request)
            c.plannerErr=err
            return n,err
        }
        recordDesyncApplied(c.diagnostic,c.request)
        return n,nil
    }
    if c.mode.kind==desyncTLSRecordChain {
        if len(plan.Rewrite)!=len(b)+10 || plan.Cut<=9 ||
            plan.Cut2<=plan.Cut+5 || plan.Cut2>=len(plan.Rewrite)-5 {
            c.plannerErr=errors.New("invalid TLS chain bounds")
            return 0,c.plannerErr
        }
        for _,part:=range [][]byte{plan.Rewrite[:plan.Cut],plan.Rewrite[plan.Cut:plan.Cut2],plan.Rewrite[plan.Cut2:]} {
            n,err:=c.TCPConn.Write(part)
            if err!=nil || n!=len(part) {
                if err==nil {err=io.ErrShortWrite}
                c.plannerErr=err
                recordDesyncSkipped(c.diagnostic,c.request)
                return 0,err
            }
        }
        recordDesyncApplied(c.diagnostic,c.request)
        return len(b),nil
    }
    if c.mode.kind == desyncTLSRecordSplit {
        if len(plan.Rewrite) != len(b)+5 || plan.Cut < 9 || plan.Cut >= len(plan.Rewrite)-5 {
            c.plannerErr = errors.New("invalid TLS-record splitting plan")
            return 0, c.plannerErr
        }
        return c.writeTLSRecordSplit(plan.Rewrite, plan.Cut, len(b))
    }
    if len(plan.Rewrite) != 0 {
        c.plannerErr = errors.New("unexpected TLS rewrite in non-TLS strategy")
        return 0, c.plannerErr
    }
    if plan.Cut == 1 {
        return c.splitFirstTLS(b)
    }
    if plan.Cut <= 0 || plan.Cut >= len(b) {
        c.plannerErr = errors.New("Alpine planner returned invalid TCP split")
        return 0, c.plannerErr
    }
    var sent int
    switch c.mode.kind {
    case desyncDisorder:
        sent, err = c.lowTTLWrite(b[:plan.Cut])
    case desyncFake:
        if len(plan.Fake) != plan.Cut {
            c.plannerErr = errors.New("Alpine planner returned invalid decoy")
            return 0, c.plannerErr
        }
        sent, err = c.fakeWrite(b[:plan.Cut], plan.Fake)
    case desyncSplit, desyncSplitSecond:
        sent, err = c.TCPConn.Write(b[:plan.Cut])
    default:
        c.plannerErr = errors.New("invalid Zapret2 strategy")
        return 0, c.plannerErr
    }
    if err != nil || sent != plan.Cut {
        // Never silently turn a failed low-TTL / vmsplice attempt into
        // ordinary direct TLS/HTTP: that bypasses the selected strategy.
        if err == nil { err = errors.New("short Zapret2 TCP injection write") }
        recordDesyncSkipped(c.diagnostic,c.request)
        c.plannerErr = fmt.Errorf("Zapret2 TCP strategy failed: %w", err)
        return sent, c.plannerErr
    }
    recordDesyncApplied(c.diagnostic,c.request)
    m, err := c.TCPConn.Write(b[plan.Cut:])
    if err != nil || m != len(b)-plan.Cut {
        if err == nil { err = errors.New("short Zapret2 TCP tail write") }
        c.plannerErr = fmt.Errorf("Zapret2 TCP tail failed: %w", err)
        return sent+m, c.plannerErr
    }
    return sent+m, nil
}

// modeTag is only an adapter from the existing Xray Kotlin wire contract
// to the shared Linux/Alpine strategy catalog; it does not choose offsets.
func modeTag(m desyncMode) string {
    switch m.kind {
    case desyncDisorder: return zapret2.TagPrefix + "disorder"
    case desyncSplit: return zapret2.TagPrefix + "split"
    case desyncSplitFirst: return zapret2.TagPrefix + "split-1"
    case desyncSplitSecond: return zapret2.TagPrefix + "split-2"
    case desyncMultiSplit: return zapret2.TagPrefix + "multisplit"
    case desyncTLSRecordSplit: return zapret2.TagPrefix + "tlsrec-split"
    case desyncTLSRecordChain: return zapret2.TagPrefix + "tlsrec-chain"
    case desyncPass: return zapret2.TagPrefix + "pass"
    case desyncHTTPHostCase: return zapret2.TagPrefix + "http-hostcase"
    case desyncHTTPHostOWS: return zapret2.TagPrefix + "http-hostows"
    case desyncHTTPHostCombined: return zapret2.TagPrefix + "http-host-combined"
    case desyncFake: return fmt.Sprintf("%sfake-%d", zapret2.TagPrefix, m.ttl)
    case desyncAuto: return zapret2.TagPrefix + "auto"
    }
    return zapret2.TagPrefix + "unsupported"
}


// writeMultiSplit uses ordinary TCP writes. The OS can coalesce segments;
// this is not the raw-packet upstream executor. Never retry failed writes.
func (c *desyncConn) writeMultiSplit(payload []byte,a,b int) (int,error) {
    if a<=0 || b<=a || b>=len(payload) {
        c.plannerErr=errors.New("invalid multi-split offsets")
        return 0,c.plannerErr
    }
    total:=0
    for _,part:=range [][]byte{payload[:a],payload[a:b],payload[b:]} {
        n,err:=c.TCPConn.Write(part)
        total+=n
        if err!=nil || n!=len(part) {
            if err==nil {err=io.ErrShortWrite}
            c.plannerErr=err
            recordDesyncSkipped(c.diagnostic,c.request)
            return total,err
        }
    }
    recordDesyncApplied(c.diagnostic,c.request)
    return total,nil
}

// writeTLSRecordSplit sends two valid TLS handshake records separately on the
// protected TCP socket, combining TLS-record and TCP-write fragmentation.
// If the first/second write fails, keep the failure sticky: retrying the
// original unsplit ClientHello on this connection could corrupt the stream.
// A successful write reports consumed *original* bytes, not the five added
// bytes of the second TLS record header.
func (c *desyncConn) writeTLSRecordSplit(payload []byte, cut, originalLen int) (int, error) {
    n, err := c.TCPConn.Write(payload[:cut])
    if err != nil || n != cut {
        if err == nil { err = errors.New("short first TLS record") }
        c.plannerErr = fmt.Errorf("Zapret2 TLS-record first write failed: %w", err)
        recordDesyncSkipped(c.diagnostic,c.request)
        return 0, c.plannerErr
    }
    time.Sleep(2 * time.Millisecond)
    n, err = c.TCPConn.Write(payload[cut:])
    if err != nil || n != len(payload)-cut {
        if err == nil { err = errors.New("short second TLS record") }
        c.plannerErr = fmt.Errorf("Zapret2 TLS-record second write failed: %w", err)
        recordDesyncSkipped(c.diagnostic,c.request)
        return 0, c.plannerErr
    }
    recordDesyncApplied(c.diagnostic,c.request)
    return originalLen, nil
}

// splitFirstTLS sends an unchanged ClientHello in two TCP writes. It is
// also the safe fallback for name-dependent strategies when no SNI is
// visible: inventing a fake hostname would corrupt a real handshake.
func (c *desyncConn) splitFirstTLS(b []byte) (int, error) {
	n, err := c.TCPConn.Write(b[:1])
	if err != nil || n != 1 {
        if err == nil { err = errors.New("short TLS first-byte write") }
        c.plannerErr = fmt.Errorf("Zapret2 TLS split failed: %w", err)
		return n, c.plannerErr
	}
	time.Sleep(2 * time.Millisecond)
	m, err := c.TCPConn.Write(b[1:])
	if err != nil || m != len(b)-1 {
        if err == nil { err = errors.New("short TLS tail write") }
        c.plannerErr = fmt.Errorf("Zapret2 TLS split failed: %w", err)
        return n + m, c.plannerErr
    }
    recordDesyncApplied(c.diagnostic,c.request)
	return n + m, nil
}

// lowTTLWrite — перестановка: часть с TTL 1, затем TTL прежний.
func (c *desyncConn) lowTTLWrite(part []byte) (int, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	restore, err := setTTL(rc, c.v6(), 1)
	if err != nil {
		return 0, err
	}
	n, werr := c.TCPConn.Write(part)
	waitSent(rc)
	if rerr := restore(); rerr != nil && werr == nil {
		werr = rerr
	}
	return n, werr
}

// fakeWrite — подделка: [fake] с TTL n из страницы вне кучи Go, после
// отправки на её место — [real], TTL прежний. Ядро ОС повторит сегмент со
// страницы — с настоящими байтами.
func (c *desyncConn) fakeWrite(real, fake []byte) (int, error) {
	if len(real) != len(fake) || len(real) == 0 || len(real) > unix.Getpagesize() {
		return 0, errors.New("часть для подделки не помещается в страницу")
	}
	rc, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	page, err := unix.Mmap(-1, 0, unix.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return 0, err
	}
	// Страница остаётся у ядра ОС, пока сегмент не подтверждён: снятие
	// отображения её не освобождает — ссылка у буфера сокета.
	defer func() { _ = unix.Munmap(page) }()
	copy(page, fake)
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
		return 0, err
	}
	defer func() { _ = unix.Close(pipe[0]); _ = unix.Close(pipe[1]) }()
	restore, err := setTTL(rc, c.v6(), c.mode.ttl)
	if err != nil {
		return 0, err
	}
	iov := []unix.Iovec{{Base: &page[0]}}
	iov[0].SetLen(len(real))
	if _, err := unix.Vmsplice(pipe[1], iov, 0); err != nil {
		_ = restore()
		return 0, err
	}
	sent := 0
	var serr error
	// Сокет неблокирующий (netpoller Go): ждать, пока примет, — через Write.
	werr := rc.Write(func(fd uintptr) bool {
		for sent < len(real) {
			n, err := unix.Splice(pipe[0], nil, int(fd), nil, len(real)-sent, unix.SPLICE_F_NONBLOCK)
			if err == unix.EAGAIN {
				return false
			}
			if err != nil {
				serr = err
				return true
			}
			sent += int(n)
		}
		return true
	})
	if serr == nil {
		serr = werr
	}
	waitSent(rc)
	time.Sleep(fakeHold)
	copy(page, real)
	if rerr := restore(); rerr != nil && serr == nil {
		serr = rerr
	}
	return sent, serr
}

func (c *desyncConn) v6() bool {
	a, ok := c.RemoteAddr().(*net.TCPAddr)
	return ok && a.IP.To4() == nil
}

// setTTL ставит TTL (IPv6 — число узлов) сокета и возвращает возврат прежнего.
func setTTL(rc syscall.RawConn, v6 bool, ttl int) (func() error, error) {
	level, opt := unix.IPPROTO_IP, unix.IP_TTL
	if v6 {
		level, opt = unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	}
	var old int
	var err error
	if cerr := rc.Control(func(fd uintptr) {
		old, err = unix.GetsockoptInt(int(fd), level, opt)
		if err == nil {
			err = unix.SetsockoptInt(int(fd), level, opt, ttl)
		}
	}); cerr != nil {
		return nil, cerr
	}
	if err != nil {
		return nil, err
	}
	return func() error {
		var rerr error
		if cerr := rc.Control(func(fd uintptr) { rerr = unix.SetsockoptInt(int(fd), level, opt, old) }); cerr != nil {
			return cerr
		}
		return rerr
	}, nil
}

// waitSent — ждать, пока в очереди сокета не останется неотправленного
// (TCP_INFO, tcpi_notsent_bytes), не дольше [sentWait].
func waitSent(rc syscall.RawConn) {
	deadline := time.Now().Add(sentWait)
	for time.Now().Before(deadline) {
		var left uint32
		var err error
		if cerr := rc.Control(func(fd uintptr) {
			var info *unix.TCPInfo
			info, err = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
			if err == nil {
				left = info.Notsent_bytes
			}
		}); cerr != nil || err != nil || left == 0 {
			return
		}
		time.Sleep(sentPoll)
	}
}

// desyncUDPConn sends low-TTL decoys *before each eligible QUIC Initial*,
// including retries, while bounding the number of initial flights. It is not
// equivalent to nfqws2's packet-level NFQUEUE engine. Genuine payloads are
// sent only after successful decoys and original TTL restoration. Other UDP
// datagrams are unmodified; additional Initials beyond the budget fail closed.
type desyncUDPConn struct {
	*net.UDPConn
	mode desyncMode
    adaptiveGeneration uint64 // set before dialing production experimental sockets
    diagnostic bool
    request *diagnosticRequestCounters
	mu sync.Mutex
    initialFlights int
	plannerErr error
    host string
    // The choice is immutable for this flow, under mu. Readers may
    // attribute evidence only after a successful matching Initial write.
    chosen *adaptivePick
    evidenceDisqualified bool
    adaptiveSelection atomic.Pointer[adaptivePick]
    // Count only downstream observed after a completed Initial write.
    // Earlier datagrams, including a reply racing publication, have
    // ambiguous attribution and must not train the chosen method.
    received atomic.Int64
    preInitialReply atomic.Bool
    readMu sync.Mutex
    evidence socketEvidenceGate
    stageInitialSent atomic.Bool
    stageFirstReply atomic.Bool
    stageReadTimedOut atomic.Bool
    stageCloseRecorded atomic.Bool
}

func (c *desyncUDPConn) Read(b []byte) (int, error) {
    c.readMu.Lock()
    defer c.readMu.Unlock()
    n, err := c.UDPConn.Read(b)
    if n > 0 {
        if !c.stageInitialSent.Load() {
            c.preInitialReply.Store(true)
            return n, err
        }
        if c.stageFirstReply.CompareAndSwap(false, true) {
            stagesFor(c.diagnostic).udpFirstReply.Add(1)
            if pick := c.adaptiveSelection.Load(); !c.diagnostic && !c.preInitialReply.Load() && socketPickAdmissible(pick) && pick.flow.MethodID == "pass" {
                c.evidence.retain(pick,zapret2Auto.retainSocketReply)
            }
        }
        total := c.received.Add(int64(n))
        if !c.diagnostic && !c.preInitialReply.Load() && total >= adaptivePayloadThreshold {
            c.evidence.submit(c.adaptiveSelection.Load(),localdpi.SocketDownstream(total),false,recordLocalSocketEvidence)
        }
    }
    if err != nil && c.stageInitialSent.Load() && !c.stageFirstReply.Load() &&
        isZapret2Timeout(err) && c.stageReadTimedOut.CompareAndSwap(false, true) &&
        c.received.Load()==0 {
        // A QUIC Initial was sent and timed out without even a UDP first
        // reply. This is weak reachability evidence, not proof of DPI.
        // Never infer an application response from packet send success.
        if pick:=c.adaptiveSelection.Load();!c.diagnostic && pick!=nil && !c.preInitialReply.Load() {
            c.evidence.submit(pick,localdpi.SocketFirstReplyTimeout(true,false,0),false,recordLocalSocketEvidence)
        }
    }
    return n, err
}

func (c *desyncUDPConn) Close() error {
    if c.stageInitialSent.Load() && !c.stageFirstReply.Load() && c.stageCloseRecorded.CompareAndSwap(false, true) {
        stagesFor(c.diagnostic).udpClosedNoReply.Add(1)
    }
    if c.diagnostic || c.preInitialReply.Load() {
        c.evidence.seal()
    } else {
        c.evidence.submit(c.adaptiveSelection.Load(),localdpi.SocketClose(c.received.Load()),true,recordLocalSocketEvidence)
    }
    return c.UDPConn.Close()
}

const dummyQuicRepeats = 6

// Bound per-connection injection work. After the budget is exhausted we
// reject additional Initial retransmissions instead of quietly sending
// the initial handshake without its selected DPI strategy.
const maxQuicInitialFlights = 8

func (c *desyncUDPConn) Write(b []byte) (written int, writeErr error) {
    c.mu.Lock()
    defer c.mu.Unlock()
    initial := zapret2.IsQUICInitial(b)
    matched := false
    transformed := false
    // A completed local send, not a plan or auxiliary write alone,
    // is the action-accounting boundary. No claim of peer receipt.
    defer func() {
        if !initial { return }
        if transformed {
            c.recordCompletedUDPAction(len(b),written,writeErr)
        }
        if writeErr != nil || written != len(b) {
            stagesFor(c.diagnostic).udpInitialFailed.Add(1)
        } else {
            if !c.diagnostic && c.chosen!=nil && c.chosen.entryID!=0 {
                if !matched {
                    // A successfully sent but unapplied Initial makes
                    // subsequent attribution ambiguous for this flow.
                    c.evidenceDisqualified=true
                    c.adaptiveSelection.Store(nil)
                } else if !c.evidenceDisqualified {
                    c.adaptiveSelection.Store(c.chosen)
                }
            }
            c.stageInitialSent.Store(true)
            stagesFor(c.diagnostic).udpInitialSent.Add(1)
        }
    }()
    if c.plannerErr != nil { return 0, c.plannerErr }
    if (c.mode.kind == desyncAuto || !c.diagnostic && zapret2Auto.wants(c.host)) && zapret2.IsQUICInitial(b) {
        // Apply one chosen TTL for this UDP flow, including retransmitted
        // Initials; no silent fallback to unmodified QUIC on injection error.
        if c.chosen == nil {
            var pick *adaptivePick
            if c.diagnostic {
                pick=zapret2Auto.chooseDiagnosticSocket("udp:"+c.host,localdpi.QUIC)
            } else {
                pick=zapret2Auto.chooseSocketAtGeneration("udp:"+c.host, localdpi.QUIC, c.adaptiveGeneration)
            }
            resolved, ok, err := parseDesyncTag(zapret2.TagPrefix + pick.flow.MethodID)
            if !ok || err != nil || resolved.kind != desyncFake && resolved.kind != desyncPass {
                c.plannerErr = fmt.Errorf("adaptive QUIC strategy rejected: %v", err)
                return 0, c.plannerErr
            }
            c.mode = resolved
            c.chosen = pick
        }
    }

    // QUIC clients can send a non-Initial datagram first and then retry
    // Initial multiple times. Checking only the very first Write allowed
    // every later Initial to bypass the selected strategy. This classifier
    // is shared with the Alpine planner; no independent parser lives here.
    if c.mode.kind == desyncPass && zapret2.IsQUICInitial(b) {
        // The explicit AUTO baseline sends real QUIC without malformed decoys.
        matched = c.chosen!=nil && c.chosen.flow.MethodID=="pass"
        recordDesyncSkipped(c.diagnostic,c.request)
        return c.UDPConn.Write(b)
    }
    if c.mode.kind != desyncFake || !zapret2.IsQUICInitial(b) {
        return c.UDPConn.Write(b)
    }
    if c.initialFlights >= maxQuicInitialFlights {
        c.plannerErr = errors.New("Zapret2 QUIC Initial retry limit reached")
        recordDesyncSkipped(c.diagnostic,c.request)
        return 0, c.plannerErr
    }
    // Alpine remains the strategy authority. Android only checks whether
    // a planner call is needed and performs the protected socket writes.
    plan, err := socketPlan(c.diagnostic,modeTag(c.mode), "udp", b)
    if err != nil {
        c.plannerErr = err
        return 0, err
    }
    if !plan.Applied {
        recordDesyncSkipped(c.diagnostic,c.request)
        return c.UDPConn.Write(b)
    }
    c.initialFlights++
    if err := c.sendLowTTLDummyQUIC(plan.Fake, plan.Repeats); err != nil {
        // A failed decoy is not a successful strategy; never send
        // this QUIC Initial unmodified as a fallback.
        recordDesyncSkipped(c.diagnostic,c.request)
        c.plannerErr = fmt.Errorf("Zapret2 QUIC decoy failed: %w", err)
        return 0, c.plannerErr
    }
    matched = c.chosen!=nil && plan.Strategy==zapret2.TagPrefix+c.chosen.flow.MethodID
    transformed = true
    return c.UDPConn.Write(b)
}

// Called once after the genuine datagram write has returned. A short or
// failed write cannot be reported as an applied action.
func (c *desyncUDPConn) recordCompletedUDPAction(expected,written int,err error) {
    if err==nil && expected>0 && written==expected {
        recordDesyncApplied(c.diagnostic,c.request)
    } else {
        recordDesyncSkipped(c.diagnostic,c.request)
    }
}

// The caller transmits the genuine QUIC Initial only after every decoy
// write and original TTL restoration succeeded.
func (c *desyncUDPConn) sendLowTTLDummyQUIC(fake []byte, repeats int) error {
    rc, err := c.SyscallConn()
    if err != nil { return err }
    v6 := false
    if a, ok := c.RemoteAddr().(*net.UDPAddr); ok { v6 = a.IP.To4() == nil }
    restore, err := setTTL(rc, v6, c.mode.ttl)
    if err != nil { return err }
    var sendErr error
    for i := 0; i < repeats; i++ {
        n, e := c.UDPConn.Write(fake)
        if e != nil { sendErr = e; break }
        if n != len(fake) { sendErr = errors.New("short QUIC decoy write"); break }
    }
    if err := restore(); err != nil && sendErr == nil { sendErr = err }
    return sendErr
}


// All packet classifiers and decoy constructors are owned by zapret2.
// Retained package-local names here keep the existing bridge test contract
// and platform transport adapters stable during the migration.
func fakeQUICInitial(b []byte) []byte { return zapret2.FakeQUICInitial(b) }
func isQUICInitial(b []byte) bool { return zapret2.IsQUICInitial(b) }
func isTLSClientHelloPrefix(b []byte) bool { return zapret2.IsTLSClientHelloPrefix(b) }
func firstHostRange(b []byte) (int, int, bool) { return zapret2.FirstHostRange(b) }
func httpHostRange(b []byte) (int, int, bool) { return zapret2.HTTPHostRange(b) }
func fakeChunk(b []byte, start, end int) []byte { return zapret2.FakeChunk(b, start, end) }
func sniRange(b []byte) (int, int, bool) { return zapret2.SNIRange(b) }
