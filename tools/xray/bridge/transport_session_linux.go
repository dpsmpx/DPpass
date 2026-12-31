//go:build linux

package bridge

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"google.golang.org/protobuf/encoding/protowire"
)

// Xray 26.11.9 caches gRPC and SplitHTTP clients beyond core.Close.
// Background dials can have a fresh context on both versions. Carry the
// owner with the stream settings, not the current protector or server IP.
// Only the in-memory SenderConfig crosses this protobuf boundary. This
// private field is never accepted from JSON or sent on the network.
const transportOwnerField = 51001

const managedXHTTP = "dppass-xhttp"

var activeTransport atomic.Pointer[transportSession]

type transportSession struct {
	id       uint64
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	dials    sync.WaitGroup
	leases   map[*transportLease]struct{}
	closeErr error
}

func tagTransportSocket(stream *internet.StreamConfig, id uint64) error {
	if stream.GetEffectiveProtocol() == xhttpNetwork {
		useStreamDialer(stream, managedXHTTP)
	}
	if stream.SocketSettings == nil {
		stream.SocketSettings = &internet.SocketConfig{}
	}
	opt := stream.SocketSettings.ProtoReflect()
	if id == 0 || opt.Descriptor().Fields().ByNumber(transportOwnerField) != nil || len(opt.GetUnknown()) != 0 {
		return errors.New("transport socket owner field conflict")
	}
	field := protowire.AppendTag(nil, transportOwnerField, protowire.Fixed64Type)
	opt.SetUnknown(protowire.AppendFixed64(field, id))
	return nil
}

func activateTransportSession(id uint64) {
	ctx, cancel := context.WithCancel(context.Background())
	activeTransport.Store(&transportSession{id: id, ctx: ctx, cancel: cancel, leases: make(map[*transportLease]struct{})})
}

func transportOwnerID(opt *internet.SocketConfig) uint64 {
	if opt == nil {
		return 0
	}
	raw := opt.ProtoReflect().GetUnknown()
	field, kind, n := protowire.ConsumeTag(raw)
	if field != transportOwnerField || kind != protowire.Fixed64Type || n < 0 || len(raw) != n+8 {
		return 0
	}
	id, _ := protowire.ConsumeFixed64(raw[n:])
	return id
}

// Проверка под блокировкой не даёт добавить работу после начала Wait,
// даже если вызов успел прочитать указатель на прежнего владельца.
func beginTransportDial(opt *internet.SocketConfig) (*transportSession, error) {
	id := transportOwnerID(opt)
	owner := activeTransport.Load()
	if id == 0 || owner == nil || owner.id != id {
		return nil, net.ErrClosed
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner != activeTransport.Load() {
		return nil, net.ErrClosed
	}
	owner.dials.Add(1)
	return owner, nil
}

// gRPC и XHTTP обращаются к кэшу до открытия сокета. Проверяем
// владельца и при повторном использовании уже открытого канала.
func guardStreamDial(dial streamDial) streamDial {
	return func(ctx context.Context, dest xnet.Destination, settings *internet.MemoryStreamConfig) (stat.Connection, error) {
		if settings == nil {
			return nil, net.ErrClosed
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		owner, err := beginTransportDial(settings.SocketSettings)
		if err != nil {
			return nil, err
		}
		defer owner.dials.Done()
		stream, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(owner.ctx, cancel)
		defer stop()
		conn, err := dial(stream, dest, settings)
		if err != nil {
			cancel()
			return nil, err
		}
		// В Xray 26.11.9 и 26.12.22 OpenStream снимает ожидание как
		// после GotConn, так и при ошибке первого запроса. Во втором
		// случае Dial возвращает поток без обоих адресов и без ошибки.
		// Не отдаём его протоколу после отказа защиты или сбоя TLS.
		if settings.ProtocolName == managedXHTTP && conn.LocalAddr() == nil && conn.RemoteAddr() == nil {
			cancel()
			_ = conn.Close()
			return nil, errors.New("мост: XHTTP не установил соединение")
		}
		// Контекст открытого потока gRPC нужен до вызова Close.
		lease := &transportLease{Conn: conn, owner: owner, cancel: cancel}
		if stream.Err() != nil || !lease.register() {
			_ = lease.Close()
			return nil, net.ErrClosed
		}
		return lease, nil
	}
}

// The outer wrapper leaves direct traffic, other transports and the
// existing protection and passive TCP measurements on their usual path.
type transportDialer struct{ internet.SystemDialer }

func (d transportDialer) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, opt *internet.SocketConfig) (net.Conn, error) {
	if opt == nil || len(opt.ProtoReflect().GetUnknown()) == 0 {
		return d.SystemDialer.Dial(ctx, src, dest, opt)
	}
	owner, err := beginTransportDial(opt)
	if err != nil {
		return nil, err
	}
	defer owner.dials.Done()
	dial, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(owner.ctx, cancel)
	defer stop()
	conn, err := d.SystemDialer.Dial(dial, src, dest, opt)
	if err != nil {
		return nil, err
	}
	return owner.admit(conn)
}

// Одна запись на логический поток (с отменой) или физический сокет.
// Несколько потоков могут использовать одно соединение XHTTP.
type transportLease struct {
	net.Conn
	owner  *transportSession
	cancel context.CancelFunc
	once   sync.Once
	err    error
}

func (l *transportLease) register() bool {
	s := l.owner
	s.mu.Lock()
	defer s.mu.Unlock()
	if s != activeTransport.Load() {
		return false
	}
	s.leases[l] = struct{}{}
	return true
}

func (l *transportLease) Close() error {
	l.once.Do(func() {
		if l.cancel != nil {
			l.cancel()
		}
		l.err = l.Conn.Close()
		s := l.owner
		s.mu.Lock()
		delete(s.leases, l)
		if s != activeTransport.Load() && l.err != nil && !errors.Is(l.err, net.ErrClosed) {
			s.closeErr = errors.Join(s.closeErr, l.err)
		}
		s.mu.Unlock()
	})
	return l.err
}

type transportTCP struct {
	*net.TCPConn
	lease *transportLease
}

func (c *transportTCP) Close() error { return c.lease.Close() }

type transportUDP struct {
	*net.UDPConn
	lease *transportLease
}

func (c *transportUDP) Close() error { return c.lease.Close() }

func (s *transportSession) admit(conn net.Conn) (net.Conn, error) {
	lease := &transportLease{owner: s, Conn: conn}
	var owned net.Conn
	switch c := conn.(type) {
	case *net.TCPConn:
		owned = &transportTCP{c, lease}
	case *xnet.PacketConnWrapper:
		// Hysteria 2 и XHTTP через HTTP/3 извлекают PacketConn из обёртки.
		// У Hysteria 2 учитываем сам сокет, сохраняя тип потока InterConn.
		if udp, ok := c.PacketConn.(*net.UDPConn); ok {
			owned = &xnet.PacketConnWrapper{PacketConn: &transportUDP{udp, lease}, Dest: c.Dest}
		}
	}
	if owned == nil || !lease.register() {
		_ = lease.Close()
		return nil, net.ErrClosed
	}
	return owned, nil
}

// Вызывается под bridge.mu. Нельзя ждать ввода-вывода под блокировкой
// реестра. Сначала закрываем сокеты, чтобы разблокировать и те запросы
// XHTTP, которые HTTP-клиент отвязал от контекста подключения.
func retireTransportSession() error {
	s := activeTransport.Swap(nil)
	if s == nil {
		return nil
	}
	s.mu.Lock()
	s.cancel()
	var sockets, streams []*transportLease
	for lease := range s.leases {
		if lease.cancel == nil {
			sockets = append(sockets, lease)
		} else {
			streams = append(streams, lease)
		}
	}
	s.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		for _, lease := range sockets {
			_ = lease.Close()
		}
		for _, lease := range streams {
			_ = lease.Close()
		}
		s.dials.Wait()
		s.mu.Lock()
		done <- s.closeErr
		s.mu.Unlock()
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(2 * time.Second):
		return errors.New("завершение работы транспорта не подтверждено")
	}
}
