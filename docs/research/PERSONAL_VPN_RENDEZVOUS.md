# B5 rendezvous и NAT: договор и открытые задачи

D-168–D-171. Источники стандартов:
- RFC 5869: https://www.rfc-editor.org/rfc/rfc5869
- RFC 7748: https://www.rfc-editor.org/rfc/rfc7748
- RFC 8489: https://www.rfc-editor.org/rfc/rfc8489
- RFC 5780: https://www.rfc-editor.org/rfc/rfc5780
- RFC 6598: https://www.rfc-editor.org/rfc/rfc6598

## Границы

Клиент хранит свой ключ и pinned assignment, сервер — только свой
private key и одобренные публичные ключи. Ключи request/response
разделены по контексту и порядку публичных ключей. Broker не
удостоверяет личность. Нельзя считать fingerprint из того же
непроверенного канала независимым подтверждением. Static DH
rendezvous не заменяет WireGuard Noise handshake.

Результат STUN на диагностическом сокете не является endpoint
WireGuard: NAT binding зависит от внутреннего порта, назначения
и сети. Для следующего шага нужен controlled transport, который
получает mapping именно того сокета, с которого пойдёт tunnel.
Xray listener не предоставляет такой публичный API в проверенной
версии. Не рекламировать diagnostic mapped address как рабочий.

## Дальнейший сетевой стенд

1. Выбрать transport для opaque mailbox, аутентифицировать polling
   отдельно от public lookup, задать per-owner limits, TLS и срок
   хранения. Не включать сторонние адреса по умолчанию.
2. Выполнить локальный host exchange через настоящий transport
   с двумя независимыми процессами, подменой ответа, expiry и
   revoke. Затем явная конфигурация endpoint владельцем.
3. Реализовать same-socket observation, прямую попытку с доказанным
   handshake. Не выполнять traversal через чужие сети.
4. Relay: отдельный транспорт сквозных WireGuard ciphertext,
   authentication обеих сторон, bounded queues, quotas,
   no open forwarding. До deployment согласовать оператора,
   размещение, сроки хранения и бюджет.
5. Физическая приёмка: две сети, CGNAT, UDP loss/filtering, Wi-Fi/LTE,
   reconnect с теми же ключами, состояние TCP/UDP потоков.

## D-177: контракт broker exchange (черновой)

Все операции POST, точный path, application/octet-stream,
Authorization: Bearer с заранее выданным capability.
Ответы 200 с телом, 204 без тела, 400 malformed,
403 отказ, 404 неизвестный path. Не передавать credentials
в URI, не журналировать заголовки или тела.

| Path | Тело запроса | Успех |
|---|---|---|
| /v1/submit | request 129 B | 200: ticket 43 B |
| /v1/receive | ticket 43 B | 200: encrypted reply или 204 |
| /v1/cancel | ticket 43 B | 204 |
| /v1/poll | server key 32 B raw | 200: reply handle 43 B + request 129 B или 204 |
| /v1/respond | server key 32 B + reply handle 43 B + encrypted reply 30..2304 B | 204 |

Handles — canonical unpadded base64url ASCII, не авторизация.
Максимум тела запроса 2379 B. HTTP оболочка обязана проверять
размер до allocation, TLS, дедлайн и отсутствие неоднозначных
headers. Повторный receive после успешного получения не
возвращает ответ. Сетевой listener и remote provisioning
пока отсутствуют, /v1/exchange D-174 остаётся отдельным
синхронным контрактом, не подключённым к этому dispatch.

D-178 добавляет клиентский HTTPS binding для пяти путей:
origin задаётся явно, без секретов или query в URI. Серверный
binding проверяется в loopback TLS fixture, не развёрнут.
Синхронный /v1/exchange сохраняется отдельным контрактом;
автоматическая последовательность submit/receive пока отсутствует.

## D-181: локальный запуск брокера (JVM)

Использовать интерактивный терминал, отдельный приватный каталог
и заранее созданный криптографически случайный 32-byte key file.
Ключ и PKCS12 хранить с ограниченным доступом, не в репозитории.
Все административные операции выполняются при остановленном
serve, под единственной lease. Синтаксис:

```text
dppass-cli rendezvous-broker register <dir> <key-file> <server-public-key>
dppass-cli rendezvous-broker issue <dir> <key-file> <server-public-key> <client-public-key>
dppass-cli rendezvous-broker revoke <dir> <key-file> <server-public-key> <client-public-key>
dppass-cli rendezvous-broker remove <dir> <key-file> <server-public-key>
dppass-cli rendezvous-broker serve <dir> <key-file> <tls.p12> <port>
```

TLS password и owner token вводятся без echo. Новый capability
выдаётся явно на терминал один раз; передать его защищённо.
Сертификат должен быть действителен для 127.0.0.1 и доверен
клиентом; проверка TLS не отключается. Только local loopback,
не проксировать наружу. JDK listener не имеет portable hard
read deadline; production server и deployment остаются открыты.

## D-190: локальный контракт data plane

Ретранслятор принимает только opaque datagram и identity handle
уже авторизованного участника. Назначение — другой участник
той же пары, без адреса/порта от клиента. Два независимых
capability не заменяют WireGuard Noise. Нет дешифрования и
анализа содержимого пакета.

Лабораторные пределы: 16 пар, 32 пакета в каждом направлении,
32..2048 B, до 256 операций на роль за 1 s, TTL пакета 5 s,
TTL пары 10 min. При заполнении очередь сохраняет FIFO и
отклоняет новый пакет. Отсоединение любой стороны отзывает
оба handle. Для реального транспорта нужны framing,
отдельная authenticated session, backpressure, TLS,
согласованный operator и physical CGNAT acceptance.

### B5.24: лабораторный framing v1

Один полный body: version u8=1, opcode u8, длина u16 big endian,
затем ровно указанное число байт. Предел 2052 B. SEND=1 (32..2048 B),
RECEIVE=2 и DETACH=3 (пусто); ответы ACCEPTED=16, UNAVAILABLE=17,
DATAGRAM=18 (32..2048 B), MALFORMED=19. Остальные ответы пусты.
UNAVAILABLE не раскрывает причину (пустая очередь, лимит, отзыв и т.д.).
Направление определяется только ранее авторизованным Channel, не body.
Нет remote attach, listener или TLS; будущая оболочка ограничивает
размер до allocation и проверяет сессию до dispatch. Не повторять SEND
автоматически при потерянном ответе: результат мог уже быть принят.

### B5.24: HTTPS binding (лаборатория)

POST /v1/relay/attach с телом 01; ответ 200 ACCEPTED frame либо
403. POST /v1/relay/exchange с frame v1; ответ 200 frame либо
400/403. Оба требуют отдельный Bearer capability, выданный доверенным
локальным администратором. На каждом запросе проверяется live pair и
роль; ключ или адрес назначения не принимаются. TLS origin задаётся
явно; redirects и автоматические повторы запрещены. При потере ответа
результат может быть неизвестен; повторный attach не восстанавливает
сессию. Loopback fixture использует временный сертификат, не меняет
системное доверие. Нет production listener или выдачи credentials по
сети. До публикации нужны hard read deadline, внешние лимиты, оператор,
интеграция реального WireGuard socket и отдельная приёмка CGNAT.

### B5.25: UDP socket adapter (лаборатория)

Один заранее подключённый UDP socket на 127.0.0.1, фиксированный
локальный peer, никакого обучения адреса по первому пакету.
Socket принадлежит адаптеру до close. Upload читает максимум 2049 B
с timeout 50 ms; 32..2048 B передаются одним SEND, остальное drop.
Download выполняет один RECEIVE, DATAGRAM доставляется тому же peer.
Неоднозначный отказ транспорта закрывает socket без повтора; UNAVAILABLE
не доказывает доступность сессии. Владелец отдельно отзывает pair.
Тестовые UDP payload не являются реальными WireGuard handshake/data.
Следующий шаг — controlled WG fixture с настоящими ключами и доказанным
handshake через адаптер, затем отдельный lifecycle и physical binding.

### B5.25: cross-language WireGuard fixture

Linux CI compiles a Go test executable; JVM test launches only the
explicit fixture with a deadline. Generated independent WireGuard keys,
userspace TUN peers, public key/port control pipe, fixed UDP endpoints
through Kotlin relay API. TCP echo, UDP echo, DNS and expected server
peer handshake must all pass, then explicit revoke closes the local
adapter. The fixture uses loopback endpoints and in-process relay API,
not the HTTPS transport; no external destinations, APK runtime or
physical CGNAT claimed. Local ordinary JVM tests skip when the binary
is absent, CI supplies it as a declared Gradle test input.

### B5.25: native WireGuard over HTTPS fixture

Second native fixture path goes through the actual HTTPS client and
local TLS listener (ephemeral keytool certificate, trust scoped to the
fixture, no global changes). Before attach, wrong hostname and default
untrusted CA must fail without accepted requests. TCP/UDP/DNS and the
server peer handshake remain mandatory, then revoke. A request counter
provides evidence that the HTTPS path was exercised. The explicit
createBound factory accepts a platform HTTPS opener without changing
TLS validation; Android network/lifecycle integration remains open.

### B5.25: session lifecycle

One explicit worker owns attach, bounded step and stop. A physical-network
callback can invalidate the session and close its local socket without
waiting for a synchronized HTTPS step. A late reply is discarded; a
request already in flight may have completed remotely. No retries,
implicit reattach or unprotected direct fallback. A graceful stop closes
local resources first and sends one DETACH only on a current generation;
only ACCEPTED confirms retirement. Failed or stale sessions require
local operator revoke or TTL. This owner is not yet attached to Android
VPN Service; payload health remains separate from transport progress.

### B5.25: explicit client runtime preparation

Only the ephemeral WireGuard outbound endpoint becomes 127.0.0.1:port;
verified assignment, pinned server key, client address, DNS and full
routing policy remain unchanged. The loopback endpoint is not a valid
assignment or QR export. Runtime preparation requires exact saved
assignment and a single-use live relay session; existing pair/network
checks also reject stale relay before engine start and health completion.
The platform still must establish a trustworthy fixed native UDP source
port and run the session pump; the normal Xray outbound currently picks
its own source port. This is not an enabled Android relay route.

### B5.25: native source-port admission

Pinned Xray 676eaf66f8f0 proxy/wireguard/client.go calls DialSystem;
transport/internet/system_dialer.go applies the protector before
ListenPacket and returns PacketConnWrapper. The existing native dialer
wrapper now recognizes an explicit PersonalRelayProtector, not a JSON
field. It uses the stock protected UDP dialer with 127.0.0.1 source,
reports the bound port before returning to WG, rejects other destinations
and socket options, and filters receive/send peers. Guard epoch prevents
use after retirement. Native tests exercise the actual Xray client
against a fixed loopback WG peer, not the Kotlin HTTPS relay in this
particular path. JNI callback and Android owner integration are open.

### B5.25: JNI source handoff

Explicit JNI entry receives a trusted owner and fixed relay port.
The callback method is resolved on the initiating JVM thread; the
existing global-ref lifecycle retains the object until native guard
retirement. Callback exceptions refuse the socket; no ordinary start
fallback. Windows explicitly refuses. Kotlin handoff reserves a loopback
socket and connects to the actual bound source synchronously in the
callback, with single ownership transfer to a future pump. No network
I/O in callback. Host JNI CI tests actual UDP source and exception
refusal; Android service wiring and attach/pump ordering are still open.

### B5.25: staged client runtime owner

Attach is performed before engine startup, the loopback destination is
reserved, and the native callback connects it before first WG send.
The caller launches the single IO pump alongside the bounded payload
probe. The pump takes the socket exactly once and does not attach again.
Explicit stop requests one DETACH while the physical generation remains
current; cancellation retires local resources. XrayProxyEngine selects
the separate JNI start only for the explicit protector, never ordinary
fallback. Android service lifecycle and the server counterpart are not
yet wired. No production transport is enabled.

### B5.25: Android developer client candidate

Explicit separate relay connection dialog and one-shot in-process ticket.
HTTPS is opened on the selected validated physical Network, whereas
WireGuard UDP stays on protected loopback. A caller-owned pump and the
existing payload probe must both be ready. Failure retires the local
relay, stops the exact engine where confirmed, and retains the TUN on
failure. No auto fallback or same-token recovery after network change.
A preprovisioned relay and a compatible server remain prerequisites.

### B5.25: Android server candidate

Explicit version-3 protected worker uses one approved peer and exact
loopback listener; compiler and native worker enforce this independently.
Server's separate capability attaches once after worker startup. HTTPS
uses selected physical network, and the UDP adapter connects only to the
worker port. Process owner retires the pump before native stop, preserving
the storage lease on uncertain native cleanup. Stale/failed or stopped
sessions retire locally; operator revoke/TTL handles remote cleanup.
Existing limited destination policy remains unchanged. No public relay
operator deployment or physical acceptance yet.

### B5.25: local relay operator

Build the existing CLI with `./gradlew :cli:installDist`. From a trusted
interactive terminal run `cli/build/install/dppass-cli/bin/dppass-cli relay serve <tls.p12> <port>`.
The PKCS12 password is read without echo. The local commands are
`issue <server-public-key> <client-public-key>`, `revoke <id>`, and `quit`.
The operator sees role capabilities once and must transfer them separately
through a trusted channel. Pair lifetime is ten minutes, with no disk
persistence; exit revokes all pairs. No HTTP administration or keys in URLs.
The listener binds only 127.0.0.1. JDK HttpServer has no portable strict
connection read deadlines: do not expose it directly or via reverse proxy.
This is a local executable test host, not a production remote relay.

### B5.25: deadline-bounded relay TLS listener

The relay CLI now uses a dedicated loopback listener instead of JDK
HttpServer. An eight-slot admission limit and accept-time watchdog
close the underlying TCP socket after ten seconds, covering TLS
handshake, headers, body and response. HTTP/1.1 POST only, strict ASCII
CRLF headers (8 KiB, at most 32 lines), fixed Content-Length and one
request per connection; no transfer/content encoding, Expect, Upgrade
or remote admin. The old rendezvous broker remains unchanged. Tests
exercise this actual listener and the existing HTTPS client using a
scoped trust context, maximum-size datagrams, revoke and stalled peers.
A remote listener still needs explicit operator deployment approval,
load testing, external admission limits and physical acceptance.

### B5.25: actual CLI end-to-end and local baseline

The existing native Go fixture now reports TCP connection plus echo,
UDP echo and DNS elapsed milliseconds. Storage regression runs it also
against the actual CLI TLS listener, provisioned by RelayOperator, with
the fixed-peer client session and PersonalVpnServerRelay. The fixture
still verifies an authenticated WG handshake and payload, not just
transport readiness. CLI_RELAY_BASELINE reports median and maximum of
eight complete two-way datagram exchanges at four payload sizes. These
are loopback measurements including four HTTPS transactions per sample,
not network RTT, application bandwidth or physical CGNAT evidence. Logs
contain synthetic timings and counts only. No timing gates beyond the
existing bounded fixture deadlines. Android device acceptance remains open.

### B5.25: duplex operation and baseline comparison

SEND_RECEIVE (4) carries one bounded outbound datagram. Under the
relay monitor it performs the existing SEND and RECEIVE, charging
both operations as before. ACCEPTED/UNAVAILABLE indicate no incoming
packet; ACCEPTED_DATAGRAM (20) and DROPPED_DATAGRAM (21) independently
report the upload result and one incoming datagram. An unavailable
upload never discards an independently queued incoming packet. The
maximum frame stays 2052 bytes; legacy commands remain available.
New HTTPS sessions explicitly use the new operation when a local
packet exists, RECEIVE otherwise. A malformed or ambiguous reply
retires the session; no replay or downgrade. The actual CLI fixture
compares the old four-request and new three-request round-trip at
each size, without claiming physical network throughput. No batching
of multiple datagrams or persistent TLS yet.

### B5.25: explicit bounded TLS reuse (CLI laboratory)

The dedicated loopback listener accepts X-DPpass-Relay-Reuse: 1
with exact HTTP framing; ordinary clients retain one request per
connection. Every reused request must present the same capability
and is reauthenticated. Successful replies may request keep-alive;
errors and the 32nd request close. Absolute accept-time deadline
remains unchanged, so a connection closed without an explicit final
response is ambiguous and the CLI transport retires, without replay.
The CLI-only persistent transport verifies hostname and certificate,
uses fixed loopback, and opens a new connection only before the next
operation following a confirmed close. Tests report handshake counts
and timing for the same three-request duplex baseline. Android network
binding and cancellable persistent transport integration are still open.

### B5.25: persistent transport latency regression experiment

CI 822b363 was green, but persistent medians were 163.968, 164.094,
164.034 and 164.022 ms at 64/512/1420/2048 bytes. The fixed delay
suggests TCP delayed ACK/Nagle, not TLS handshake cost. Enable
TCP_NODELAY at each endpoint and write the bounded HTTP header and
body together. The old split-write/Nagle path remains an explicit
benchmark control, not a CLI option. Run both in the same CI job
and report median, max and new handshake counts. Also run the native
WireGuard fixture over persistent CLI transport with unchanged
handshake and payload assertions. No numeric speedup claimed before
CI evidence. Android continues its proven HTTPS path.

### B5.25: shared persistent TLS and Android candidate

The optimized CLI implementation moves to connection. Android uses
Network.getAllByName and Network.socketFactory on the exact selected
physical network; no default resolver or socket fallback. Normal TLS
trust and endpoint identification are retained. The transport closes
the owned raw socket on retirement and uses an 8-second operation
watchdog; a resolver that blocks may return late, but cannot open a
socket after retirement. Proactive rotation after six seconds only
occurs before a new operation at a confirmed boundary; no replay of
ambiguous operations. Both experimental Android roles expose an
unchecked persistent TLS option; ordinary relay HTTPS remains default.
The shared parser uses bounded reads without Java 9 readNBytes on
Android. Actual CLI end-to-end tests now exercise the shared transport.
No physical device or public deployment claim.

### B5.25: bounded multi-datagram exchange

Persistent transport uses /v1/relay/batch with BATCH (5) and
BATCH_RESULT (22). Up to four datagrams of 32–2048 bytes per direction;
request count and u16 lengths, response outbound count, accepted bitmask,
incoming count and u16 lengths. Maximum full frame is 8207 bytes.
Strict decoding precedes queue changes. The existing per-packet rate
and FIFO bounds are charged independently; an empty poll costs one
operation. Legacy /exchange retains its 2052-byte limit. UDP batching
uses 10 ms first wait and up to three 1 ms drains. Partial acceptance
never triggers retry; step status is aggregate rather than a packet
counter. Existing Android opt-in persistent mode and CLI native test
exercise the same path. No physical bandwidth or latency claim yet.

### B5.25: adaptive polling and exact packet counters

951669d native fixture passed: persistent batching 125/44/44 ms
(TCP/UDP/DNS) vs HTTPS duplex 836/326/238 ms. TLS handshakes 2 vs 42.
Previous forwarded metric counted aggregate successful directions,
not individual packets. Step now exposes confirmed sent/delivered
and rejected/invalid counts. Adaptive receive pacing is 1 ms after
full local or inbound batch, 10 ms active, 20 ms after four empty
steps, 40 ms after twelve. Drain wait remains 1 ms; no remote
queue or rate-limit changes. CLI four-datagram bursts compare equal
workloads over persistent duplex and batch with actual UDP delivery,
request counts and median/max elapsed time, not external throughput.

### B5.26: explicit DIRECT-first AUTO candidate

The existing experimental relay client dialog offers an unchecked
DIRECT-first option. The selected pair, relay origin, one-shot role
credential and transport selection travel only in the existing
process ticket. DIRECT is attempted with the existing TUN. Fallback
requires the exact failed health probe, an eligible failure code,
confirmed STOPPED state of its captured engine, unchanged assignment,
physical network, TUN spec and Connecting snapshot. Uncertain old
engine cleanup is retained for explicit Stop; no second core is
started. The local authorization is consumed or retired once within
60 seconds from the attempt; this is not the remote pair TTL.
DIRECT success retires fallback; no relay retry or implicit broker
credential substitution. Multi-generation recovery with newly issued
capabilities, automatic provisioning and device validation remain open.

### B5.26: explicit role-scoped recovery credentials

Existing issue is unchanged. Local operator issue-recoverable
creates the same bounded ten-minute pair plus distinct recovery
secrets for each role. POST /v1/relay/renew accepts only the version
byte and a recovery credential (never a session credential); returns
43 canonical capability bytes over TLS and closes the connection.
No role, destination or pair ID is remotely selectable. Rotation
invalidates the old channel and token, clears both packet queues,
retains the opposite role and the current operation-rate window.
Three renewals per role, minimum five-second interval; no extension
of pair TTL. Ambiguous issuance consumes its slot; caller must never
blindly retry. Existing detach/revoke destroys both grants. Shared
HTTPS renewal client uses injected physical-network opener; Android
lifecycle integration is the next stage. CLI remains loopback only.

### B5.26: Android client recovery on the same TUN

Optional separate recovery secret travels only in the existing
process ticket, not storage or Intent; UI clears password fields.
The original direct preparation pins the pair generation. A
connected relay losing its selected network stops the exact engine,
requires STOPPED, retires local relay owner and joins pump, and
retains the original TUN. Recovery window admits a validated stable
physical network (maximum three per run); setUnderlyingNetworks,
wait five seconds for renewal cooldown, verify assignment generation
and Connecting snapshot, issue once over selected-network HTTPS,
attach a fresh capability and check actual payload. Lost issuance
or stale network is terminal, no blind replay. This is client-side
recovery only; server-side Android recovery and return to DIRECT
remain subsequent stages. No physical network acceptance claim.

### B5.26: Android server recovery under one exclusive lease

Server optional distinct recovery secret is process-only. Immutable
relay admission prevents cancellation from changing the ingress mode.
On network loss after READY, invalidate adapter, close persistent
transport, join pump and confirm native stop before transitioning
the same owner to STARTING. The original verified artifact, protected
plan, approved roster and storage lease are retained. The stable
physical network window compares Android Network identity (not wrapper
identity); refresh role capability over bound HTTPS once after five
seconds, recheck roster and currentness and start isolated worker.
Three recovery attempts per run; no retry on ambiguous issuance or
live-network worker failure. Reset traffic counters on worker
replacement, never imply that the old native session survives.
LAN mode unchanged. No public deployment or device acceptance claim.

### B5.27: explicit longer pair lifetime

Local issue and issue-recoverable accept an optional canonical
integer duration in minutes (10–480; default 10). Expiry is fixed
at creation and enforced on every operation. An unclaimed role
capability has an independent 10-minute attach window, including
after renewal. Attached roles are not retired by that window;
renewal never extends the pair or resets rate limits. Local list
reports label, remaining seconds, role admission and renewal counts,
not keys, secrets or addresses. Tests advance a synthetic clock to
the exact expiry boundary; this is not an eight-hour physical soak.
DIRECT return remains gated: relay-only native worker binds only
loopback; a dual-ingress single-peer contract and network-bound
handoff fixture are needed before enabling automatic DIRECT return.

### B5.28: exact-address dual ingress foundation

Version 4 requires an explicit RFC1918 LAN listener and exactly one
approved peer; native validation independently enforces it. Compile
to one WireGuard inbound on the selected address, with the original
key, peer slot and exact protected egress policy. The local server
relay connects from that same owned address to that exact worker
port, no learned peer or wildcard. Public client adapter stays
loopback-only. The Android caller must still verify ownership of the
selected Wi-Fi interface and retire its pump on network loss. Native
fixture uses 127.0.0.2 only in test executable and a fixed UDP bridge;
DIRECT, bridge and DIRECT again use one client device and one live
server worker, checking actual payload and cumulative counters.
No claim of concurrent independent WG sessions or WAN validation.
Android dual-ingress wiring, automatic return and physical tests
remain open.

### B5.28: Android explicit dual-mode admission

Native v4 listener propagation fixed after Go CI showed that
validation accepted a LAN address but compiled loopback. Existing
v1–v3 behavior stays unchanged. Android owner accepts LAN+relay
only with explicit dualIngress, rejects broker coexistence, and
pins the exact observed Wi-Fi address. Worker uses v4, local
server relay uses the same owned address and port; HTTPS and
persistent transport remain supported. The single-peer compiler
and exclusive lease remain authoritative. Recovery retains the
same address and mode; mobile-only or changed LAN address cannot
silently widen or downgrade ingress. Status exposes mode only.
New CI and physical tests pending; automatic client return to
DIRECT remains separate.

### B5.29: opt-in client return to DIRECT

A separate return option requires a valid distinct recovery secret.
One trial per explicit run after 120 seconds of an active relay
session or after observed network loss and selection of a stable
replacement. This is break-before-make, not seamless multipath.
Stop exact engine, retain TUN, retire pump and close transport;
prepare DIRECT from unchanged saved assignment and generation.
A real session-bound payload probe must succeed before publishing
DIRECT. Only eligible probe failure with confirmed stop permits
fresh role issuance; no old token or ambiguous-operation retry.
After DIRECT success, subsequent network loss may restore relay
under the original bounded network window. No repeated route
oscillation. Android notifications distinguish route. This is
not a non-disruptive reachability measurement; physical acceptance
and public relay deployment remain open.
