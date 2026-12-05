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
