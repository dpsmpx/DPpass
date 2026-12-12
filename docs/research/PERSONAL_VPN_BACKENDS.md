# B5: варианты серверного WireGuard

Срез 05.12.2026. Это выбор стенда, не утверждение о совместимости APK.

- [Документация Xray inbound WireGuard](https://xtls.github.io/en/config/inbounds/wireguard.html):
  userspace-вход преобразует TCP/UDP в запросы маршрутизатора Xray;
  каждому peer нужны непересекающиеся allowedIPs. В DPpass уже
  закреплён Xray и wireguard-go (tools/xray/go.mod); сначала проверить
  наличие и семантику входа именно в этой версии, затем защиту сокетов,
  лимиты и освобождение ресурсов. Новых зависимостей пока нет.
- [WireGuard Android](https://github.com/WireGuard/wireguard-android):
  библиотека предлагает kernel и userspace backend; GoBackend использует
  VpnService. Это не доказательство одновременного клиента и сервера.
  Не подключать отдельный VpnService до исследования конфликтов ролей.
- [WireGuard quick start](https://www.wireguard.com/quickstart/):
  публичный ключ и allowed IPs связывают peer с внутренним адресом;
  keepalive не превращает CGNAT в доступный внешний endpoint.
- [Xray upstream issue 7525](https://github.com/XTLS/Xray-core/issues/7525):
  сообщение об утечке ресурсов на неудачном старте inbound; проверить
  на закреплённой версии, не считать сообщение доказанным багом APK.

Предпочтительный кандидат — уже включённый Xray inbound, если стенд
подтвердит изоляцию и жизненный цикл; fallback-кандидат — отдельный
wireguard-go userspace исполнитель после проверки ABI, лицензии,
потребления памяти и конфликтов сетевых ролей. Внешний rendezvous
и relay не выбраны; адреса/оператор/развёртывание требуют отдельного
согласования. Протокол приглашения не подменяет WireGuard handshake.

Проверка закреплённого commit [676eaf66f8f0](https://github.com/XTLS/Xray-core/blob/676eaf66f8f0/proxy/wireguard/server.go) и [конфигуратора](https://github.com/XTLS/Xray-core/blob/676eaf66f8f0/infra/conf/wireguard.go): inbound действительно присутствует; есть AddUser/RemoveUser, а входящий поток определяется по разрешённому адресу. Start создаёт device локально, но при ошибке IpcSet/Up возвращается до передачи владения s.dev; это статически подтверждённый риск освобождения, а не измеренный leak. До стендового подтверждения rollback/изоляции не включать этот inbound в общий процесс DPpass. Отдельно проверить существующие потоки после RemoveUser и не использовать удаление peer как доказательство прекращения всех активных потоков.

D-155: для ключей используются JCA X25519 и стандартные представления
[RFC 7748](https://www.rfc-editor.org/rfc/rfc7748) и
[RFC 8410](https://www.rfc-editor.org/rfc/rfc8410). Доступность
провайдера проверяется на устройстве, отказ не переключает на
собственную криптографию. Хостовый тест не расширяет production policy.
