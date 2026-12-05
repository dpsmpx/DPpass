# Движки, импорт и UDP

Срез B1 на ветке импорта после Android 0.9.0. Строка «подключено»
означает путь в коде. Результаты CI и устройства фиксируются отдельно.

| Протокол | Путь подключения в DPpass | Импорт в исходном срезе |
|---|---|---|
| VLESS, REALITY, XTLS Vision | Xray, поддерживаемые комбинации транспорта и TLS | URI, документ DPpass |
| Trojan | Xray | URI, документ DPpass |
| Shadowsocks 2022 | Xray, три метода BLAKE3 | SIP002 URI, документ DPpass |
| Hysteria 2 | Xray, либо клиент Hysteria 2 upstream с системным TLS и IP-адресом endpoint | URI и документ DPpass. Выбор upstream явный |
| SOCKS5 | Xray, сопряжённый шлюз в локальной сети | Сопряжение, документ DPpass |
| VMess AEAD с TLS | Xray | URI, Xray/sing-box JSON, Clash/Mihomo |
| Классические AEAD Shadowsocks | Xray, AES-GCM и ChaCha20-Poly1305 | SIP002 URI, Xray/sing-box JSON, Clash/Mihomo |
| TUIC, AnyTLS, NaiveProxy | B1 | B1 |
| WireGuard | Xray с userspace WireGuard, ограничение на один peer | WireGuard CONF, Xray JSON, sing-box endpoint, Clash/Mihomo YAML/JSON (подмножества) |
| AmneziaWG, OpenVPN | B1 | AmneziaWG CONF и OpenVPN OVPN в B1 |
| HTTPS CONNECT с проверяемым TLS и аутентификацией | Xray, TCP | `https-proxy` URI, Xray/sing-box JSON, Clash/Mihomo |
| Внешний SOCKS5 | Xray, TCP и UDP ASSOCIATE | `socks5` URI, Xray/sing-box JSON, Clash/Mihomo |
| HTTP CONNECT | Xray, открытый TCP | `http-proxy` URI, Xray/sing-box JSON, Clash/Mihomo |
| SOCKS4/4a | B1 | B1 |

HTTPS-подписка загружается конвейером `subscriptions`; базовый набор
тел — документ DPpass, список ссылок и Base64 списка. Remnawave может
передавать стандартные URI и метаданные подписки. В Xray/V2Ray JSON, sing-box JSON и Clash/Mihomo YAML импортируется
подмножество отдельных исходящих профилей, описанное в плане B1.
Файлы форматов преобразуются в IR. Правила поставщика, внешние загрузки
и любые команды не активируются при чтении.

| Движок | Статус интеграции | Вопросы перед поставкой |
|---|---|---|
| Xray-core | Встроен, Linux/Windows и Android | UDP по профилям и изоляция при смене сети |
| Mihomo | Импорт подмножества YAML/JSON, отдельный запуск — кандидат | GPLv3 в теге v1.19.34. Требуется решение о поставке и проверка TUN, DNS, UDP и изоляции сокетов Android |
| V2Fly | Клиент VMess AEAD/TLS проверен отдельным процессом на Linux. Требуется интеграция с DPpass | IPC данных и сокетов, Android и Windows, жизненный цикл, размер пакетов |
| sing-box | Импорт подмножества JSON, запуск — отдельный кандидат | D-20 ограничивает libbox в одном процессе. Для отдельной поставки нужны решение и аудит |
| Hysteria 2 upstream | Встроен как исходящий TCP/UDP-транспорт D-134, с общей маршрутизацией Xray | TUN и смена сети на Android, TCP half-close, проверка UDP приложений |
| wireguard-go и AmneziaWG | Кандидаты на отдельные туннели | Проверить MTU, маршруты, DNS, roaming и версии расширений |
| OpenVPN | Кандидат на отдельный туннель | Выбрать реализацию и условия распространения, определить подмножество OVPN |

Проверка двустороннего UDP выполняется с контролируемым UDP echo и
приложениями, включая DNS и QUIC/HTTP3. Отдельные строки нужны для
IPv4/IPv6, локального VPN и подключения к серверу. TCP-транспорт
между ядром и сервером может передавать UDP приложения. QUIC-соединение
с сервером само по себе не подтверждает передачу UDP приложения.
SOCKS4 и обычный HTTP CONNECT поддерживают TCP. Для SOCKS5 результат
зависит от UDP-ассоциации и возможностей удалённого сервера. Для каждой
строки фиксируются версия ядра и APK, условия, полезный ответ, отказ
и восстановление. При разрыве проверяются маршруты и отсутствие утечек.

Лицензии независимых ядер проверяются по исходникам закреплённых ревизий.
Для Mihomo v1.19.34 и sing-box действует ограничение D-20 на встраивание
в один процесс. wireguard-go и AmneziaWG-go остаются кандидатами на
отдельные адаптеры после проверки графа зависимостей.

## Проверки на Linux

| Путь | Наблюдение |
|---|---|
| Xray 26.11.9 → wireguard-go | TCP и UDP по IPv4 и IPv6. Разрешение имени через настроенный `remoteDNS` идёт внутри туннеля. Отказ защиты внешнего сокета закрывает путь, перезапуск восстанавливает обмен. |
| Xray 26.11.9 → Shadowsocks | UDP-ответы с классическими AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 и SS-2022 AES-256-GCM. |
| Xray 26.11.9 → внешние SOCKS5 и HTTP CONNECT | SOCKS5 передаёт TCP и UDP, HTTP CONNECT передаёт TCP. Оба режима проверены с аутентификацией и без неё. При неверном пароле и при запросе UDP через HTTP CONNECT ответа нет. |
| Xray 26.11.9 → Hysteria 2 v2.14.0 upstream | TCP и UDP, включая датаграммы до 1200 байт, с Salamander и без него. Самоподписанный сертификат принимался при явном доверии на стенде. Без доверия TLS отклонял соединение. |
| Мост DPpass → клиент Hysteria 2 core/v2.12.2 → сервер core/v2.12.2 | TCP и UDP по IPv4 и IPv6, датаграммы 32–2048 байт, общий учёт трафика, отказ недоверенного TLS и защиты сокета, повторное подключение после остановки. |
| Мост DPpass → клиент Hysteria 2 core/v2.12.2 → самостоятельный сервер v2.14.0 | TCP и UDP по IPv4, включая датаграммы до 2048 байт. Повторный запуск восстанавливает обмен. Без доверия TLS и при отказе защиты сокета ответа нет. |
| Linux TUN → мост DPpass → Hysteria 2 core/v2.12.2 | В изолированной сети ядра Linux протоколы TCP, UDP, DNS по UDP и HTTP/3 прошли по IPv4 и IPv6. При отказе защиты QUIC-сокета полезные ответы отсутствовали и счётчики оставались нулевыми. Повторный запуск восстановил обмен. |
| Xray 26.11.9 → V2Fly v5.53.0 и sing-box v1.14.7 | TCP и UDP через VMess AEAD с проверенным TLS. Сертификат без доверия отклонён. |
| Отдельный клиент V2Fly v5.53.0 → сервер V2Fly v5.53.0 | TCP и UDP через VMess AEAD/TLS. До `connect` клиент передавал дескриптор через `SCM_RIGHTS`, владелец сверял PID и UID через `SO_PEERCRED`. После подтверждения проходили оба протокола. При отказе защиты и при недоверенном сертификате обмен прекращался. |
| Xray 26.11.9 → Xray 26.11.9 | UDP/443 через VLESS Vision с явным `vision_udp443`. Обычный Vision блокирует UDP/443. |

Совместная компоновка V2Fly v5.53.0 с Xray 26.11.9 завершилась
паникой регистрации `common/log/log.proto` при запуске. Для V2Fly
оценивается отдельный процесс с собственной таблицей protobuf.
Минимальный стендовый клиент VMess AEAD/TLS для Android ARM64 занял
12,75 МиБ в ELF без символов отладки и 4,42 МиБ в ZIP.
Проверка запуска процесса на Android и размера полного APK остаётся
отдельной задачей.
Интеграция V2Fly и sing-box как клиентов остаётся в B1. Стендовые
результаты дополняет отдельная приёмка Android TUN, DNS, смены сети,
платформенной защиты VPN и реальных подписок.

Версии стенда доступны в выпусках upstream. [Hysteria 2 v2.14.0](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.14.0),
[V2Fly v5.53.0](https://github.com/v2fly/v2ray-core/releases/tag/v5.53.0),
[sing-box v1.14.7](https://github.com/SagerNet/sing-box/releases/tag/v1.14.7),
[Xray 26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9).
