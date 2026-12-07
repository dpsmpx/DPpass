# DPpass 1.0 — расширение возможностей

План по запросу автора 5 декабря 2026 года. Все пять направлений входят
в целевой объём 1.0.0. Это план работ, а не подтверждение реализации.
Статусы этапов 1–7 и физическая приёмка A8 не изменяются.
Подробные технические решения принимаются до кода по процессу проекта.
Android — первый целевой клиент; пригодные общие модули используются
также на Linux и Windows. Совместимость с ОС и режимами публикуется явно.

## B1 — подписки, форматы и протоколы

- [ ] Инвентаризировать действующие парсеры, IR, компиляторы и матрицу
      транспорта. Отделить формат подписки, протокол, транспорт, TLS и
      серверную возможность. Определить измеримый перечень популярных
      вариантов и версий; не обещать совместимость с неизвестными форматами.
- [ ] Принимать URI, base64, Xray/V2Ray JSON, sing-box JSON, Clash/Mihomo
      YAML, WireGuard CONF, OpenVPN OVPN и HTTPS-подписки популярных панелей
      (включая Remnawave). Предпросмотр, частичный импорт с объяснением
      неподдержанных записей, дедупликация, безопасная активация.
- [ ] Матрица протоколов: VLESS/REALITY/XTLS, VMess, Trojan, Shadowsocks
      и SS-2022, Hysteria 2, WireGuard, AmneziaWG, OpenVPN, TUIC, AnyTLS,
      NaiveProxy, SOCKS4/5 и HTTP(S) proxy. Приоритет — распространённые
      варианты и реальные подписки автора; поддержка только после тестов.
- [ ] Подключать несколько бэкендов за `BackendCompiler` и `ProxyEngine`.
      Профиль проверяется вместе с маршрутизацией, DNS и режимом туннеля.
      Xray остаётся совместимым с существующими подписками. Кандидаты по
      очереди: Mihomo, V2Fly, Hysteria 2, WireGuard/AmneziaWG, OpenVPN.
      Для sing-box оценить отдельную поставку по D-20 и D-130. Закрепить
      версии и ABI, проверить происхождение, транзитивные лицензии,
      размер APK, время старта и расход памяти каждого кандидата.
- [ ] Поддержать сквозной UDP приложений через TUN и туннель до сервера.
      В матрице указать отдельно транспорт до сервера, передачу UDP
      приложений, DNS, IPv4/IPv6 и доступные режимы. SOCKS5 требует
      `UDP ASSOCIATE` на обеих сторонах. SOCKS4 и обычный HTTP CONNECT
      дают TCP. UDP через DNS, QUIC/HTTP3 и UDP echo проверять раздельно.
      Диагностика различает отсутствие возможности, отсутствие ответов
      и отказ запуска. При отказе трафик соблюдает выбранную политику,
      включая запрет прямого выхода. Явный локальный QUIC → TCP остаётся
      отдельной политикой и отражается в проверках.
- [ ] Внешние конфигурации — данные, не исполняемые команды: неизвестные
      поля и навязанная маршрутизация не активируются молча; запрет
      внешних скриптов, небезопасного TLS и сетевых загрузок при разборе.
      Действующая конфигурация сохраняется при неудаче обновления.
- [ ] Критерий: положительные и отрицательные синтетические fixtures
      каждого принятого формата, тесты реальных бэкендов на контролируемых
      серверах, обновление подписок и fail-closed IPv4/IPv6/DNS;
      таблица частичной/полной/отсутствующей поддержки в интерфейсе.

### SOCKS4/4a — регрессионная приёмка на хосте (D-195)

D-194: 4/7 PASS; два JVM workflow упали из-за старого ожидания
отказа от SOCKS4a, Android APK — из-за HTTP 429 Maven Central
для ZXing 3.5.4 после четырёх попыток. Старый тест согласован
с новой матрицей, отказ неизвестной версии остаётся проверяемым.
Добавлены mixed JSON/Base64, сохранение путей и неприменение
маршрутов провайдера; в Go проверяются оба wire-режима, отказ
домена в SOCKS4, UDP и IPv6 до защищённого dial. CI ожидается.
Зависимости и правила безопасности не изменены. Это host regression,
не физическая приёмка TUN.

### SOCKS4/4a — импорт sing-box (D-194)

Подмножество SOCKS outbound с version "4"/"4a", числовым IP,
необязательным username (user ID), network отсутствует или tcp,
udp_over_tcp отсутствует или false. Пароль, UDP, resolver и dial
overrides не импортируются. Разбор использует существующий URI и
сохраняет идентичность профиля. Xray JSON и Clash/Mihomo для этих
двух вариантов не заявлены. Источник: https://sing-box.sagernet.org/configuration/outbound/socks/.
D-193: CI 7/7 PASS (9e55233). D-194: CI ожидается, физическая приёмка открыта.

### SOCKS4/4a — профиль и компилятор (D-193)

Формат 11, URI и общий каталог Android/Desktop, числовой адрес
прокси, user ID без пароля, явные TCP и открытый транспорт.
Компилятор использует D-192, без альтернативного service route.
Миграция 10 → 11 тождественная. CI D-192 cefe99d 7/7 PASS;
новый CI ожидается. Внешние диалекты и физическая приёмка открыты.

### SOCKS4/4a — интеграция моста (D-192)

Подключён отдельный исходящий адаптер dppass:socks4 к обычному
Xray dispatcher и защищённому dialer. Только числовой адрес прокси,
TCP CONNECT, IPv4 назначения или явный SOCKS4a DNS. Отказ UDP/IPv6
до dial, учёт полезной нагрузки, отмена и закрытие потоков поколения.
Новый CI ожидается. D-191 подтверждён CI 7/7 PASS (2d5e960).
IR и пользовательская активация ещё не подключены.

### SOCKS4/4a — сетевой клиент (D-191)

Первый этап: реализован wire CONNECT по уже открытому сокету,
IPv4 и явный SOCKS4a с удалённым DNS, проверка user ID и назначения,
ограничение времени handshake, отказ без прямого fallback.
Синтетический сервер на loopback проверяет обмен TCP, точные
байты запроса, дробный ответ, отказ и отмену. Новый CI ожидается.
IR, защищённый dialer и пользовательская активация ещё не подключены;
матрица доступности остаётся неизменной.
Предыдущий импорт ebec7f4 — CI 7/7 PASS.

### URI внутри смешанных JSON-массивов (B1)

Строковые элементы верхнего массива передаются действующему парсеру URI
с путями links[i], единым бюджетом записей и сохранением идентичности.
Многострочные элементы, произвольный текст и неподдержанные схемы
отклоняются; ссылки Happ routing в таком массиве не применяют политику.
Добавлены plain/Base64, частичный импорт, дубли и лимиты. CI ожидается.

### CI: Maven Central и независимые проверки

384de8e: 5/7 PASS, Storage regression и Zapret2 AUTO остановились на
HTTP 429 загрузки com.google.zxing:core:3.5.4 после четырёх попыток.
В обоих job восстановлен один и тот же общий ключ Gradle. Для CLI
и Android candidate выделены отдельные ключи по workflow и версиям
сборки; исходные репозитории и версии не изменены. Нативные проверки
DIRECT/handoff и тест отчёта выполняются независимо от отказа JVM;
отчёт по-прежнему требует все доказательства и не маскирует FAIL.
Это уменьшает повторное использование неполного кэша, но не гарантирует
устранение внешнего HTTP 429. d961873: 7/7 PASS, в этом запуске 429 не повторился.

### SIP008 внутри смешанных JSON-массивов (B1)

Документы SIP008 v1 в одном массиве с Xray/sing-box и Clash/Mihomo
используют общий бюджет записей, исходные пути `documents[i].servers[j]`
и отдельную проверку повторных UUID в каждом документе. Неверные версии,
не-массивы и пустые документы пропускаются с путём; неизвестные поля,
плагины и чужие правила не активируются. Добавлены регрессии plain/Base64,
частичного импорта и ограничения записей. 384de8e: проверки подписок и
Desktop PASS; общий CI 5/7 из-за внешнего HTTP 429 (см. выше).

### Массивы смешанных JSON-диалектов (B1)

Общий импорт JSON-массивов принимает отдельные Clash/Mihomo proxies
и вложенные документы с proxies, outbounds и endpoints наряду
с одиночными Xray/sing-box записями. Диалект выбирается по структуре,
не повторным разбором после ошибки; неоднозначные поля отклоняются.
Пути documents[i].proxies[j] и proxies[i] сохраняются, все документы
делят один бюджет записей. Правила внешних документов не применяются.
Ручной импорт учитывает endpoints при отличении от Happ routing.
Новые регрессии ожидают CI; предыдущий SIP008 b9fd508 — 7/7 PASS.

### Shadowsocks SIP008 и старые URI (B1)

SIP008 v1 JSON (включая Base64), частичный импорт по servers[i],
UUID проверяется на формат и повтор, идентичность профиля остаётся
по существующему URI-контракту. Плагины, неизвестные поля сервера и
неподдержанные шифры не активируются. Дополнительные поля корня
(включая usage) не применяются и отмечаются предупреждением.
Старый ss://base64(method:password@host:port) также распознаётся,
включая IPv6 и пароль с разделителями; параметры плагина запрещены.
Матрица Android/Desktop дополнена SIP008. Источник формата:
https://shadowsocks.org/doc/sip008.html. Добавлены тесты; CI ожидается.
Предыдущая проверка URI: 24326c0, CI 7/7 PASS.

### Проверка применимости параметров URI (B1)

Общий ShareLinkParser отклоняет известные, но неприменимые непустые
параметры транспорта (host/path/serviceName/mode) и безопасности
(pbk/sid/spx/alpn/sni/fp), вместо их молчаливого удаления. Пустые
неиспользуемые поля и нейтральные заглушки path=/, mode=auto остаются
допустимы. Флаги insecure/allowInsecure принимают только явные 0/false;
1/true по-прежнему дают INSECURE_TLS_REJECTED, остальные значения
отклоняются. Диагностика называет ключи, не значения. Добавлены
положительные и отрицательные JVM-регрессии; CI ожидается.
Формат IR и подключение существующих профилей не изменены.

### Первый пакет импорта B1

Импорт самостоятельных исходящих JSON-профилей Xray и sing-box (в том
числе из base64) использует существующий ShareLinkParser и IR. Поддержка
частичная: Xray VLESS/Trojan/SS-2022, sing-box VLESS/Trojan/SS-2022/Hysteria2,
базовые TCP/TLS, WebSocket и gRPC, Hysteria2 с TLS и Salamander.
REALITY (VLESS с Vision) в обоих JSON-диалектах, XHTTP Xray и HTTPUpgrade
также переводятся в существующий IR. JSON-массивы профилей и документов
поддержаны с общим бюджетом записей. Сложные цепочки, невыразимые
параметры, селекторы и неподдержанные протоколы отклоняются с путём записи. Остальные
разделы чужого документа не применяются, о чём выдаётся предупреждение.
Новые бэкенды не добавлены. Тесты положительных и отрицательных
сценариев добавлены; критерии B1 остаются открытыми.

### Матрица импорта B1 (текущий пакет)

| Протокол | URI | Xray JSON | sing-box JSON | Clash/Mihomo YAML/JSON |
|---|---|---|---|---|
| VLESS TLS/REALITY, Vision | частично | частично | частично | частично |
| Trojan | частично | частично | частично | частично |
| Shadowsocks AEAD и Shadowsocks-2022 | частично | частично | частично | частично |
| Hysteria2 | частично | частично | частично | частично |
| VMess AEAD с TLS | частично | частично | частично | частично |
| HTTPS CONNECT | `https-proxy` | частично | частично | частично |
| WireGuard (также CONF) | нет | частично | endpoint, частично | частично |
| Legacy VMess, потоковые шифры SS, OpenVPN, AmneziaWG, TUIC, AnyTLS, NaiveProxy | нет | нет | нет | нет |
| Внешний SOCKS5 | `socks5` | частично | частично | частично |
| HTTP CONNECT | `http-proxy` | частично | частично | частично |
| SOCKS4/4a | частично | нет | частично | нет |

Clash/Mihomo: блоковые и flow-записи proxies, Base64 YAML, JSON proxies,
VLESS TCP/TLS/REALITY/Vision, Trojan TCP/WS/gRPC, SS-2022 и базовый
Hysteria2 TLS/Salamander. Xray Hysteria2: version=2, auth и finalmask
через действующий парсер. YAML не исполняется и не загружает providers.
Ссылки на форматы: https://wiki.metacubex.one/en/config/proxies/tls/ и
https://wiki.metacubex.one/en/config/proxies/hysteria2/.
Не всякий вариант указанного протокола принимается; реальные сетевые
испытания и проверка размера APK не подтверждены. Следующий пакет —
новые протоколы и решение о совместимых бэкендах.

### Пользовательский путь импорта

Импорт из файла, буфера и QR на Android и Desktop использует тот же
PayloadDecoder, что сетевые подписки: одиночные JSON-профили, массивы,
JSON/YAML Clash и base64. Предпросмотр считает разобранные записи и
пропуски по исходным путям, показывает замечания даже при отсутствии
пропущенных серверов. Подмножество WireGuard CONF импортируется в профиль. AmneziaWG CONF и
OpenVPN OVPN распознаются с явным сообщением о недоступности.
D-16 и D-20 остаются в силе до отдельных решений.

Входные байты подписок (включая Base64) проверяются как строгий UTF-8.
Повреждённые percent-encoded поля и фрагменты URI отклоняются без
замены байтов; BOM перед списком ссылок внутри Base64 допускается.
Регрессии: `StrictUtf8ImportTest`.

### VMess AEAD (D-127)

IR, миграция формата 4, компиляция Xray, URI/Base64 JSON, Xray/sing-box
JSON и Clash/Mihomo. Только AEAD + TLS. Обмен TCP/UDP проверен с
V2Fly и sing-box на Linux. Android-приёмка остаётся открытой.

### HTTPS CONNECT (D-128)

Формат 5, HTTPS-прокси с аутентификацией через Xray HTTP outbound;
специальный URI https-proxy, Xray/sing-box JSON, Clash/Mihomo. TCP only;
не смешивается с локальными SOCKS-входами D-55. UDP и QUIC не поддержаны.
Проверка реального туннеля и fail-closed ещё не завершена.

### WireGuard client (D-129)

CONF (в том числе base64), Xray JSON, формат 6, userspace Xray. Один peer
с полными маршрутами настроенных IP-семейств. Ключи и DNS внутри
туннеля сохраняются; команды wg-quick, многопиринговые и split-tunnel
конфигурации отклоняются. Импорт sing-box endpoint и Clash/Mihomo (один peer, полные маршруты)
также использует этот IR. Для Clash явно требуются UDP и MTU;
AmneziaWG, URI, reserved, цепочки и многопиринговые профили не принимаются.
Источники: https://sing-box.sagernet.org/configuration/endpoint/wireguard/ и
https://wiki.metacubex.one/en/config/proxies/wg/.
Регрессии: `WireGuardExternalImportTest`. Хостовые результаты WireGuard и оставшиеся проверки
доступны в [матрице B1](BACKEND_SUPPORT.md).

### Отдельный клиент Hysteria 2 (D-134)

Формат 9 и URI `dppass_backend=upstream` выбирают клиент Hysteria 2
core/v2.12.2 с TCP и UDP. Профилю нужен числовой IP endpoint и
проверяемый TLS. Xray выполняет TUN, DNS и маршрутизацию. Хостовый тест
проверяет IPv4, IPv6, защиту сокета, проверку сертификата, счётчики и
повторный запуск. Android, Windows и размер APK проверяются отдельно.

### Матрица совместимости в приложении

Android и Desktop отображают общий каталог реализации, диалектов
импорта и возможностей UDP без сетевых запросов. Это не результат
испытания конкретного сервера; платформенные критерии B1 остаются
открытыми.

### Внешние SOCKS5 и HTTP CONNECT (D-137)

Ссылки `socks5://` и `http-proxy://`, документ формата 10, исходящие
профили Xray/sing-box и Clash/Mihomo. На Linux проверены TCP и UDP
через SOCKS5, TCP через HTTP CONNECT и отказы аутентификации. При
попытке передать UDP через HTTP CONNECT ответа нет.

## B2 — перенос подписок и восстановление после переустановки

B2: явное возобновление автообновления после успешного ручного применения
восстановленной URL-подписки. Общий сервис не сохраняет ненулевой интервал
для непроверенного ручного источника; отказ ручной загрузки сохраняет
ограничение, успех не включает расписание сам. Android/Desktop помечают
офлайн-снимок и объясняют условие. Добавлены регрессии source-only,
append-only, full restore, перезапуска, отказа, успеха и расписания.
Предыдущий 1b42f7a: 7/7 PASS. Новый CI ожидается.

B2: выбор прежних регистраций отдельно для каждой подписки при импорте.
Android/Desktop: список имён и порядковых номеров, без адресов и значений
ID, все флажки изначально выключены. Общий сервис проверяет выбранное
подмножество перед записью при restore/merge/full restore; остальные
ID не восстанавливаются, автообновление остаётся выключенным. Архив v1
и ранее явное согласие на все записи совместимы. Добавлены JVM-регрессии
выбора, отказа, полного восстановления и merge. Новый CI ожидается.
Предыдущий d961873: 7/7 PASS.

Первый блок B2: локальный переносимый архив v1 (решение и границы
в [PORTABLE_SUBSCRIPTION_ARCHIVE.md](PORTABLE_SUBSCRIPTION_ARCHIVE.md)).
Реализованы аутентифицированное шифрование, строгий preview,
снимок источников и текущей принятой конфигурации, отдельный
режим согласия на прежний случайный x-hwid, атомарное восстановление
источников только в пустую книгу с выключенным автообновлением.
Первый блок — CI 47527929420 PASS. Следующий блок добавляет
офлайн-активацию снимка только в пустом хранилище через журнал
транзакций, отдельную маркировку источника и append-only merge
без замены существующих подписок. Android SAF UI и подтверждения
реализованы; CI 47529604332/47529604344 PASS. Добавлен Desktop UI
с тем же форматом архива, без перезаписи файлов и без запущенного
сеанса. Desktop CI 47530380463 PASS. Добавлены независимый UTF-8
криптовектор, файловая имитация переустановки с новым ключом и
условным лимитом одного устройства через реальный HTTPS fetcher,
а также синтетический Android Instrumentation без сети. Новые тесты
ожидают CI. Физическая приёмка и проверка поставщика остаются открытыми;
не блокируют начало B3.
B1 V2Fly не блокирует B2: автор не располагает тестовой подпиской;
Android-кандидат собран (47526452126), физическая приёмка отложена.

- [ ] Проверить источник и жизненный цикл текущего идентификатора
      подписки и согласия на x-hwid (D-33), ограничения Remnawave и
      других поставщиков, поведение при переустановке на том же Android.
- [ ] Версионированный локальный зашифрованный архив по явному действию:
      адреса подписок, разрешённые параметры запроса, принятые профили,
      выбранный сервер, согласие и прежний клиентский идентификатор,
      если это разрешено поставщиком. Опционально настройки и модели.
      Не экспортировать аппаратные ключи Keystore, системные ID,
      диагностические журналы или секреты в открытом виде.
- [ ] Независимое от установленного Keystore шифрование архива с
      аутентификацией и ключом, производным от пароля пользователя;
      выбор стандартной библиотеки и KDF отдельным решением.
      Импорт проверяет версию, целостность, пределы, дубликаты и конфликты
      до записи, создаёт новые локальные ключи и не отправляет запрос
      поставщику без подтверждения.
- [ ] Разделить восстановление прежней регистрации на том же устройстве
      и перенос на другое. Не клонировать HWID для обхода лимитов;
      при несовместимости — штатная перепривязка или поддержка поставщика.
      Принятие старого ID сервером не гарантируется.
- [ ] Критерий: экспорт, удаление приложения, новая установка, импорт,
      успешное обновление подписки без новой регистрации там, где это
      поддержано; проверка числа устройств у поставщика. Неверный пароль,
      повреждённый архив и отмена не меняют действующие данные.

## B3 — адаптивный фаервол и профили подключения

B3.16: отдельное временное согласие на обнаружение неизвестных
сервисов (30 минут, RAM, до 64 записей, 5 наблюдений на предложение
в одном контексте). Только явное имя локального прокси или проверенный
владелец TUN, без DNS-hint, IP, URL и содержимого; граница sampler
инвалидирует старые потоки при смене согласия. Принятие создаёт
точную CUSTOM-группу OFF/KEEP_BASE_POLICY с именем пользователя;
отклонение и остановка локальны. Редактирование/сброс выключают
обнаружение, новый запуск требует согласия. Нет автоактивации,
автоклассификации категории или выбора сервера. B3.15 db3c574 —
7/7 PASS. Новый CI ожидается.

B3.15: Android/Desktop показывают локальные агрегаты подтверждённых
групп отдельно по сети и исполнителю. После 10 наблюдений в одной
области предлагается попробовать BALANCED для существующей стандартной
группы OFF (не CUSTOM/UNKNOWN/BLOCK). Это предложение по частоте,
не измерение ускорения. Явное принятие повторно проверяет ревизию,
согласие и свежесть, сохраняет только стратегию; отклонение временное
в RAM. Без новых селекторов, сетевых запросов и автоактивации.
Новые неизвестные группы пока не выводятся из агрегатов. B3.14
25102e1 — 7/7 PASS. Новый CI ожидается.

B3.14: локальный предпросмотр классификации сохранённой ревизии
на Android/Desktop, ввод гипотетического domain/IP/app/port/protocol,
точные совпавшие правила и группы, причина BLOCK/AMBIGUOUS/CLASSIFIED/
NO_RELIABLE_MATCH, выбранная стратегия и достоверность. Без DNS,
сетевых проб, записи наблюдений или изменения живого фаервола.
B3.13 92b7b33 — 7/7 PASS. Новый CI ожидается.

B3.13: индивидуальная стратегия точного домена или одного приложения
через отдельную CUSTOM-группу с приоритетом 100 (включая OFF).
Перенос сохраняет ID и условия, не изменяет доступ, запрещён для BLOCK,
широких suffix/IP/port-only и составных идентификаторов. Любой явный
BLOCK сохраняет превосходство; пересечение равных приоритетов
остаётся AMBIGUOUS/OFF. Android/Desktop: явное подтверждение и
CAS, сброс наблюдений. Не закрепляет конкретный VPN-сервер и не
создаёт новый runtime-путь. B3.12 f70401d — 6/7 PASS, Storage
regression снова HTTP 429 Maven Central (ZXing 3.5.4, CLI).
Новый CI ожидается.

B3.12: явный перенос выбранного правила между существующими группами
с одинаковой политикой доступа, но возможной сменой стратегии и
приоритета. ID правила сохраняется. Исключение правила — удаление
только выбранного селектора, не исключение из чужих совпадающих
правил. Android/Desktop: выбор, подтверждение, CAS и сброс наблюдений.
UNKNOWN, дубли условий и устаревшие ревизии отклоняются. B3.11 CI
996a6f3: 6/7 PASS, Storage regression заблокирован Maven Central
HTTP 429 при компиляции CLI; итоговая синтетическая приёмка FAIL
из-за неполных результатов. Новый CI ожидается; проверки не ослаблены.

B3.11: разделение группы (выбранный селектор в новую пользовательскую
группу) и объединение пользовательской группы с совместимой группой
в Android/Desktop. Правила сохраняют ID, доступ, стратегию и приоритет;
конфликтующие политики и дубли условий не объединяются, UNKNOWN
исключён. CAS сохраняет одну ревизию, сбрасывает обучение; пользователь
подтверждает возможное изменение классификации пересечений. Живой
фаервол применяется штатным явным действием, без нового сетевого пути.
Регрессии включены в Desktop CI. D-195 dd09db7 — 7/7 PASS.
Новый пакет ожидает CI и физическую проверку интерфейсов.

Первый блок: чистый контракт ServicePolicy поверх существующих Conditions
и RouteEvaluator, типы групп, явные правила и стратегии, приоритет,
ограничение срока наблюдения, классификация с provenance метаданных,
детерминированный запрет выше приоритета, неопределённость без запрета.
Только вычисление решения; не подключено к живому ядру, не является
работающим фаерволом. См. [SERVICE_ADAPTATION.md](SERVICE_ADAPTATION.md).
Тесты первого блока PASS (47532221192); Android CI остановлен HTTP 429 Maven Central.
Второй блок: строгий codec, сохранённые ревизии профилей, CAS,
явное согласие и ограниченные RAM-агрегаты подтверждённых групп.
B3.2 CI 47533525191/47533525178 PASS. B3.3: opt-in сбор свежих
метаданных Analyzer в существующих опросах Android/Desktop, ограничение
работы и привязка к поколению сети, EWMA первого байта, чистые формулы
ранжирования D-44 по стратегии. CI B3.3 остановлен отсутствующим
импортом EngineConnections; исправлен в B3.4. Добавлены приоритетная
очередь с aging, резервируемый бюджет, одноразовые scoped билеты,
отдельная книга подтверждённых исходов и ограниченная рекомендация.
B3.4 CI остановлен ограничением Kotlin generated copy visibility;
исправлено в B3.5. Добавлен общий редактор профилей, Android/Desktop UI,
согласие и сброс обучения, явные правила и стратегии. Запрет помечен
как намерение, не действует. B3.5 CI 6/6 PASS. B3.6 добавляет
ограниченный нативный admission для новых потоков обычного Xray,
строгий lowering/JNI и CAS ревизии сессии. Новый CI ожидается.
B3.6 CI 6/6 PASS. B3.7: реестр активных потоков, отзыв доступа,
отмена/interrupt, защита от гонки admission/update, ограничения
переполнения и loopback SOCKS-тест. Новый CI ожидается. UI пока не
применяет правила; старт с политикой и статус исполнения ещё нужны. Реальный исполнитель
проб и переключение также не подключены.
B3.8: начальный снимок обычного Xray до core.Start, JNI, запрет
неявного fallback и подтверждённая сессионная ревизия. JVM и JNI
регрессии добавлены; CI ожидается. Общий ServiceFirewallController
связывает сохранённую ревизию с конкретной сессией, поддерживает
явное обновление и отличает ожидающие изменения от применённых.
Обычный DPpassCore.connect использует отдельный сохраняемый opt-in
(codec v2, миграция v1 выключена), ставит снимок до запуска и
публикует подтверждение после проверки здоровья. Android/Desktop UI
содержит отдельный opt-in, явное применение сохранённой ревизии без
перезапуска, число правил и фактическую область. При включении в
ранее запущенной сессии без привязки требуется новое подключение.
Исключённые режимы не охвачены. B3.8 CI 1/6: Kotlin -Werror (избыточная проверка типа в Orchestrator);
Go и Windows jobs PASS. Проверка типа исправлена. Повторный CI e2b9c6c:
2/6 PASS, 4 отказа компиляции UI nullable ServiceFirewallApplied;
Go/Windows jobs PASS. Исправлены оба диалога, повторный CI ожидается.
Физическая приёмка остаётся. B3.9: исполнитель билетов с проверкой
текущей сессии, согласия, явного назначения и ограничений до I/O;
ограниченный нативный HTTPS HEAD-транспорт обычного локального
Xray (TLS, 16 KiB stream, 10 s, подтверждение proxy outbound), JNI
и сессионный адаптер реализованы. Пока только подтверждённый успех;
отказы не считаются результатом сервера. TUN/ROOT/relay/V2Fly
не охвачены. Android/Desktop: ручная проба из адаптивных профилей,
выбор точного домена, одноразовое подтверждение и результат HTTPS
(время и байты) либо причина отсутствия подтверждения. Смена сети,
сессии, согласия или сброс опыта инвалидирует выбор. Автоматический
запуск пока отсутствует. B3.10: отдельное сравнение успешных HTTPS
замеров между ручными переключениями серверов, только в одинаковой
наблюдаемой области сети, версии ядра, ревизии и точном назначении.
Медиана/диапазон/число отсчётов, совет LOW_LATENCY при 5+ замерах
у каждого и значимом преимуществе, UI Android/Desktop. Без
автопереключения и без вывода о надёжности/скорости по HEAD.
B3.9 (ee17193) и первое B3.10 (e367b26) CI 6/6 PASS.
B3.10: отдельный сохраняемый opt-in альтернативных проб (codec v3,
v1/v2 мигрируют off), до четырёх допустимых lazy TCP outbound в том
же обычном локальном Xray, без изменения основных routing/DNS/inbounds.
При выборе конкретного сервера и назначения выполняется изолированная
HTTPS-проба только после штатного proxy route и live admission,
с общим бюджетом, токеном и без смены подключения. JNI, UI и регрессии
добавлены. При отказе необязательной компиляции/валидации используется
обычный план, без отключения фаервола. Не выполняется фоновое измерение
и автоматическая смена маршрутов. CI 0392e30: 1/6 workflow PASS,
нативные Linux/Windows jobs PASS, пять workflow остановлены общей
ошибкой nullable JSON tag в XrayCompiler; исправлено JsonString.
Следующий B3.10 пакет: одноразовая серия всех подготовленных
кандидатов, общий бюджет, прогресс, остановка после текущей пробы,
результат по каждому серверу в Android/Desktop; до 5 * 16 KiB TLS и
5 * 10 s I/O. Нет фоновых повторов, смены сервера или маршрута.
CI 8495415: 6/6 PASS. B3.10: временное применение рекомендации
LOW_LATENCY для точного доменного TLS TCP/443 в обычном локальном
Xray; подтверждение пользователя, lease до 5 мин и не дольше evidence,
post-sniff base routing, DIRECT/BLOCK приоритетны. Снятие при смене
сети/ревизии, вручную или expiry. Существующие потоки не мигрируют,
основной сервер не меняется. UI, JNI, общий учёт трафика кандидатов,
loopback и lifecycle регрессии. Автоматическое применение/продление
и TUN не реализованы. Новый пакет ожидает CI и физическую приёмку.
B2 CI 47531297869/47531297898 PASS, физическая приёмка
остаётся отдельным условием релиза.

- [ ] Единая модель: пользовательский профиль, группа сервисов, правила
      приложений/домена/IP/протокола/порта, политика допуска, приоритет,
      стратегия адаптации, доверие классификации и срок наблюдения.
      Типы по умолчанию: игры, видео/стриминг, чаты/звонки, серверы,
      загрузки, браузинг, обновления, пользовательские, неизвестные.
- [ ] Опциональное локальное обучение после явного согласия: наблюдения
      доступных метаданных соединений и результатов, агрегирование
      привычных сервисов, предложения новых групп и уточнений.
      Не читать содержимое, не выполнять TLS MITM, не записывать полные
      URL, запросы, переписку или ключи; без передачи в облако.
      Ограничить срок, объём хранения и вычислительный бюджет.
- [ ] Классификация с явной неопределённостью: UID/приложение там, где
      Android разрешает, DNS/видимый домен, IP/порт, наблюдаемые свойства
      потока. Общий CDN, шифрованный DNS, ECH и недоступный UID не дают
      достоверной идентичности сервиса. Не блокировать весь общий IP по
      одному домену; не превращать предложение модели в запрет.
- [ ] Интерфейс групп: включить адаптацию, отключить адаптацию с сохранением
      доступа, явно заблокировать подключения, закрепить сервис, исключить
      его из группы, объединить/разделить, изменить приоритет, сбросить
      обучение. Основной переключатель группы с явным действием
      «Блокировать» реализует запрос автора об обрыве подключений.
      Новые предложения не меняют доступ без принятия политики.
- [ ] Детерминированная политика конфликтов, явный запрет выше разрешения
      и приоритета, безопасные неизвестные направления по умолчанию,
      объяснение решения. Применение атомарной ревизии без перезапуска
      приложения; блокировка новых и закрытие существующих совпавших
      потоков в поддержанных режимах. Ограничения ROOT/VpnService
      показывать явно, не заявлять общий фаервол при неполном охвате.
- [ ] Адаптация отдельно по сервису, группе, сети и исполнителю; общая
      базовая модель как fallback, без смешивания неподтверждённых
      исходов. Игры/звонки — задержка и джиттер, видео — устойчивость
      передачи, серверы — доступность и предсказуемость.
      Ограничить частоту проб, расход трафика и смену стратегии.
- [ ] Приоритетные группы: очереди проб/адаптации и подключения,
      при подтверждённой поддержке — локальное планирование трафика
      с ограничением голодания и справедливостью. Не обещать приоритет
      у провайдера, внешнего сервера или гарантированную полосу.
- [ ] Критерий: регрессии правил и конфликтов, запрет/разблокировка
      активных соединений, изоляция профилей, отмена обучения, смена
      сети, стресс и измерения p95 задержки, CPU/RAM/батареи; физическая
      проверка разных приложений и отказов, без утечки мимо политики.

## B4 — прозрачная раздача VPN через Wi-Fi

B4.4: закрытый Android foreground-сервис экспериментальной сессии,
доступный только debug-сборке; release-компонент выключен. Без новой
системной привилегии, внешнего Intent API, автозапуска или восстановления.
Передача фабрики — одноразовый process-only ticket с ограниченным сроком;
сначала foreground-уведомление, затем worker. Разрушение сервиса
отменяет ещё не привязанную фабрику либо останавливает точное поколение,
не сбрасывая незавершённую очистку. JVM-тесты покрывают ticket, lease и
отказ до запуска. Это инфраструктура стенда, не готовая раздача:
нет UI-вызова и независимого production-поставщика доказательств
владения AP/offload/изоляции. Требуются проверка совместимости
с основным исполнителем и физическая приёмка, включая foreground lifecycle.


B4.3: экран отображает процессное владение и фактическую фазу
(IDLE/STARTING/READY/STOPPING/CLEANUP_PENDING), режим выхода и
явную остановку/повтор очистки точного поколения. Команды идут через
существующий сериализованный worker; STARTING публикуется до фабрики,
STOPPING до очистки, READY только после постановки health timer.
Диагностика и экспорт требуют Idle обоих владельцев и прежнего поколения;
старый отчёт не оживает после завершённой сессии. Сохранённая запись
ROOT сама по себе не даёт права на очистку. Запуск и автоматическое
восстановление не включены: независимое подтверждение AP/offload/изоляции
и физическая приёмка остаются обязательными. Добавлены JVM-регрессии.


B4.2: существующая диагностика выделена в отдельный экран из раздела
«Раздача». Видны пределы и состояние допуска (запуск заблокирован),
явное подтверждение ROOT, разрешения Wi-Fi, отмена, копирование и
сохранение ограниченного отчёта. Проверка только при Idle; смена ревизии
туннеля и уход с экрана инвалидируют отчёт. Общий процессный слот не
допускает наложения ROOT-команд между экземплярами экрана. Отчёт
исторический, не является подтверждением offload, числа клиентов или
активации. D-51 не меняется. JVM-регрессии добавлены; CI и физическая
проверка открыты.

Первый блок B4: существующий стенд D-120 дополнен отдельным
[полевым журналом](HOTSPOT_FIELD_ACCEPTANCE.md). Офлайн-шаблон и строгая
сводка разделяют четыре контекста VPN/локальный × Wi-Fi/MOBILE,
отказы, пропуски и наблюдения отсутствия утечек/очистки. Синтетические
fixtures проверяют схему и агрегирование. Режим не включён, CI и
физическая приёмка остаются открытыми.

- [ ] Продолжить действующее направление D-120. Получатель подключается
      к обычной системной точке доступа и получает интернет через
      выбранный VPN-выход DPpass без приложения, прокси, IP и порта.
      Существующие SOCKS/relay режимы сохранить как отдельный выбор.
- [ ] Проверить возможности Android/OEM с ROOT и без ROOT; штатный
      VpnService сам по себе не подтверждает захват пересылаемого
      трафика. Read-only допуск, подтверждение интерфейса хотспота,
      offload, IPv4/IPv6, DNS, состояние туннеля, право на маршрутизацию.
      Если безопасный путь не подтверждён, режим недоступен.
- [ ] Явное включение, изоляция трафика телефона и клиентов, отсутствие
      неожиданного прямого выхода, остановка пересылки при отказе VPN;
      точная очистка собственных правил без изменения чужих.
      Не открывать неаутентифицированный сетевой прокси.
- [ ] Экран состояния: сеть, число клиентов при доступности данных,
      фактический режим, ограничения, ошибки, отдельный переключатель.
      Отдельно решить, какие правила B3 применяются к клиентам.
- [ ] Критерий: реальный телефон-раздатчик и клиент без DPpass/прокси,
      внешний IP VPN, TCP/UDP/DNS/IPv6, Wi-Fi и мобильный uplink,
      смена сети, обрыв VPN, перезагрузка, offload, остановка и очистка.
      До измерений не заявлять поддержку конкретных прошивок.

## B5 — персональный VPN-сервер на смартфоне

B5.35: CI f456324 — 7/7 PASS, Storage regression publishes the
synthetic host acceptance artifact (run 47674291224). Added a strict
local operator field journal for two Android candidates and relay
distribution identities, LAN/WAN direct, WAN/CGNAT/symmetric-NAT/UDP-filtered
relay, recovery timing, QR/admission, isolation and lifecycle/soak.
All observations default to not_tested; no raw endpoints or credentials,
no automatic device or network actions. ALL_REPORTED_PASS is not a
release decision. Device resource workflow covers the new regressions;
CI 47681544398 PASS; physical acceptance remains open. See the deployment checklist.

B5.34 (synthetic host acceptance): 80f8d12 CI 6/7 PASS,
Android candidate running at development start. Existing native
and TLS test results are assembled into one allowlisted JSON
report inside Storage regression, with no extra workflow.
Required evidence covers encrypted role bundles, QR roundtrip,
pair isolation, probe, native WireGuard payload, HTTPS and
persistent relay, recovery, lifetime, TLS deadline, batching,
DIRECT/local-bridge/DIRECT, exact listener and egress policy.
Missing, skipped, duplicate or failed checks fail acceptance.
Report includes measured host UDP and TCP/UDP/DNS request times;
different fixtures are not a fair speed ratio. No raw logs or
credentials in artifact. Release readiness remains false:
physical Android, WAN/CGNAT, camera and soak are unverified.
New CI pending.

B5.33 (non-consuming relay preflight): e343a7a CI 6/7 PASS,
Storage recovery blocked resolving Gradle Kotlin DSL plugin 6.7.6
before tests. New authenticated nonce-bound probe gives own
attachment and peer attachment flags, separate one-second role
pacing, no attach/renew/queue consumption. Expired and revoked
tokens refused, recovery grants not accepted. Android both role
dialogs and CLI explicit one-shot checks; physical-bound HTTPS
and normal certificate validation. Reports elapsed HTTPS request,
not WG RTT/handshake or VPN payload. Tests cover API and real TLS.
New CI pending; full remote/device acceptance remains open.

B5.32 (encrypted bundle QR): f79b1f9 CI 7/7 PASS.
Reserve client/server envelope namespace before generic Android
import. Existing camera, image, clipboard and share route to
the correct role screen, load local confirmed pairing/roster,
request password and retain existing explicit start confirmation.
No automatic activation or pair replacement. Offline CLI relay
qr writes a new PNG only for a structurally valid encrypted
envelope up to 2048 characters, using existing pinned ZXing.
Oversize uses text import. Host QR round-trip and namespace
tests added. New CI pending; physical camera acceptance open.

B5.31 (role-separated server bundle): ea899bf CI 4/7 PASS,
three failures in client bundle test compilation (Outcome has no
isFailure member in this module). All nine checks now use
Outcome.Failure type checks. Distinct encrypted server envelope
and password; CLI issue-bundle emits two role-specific packages
and revokes on failure. Android server import only prefills an
explicit dialog; exact server key, single approved client/slot
rechecked under exclusive worker lease; port and DNS pinned.
Dual LAN requires local address equal to assignment endpoint;
egress allowlist remains locally selected. No automatic start,
registry mutation, private key transfer or new dependencies.
New CI pending; QR camera import and WAN acceptance open.

B5.31 (encrypted client transfer): da00b4c CI 7/7 PASS.
Versioned client-only encrypted text bundle uses existing authenticated
portable cipher (AES-256-GCM, PBKDF2-HMAC-SHA256 600k). Strict size,
schema, exact client key and independently confirmed server fingerprint.
CLI issue-bundle creates recoverable pair, encrypts only client tokens
and assignment; revoke on failed seal. Server tokens separate.
Android developer import decrypts off UI thread, compares exact existing
assignment, fills explicit connection dialog only; no auto-connect,
private key export or persistence. QR camera import and server bundle
remain open. New CI pending.

B5.30 (remote relay host candidate): 4311762 CI 6/7 PASS,
Subscription fetch blocked by Maven 429. Explicit owned IPv4
listener option with interactive confirmation; loopback default
unchanged. No wildcard, hostname resolution or remote admin.
Bound active TLS connections per source (4) and globally (8),
no retained address history. CLI help, tests and deployment
checklist added. TLS hostname verification remains mandatory.
No deployment performed; real remote/CGNAT acceptance and
production abuse protection remain open. New CI pending.
See [deployment checklist](../research/PERSONAL_VPN_RELAY_DEPLOYMENT.md).

B5.29 (bounded client return to DIRECT): 9409a43 CI 7/7 PASS
after retry of Maven 429 jobs. New explicit return checkbox
requires recovery secret; one break-before-make trial per
run after 120 seconds connected through relay or a stable
replacement physical network. Preserve TUN, exact pairing
generation and assignment, stop old engine and join relay pump
before new DIRECT engine, require real payload. Failed permitted
probe with confirmed stop may obtain one fresh relay capability.
No blind retry, parallel engines, repeated oscillation or
fallback on auth/config failure. Current route in notification.
If returned DIRECT later loses network, bounded recovery can
resume relay, not another DIRECT trial. UI/test/docs updated.
New CI pending; actual Android handoff and WAN acceptance open.

B5.28 (Android dual ingress): 5fbc9a7 six workflows passed;
Go job inside Zapret2 AUTO failed TestDualIngressContract and
TestDualIngressRoaming because v4 validation did not propagate
the exact LAN listener into Xray JSON. Corrected the version gate.
Explicit Android dual checkbox requires LAN and relay enabled,
no broker, verified Wi-Fi address and one approved peer.
Single worker, same-address local relay adapter, normal HTTPS
or persistent transport, same protected egress and owner lease.
Recovery preserves the originally confirmed LAN address; changed
address requires new explicit start. UI shows dual mode, no
secret in state. New CI pending; actual client automatic return
and physical acceptance remain open.

B5.28 (dual-ingress single-worker foundation): 0310be9 CI 6/7 PASS,
Android candidate running at development start. New explicit v4
protected contract requires one approved peer and exact RFC1918
LAN address. Same one WG listener/key/slot and original protected
egress allowlist; never two duplicate WG instances or wildcard.
Server-only local-to-self fixed UDP adapter verifies local address
ownership; ordinary client remains loopback-only. Native fixture
exercises DIRECT -> fixed UDP handoff -> DIRECT with the same
WireGuard device and live worker counters. This fixture simulates
the local relay handoff, not WAN/TLS. Android UI/owner admission
and actual automatic route changes remain next; new CI pending.

B5.27 (bounded long sessions): 6cd0cbf CI 6/7 PASS, Android
candidate still running at development start. Local operator can
explicitly choose 10–480 minutes of pair lifetime; default 10 minutes
unchanged. Unused initial or renewed role tokens must attach within
10 minutes, attached role persists until fixed pair expiry, revoke
or rotation. No remote extension, same queues, rate and renewal
limits. Local list shows remaining time and role admission without
keys or secrets. Tests use virtual clock, including expiry and
role recovery beyond the old lifetime. New CI pending.
Return to DIRECT requires a separately approved dual-ingress server
contract; current relay-only worker has no direct listener, so
re-probing it as if DIRECT were available would be misleading.

B5.26 (Android server relay recovery): d12ea77 CI 7/7 PASS.
Server optional separate recovery credential, immutable relay admission,
confirmed native stop and local pump retirement before new physical
network selection and one renewal. Same foreground owner, exclusive
storage lease, artifact, roster and protected egress plan retained;
three recoveries, stable network window, five-second cooldown.
Worker-local counters reset on each generation. LAN and no-recovery
relay remain terminal on network loss. Server dialog scrollable and
secret fields cleared. Owner lifecycle regression added. New CI
pending; device acceptance and return to DIRECT remain open.

B5.26 (Android client relay recovery): 7444348 CI 7/7 PASS.
Optional distinct recovery credential in process-only client ticket.
After a previously connected relay loses its physical network,
confirmed engine stop and local pump retirement precede waiting
for a stable network and selecting it as TUN underlying network.
Pair generation pinned across the run, five-second issuance
cooldown, at most three reattachments, one renewal request per
attempt and fresh one-shot attach; same TUN and normal TLS trust.
No retry on ambiguous issuance, live-network worker failure,
changed pairing or uncertain cleanup. Server Android recovery,
DIRECT re-evaluation and physical acceptance remain open.
New CI pending.

B5.26 (recoverable relay authorization): d6f417d CI 7/7 PASS.
Operator can explicitly issue recoverable pairs with separate
per-role recovery secrets. Dedicated HTTPS renewal returns a fresh
one-shot role capability, atomically retires the previous channel,
clears both queues, preserves the other role, rate window and original
10-minute pair TTL. Maximum three renewals per role, five-second
cooldown; revoke/detach/expiry destroy recovery grants. No remote
pair creation. Shared physical-bound HTTPS client and real CLI TLS
regression added. Android automatic recovery integration remains open.
New CI pending.

B5.26 (explicit AUTO candidate): 66f3a11 CI 7/7 PASS; packet
burst benchmark 40 vs 16 requests, 101.9–103.5 ms vs 3.6–5.5 ms
per bidirectional burst (different UDP wait policy, loopback only).
Android experimental relay dialog now offers DIRECT-first.
One fallback after a failed payload probe (endpoint unreachable,
payload stalled or health-check failure), only if the exact probed
engine is confirmed STOPPED, physical generation and assignment
remain current, and the same TUN is retained. Local grant age 60 s,
server expiry independent. Success retires the unused grant.
No retry after uncertain stop, authentication/configuration failure,
or consumed relay capability. Explicit RELAY and DIRECT unchanged.
New CI pending; full multi-generation relay recovery still open.

B5.25 (D-190, adaptive packet pump): 951669d storage regression
PASS; native persistent batch TCP/UDP/DNS 125/44/44 ms vs
single-request HTTPS 836/326/238 ms, 2 vs 42 TLS handshakes.
Adaptive first UDP wait 1 ms after a full batch, 10 ms active,
20/40 ms after consecutive empty exchanges. Four-packet capacity
unchanged; no change to rate/queue limits. Session step now reports
confirmed sent, received and dropped packet counts; ambiguous
operations are not counted as accepted. Same-workload UDP burst
benchmark compares persistent single-datagram and batch modes.
Physical network acceptance remains open. New CI pending.

B5.25 (D-190, bounded packet batching): bd3b867 CI 7/7 PASS
after retry of the two Maven 429 jobs, including Android APK.
Persistent sessions use a dedicated batch route, up to four packets
each direction, per-packet acceptance bitmap, existing per-operation
budget and FIFO. Legacy frame limit remains unchanged; batch frames
have their own limit (8207+ bytes). First local UDP wait is 10 ms,
then at most three 1 ms drains. No retry on ambiguous failure.
New codec/core/session regressions and existing native persistent
fixture cover this path. New CI pending; physical CGNAT still open.

B5.25 (D-190, Android persistent candidate): 26fa122 CI 7/7 PASS.
Same-run persistent control ~164 ms vs NODELAY 0.655–0.737 ms;
native persistent 659/255/202 ms TCP/UDP/DNS and 2 handshakes
vs HTTPS 898/328/237 ms and 42. Shared transport with injected
physical DNS/socket, hostname verification, raw socket retirement,
8 s operation watchdog and proactive rotation at confirmed boundary.
Both Android relay roles expose explicit opt-in; legacy HTTPS stays
default and no automatic fallback. CLI regression uses shared class.
New CI pending; physical Android and CGNAT remain open.

B5.25 (D-190, low-latency persistent TLS): CI 822b363 7/7 PASS,
but persistent median ~164 ms at all sizes vs duplex 28.979–110.495
ms. Likely Nagle/delayed ACK interaction, not yet proven. Default
TCP_NODELAY on both accepted TCP socket and CLI client, single
bounded TLS write for HTTP header plus body; old behavior retained
only as an explicit comparative fixture. Same-run A/B timing and
native WG TCP/UDP/DNS over persistent CLI transport now tested.
No Android switch until results are confirmed. New CI pending.

B5.25 (D-190, explicit TLS reuse laboratory): CI b088365 7/7 PASS.
Same-run duplex medians reduced 25.6/34.6/35.0/61.0% at
64/512/1420/2048 bytes. Native TCP connect+echo 1030 ms, UDP echo
480 ms, DNS 353 ms. New CLI persistent transport opt-in with
role-bound requests, at most 32 per connection and existing 10 s
accept-time deadline; rotates only after explicit close response,
never after ambiguous failure. Tests compare timings and handshake
counts, reject role switch and verify revoke. New CI pending.
Android still uses single-request HTTPS; no deployment/CGNAT evidence.

B5.25 (D-190, duplex exchange): CI 2c0e8a9 7/7 PASS, actual CLI
native WireGuard TCP connect+echo 1447 ms, UDP echo 506 ms, DNS
289 ms (loopback only). Baseline median 20.831/61.819/32.661/34.303
ms at 64/512/1420/2048 bytes. New SEND_RECEIVE combines one upload
and one receive into one request with distinct accepted/dropped
datagram replies, preserving both operation charges, queue limits,
and no retry on ambiguity. HTTPS runtime uses duplex, legacy operations
remain accepted; new clients require updated relay. Reuse local UDP
receive buffer. CLI compares three vs four HTTPS transactions per
bidirectional sample and native test exercises the new session path.
New CI pending; no public deployment, physical acceptance or claim
of gaming performance.

B5.25 (D-190, CLI end-to-end baseline): real native WireGuard
handshake, TCP echo, UDP echo and DNS through actual CLI TLS
listener, local operator and server UDP session. CI emits native
payload timing and 64/512/1420/2048-byte bidirectional exchange
median/max microseconds; no environment-dependent performance
threshold. CI ebfcdc3 7/7 PASS; new CI pending. No Android physical
end-to-end, public deployment or CGNAT acceptance yet.

B5.25 (D-190, bounded TLS listener): CLI relay uses a separate
one-request TLS 1.2/1.3 listener, eight connection slots, absolute
accept-to-close deadline, 8 KiB/32-line header limits, exact bounded
body, no keepalive or remote administration. Tests use actual CLI
listener, trusted local certificate, maximum datagrams and stalled
handshake/body recovery. Listener remains loopback-only; no public
deployment or physical CGNAT acceptance. Previous f2695c5 CI was
4/7 completed successfully, three still running at development start;
new CI pending.

B5.25 (D-190, relay operator CLI): local interactive TLS listener,
explicit pair issue/revoke, independent one-time role tokens, volatile
registry and expired label pruning, strict HTTP data-path admission,
bounded worker pool and targeted CLI tests in existing CI. CI 0b7a7a8
6/7 PASS, Android APK blocked by Maven 429. New CI pending. Listener
is loopback only; not a public deployment. Remote connection deadlines,
operator deployment and real CGNAT remain open.

B5.25 (D-190, Android server candidate): version-3 protected worker
document requires one approved WG peer and exact loopback ingress
in Kotlin and Go. Separate server relay ticket, bound physical HTTPS,
fixed-peer UDP adapter and owned pump with local retirement before
worker stop; no LAN/rendezvous coexistence, no wider egress. Tests
cover contract, one-shot credential and bidirectional local adapter.
CI 62bf805: 6/7 PASS, Android APK blocked by Maven HTTP 429; new CI
pending. Relay operator deployment, token provisioning UI, complete
Android end-to-end/CGNAT acceptance and automatic route selection open.

B5.25 (D-190, Android client candidate): explicit developer-only relay
button, process-only one-shot relay credentials separate from rendezvous,
physical-network HTTPS, protected local WG UDP, owner/pump lifecycle
and mandatory payload evidence. Failure retains TUN fail-closed; no
DIRECT fallback or reused capability on network loss. Fixed Kotlin
-Werror redundant null check in 2593c97 (2/7 PASS, five compile failures).
New CI pending. Server relay worker, public deployment, automatic
route selection and physical CGNAT remain open.

B5.25 (D-190, staged runtime owner): confirmed attach before engine,
reserved loopback port, one claim and native callback, caller-owned IO
pump without duplicate attach, explicit cleanup. PersonalVpnClientRuntime
accepts the staged owner; XrayProxyEngine dispatches only explicit
relay protector to dedicated JNI, requires real payload plus live pump.
CI bbb0d73 7/7 PASS; new CI pending. No Android service wiring,
server relay worker, automatic fallback or physical CGNAT yet.

B5.25 (D-190, JNI handoff): explicit nativeStartPersonalRelay,
per-session JVM callback relaySocketBound, fail-closed exception
handling and Windows/legacy refusal. Kotlin local socket reservation
and one-time port handoff; JVM/JNI fixture checks actual port and
throwing callback. R8 rules and targeted host JNI CI in existing
Storage regression workflow. CI e7ae29d 7/7 PASS; new CI pending.
No Android service activation yet; attach/pump ordering, runtime
integration and physical CGNAT remain open.

B5.25 (D-190, native socket admission): pinned Xray default UDP
dialer returns the actual bound source port before WG can send.
Explicit native PersonalRelayProtector contract, one loopback peer,
fixed source publication, per-generation retirement, read/write peer
filter, no other dial destinations in relay mode. Native fixtures
check protection refusal, alternate peers, repeated binding and
authenticated Xray WG payload from the published port. CI 007214b
7/7 PASS; new CI pending. No JNI/Android caller yet; no live relay
route, automatic fallback or CGNAT acceptance.

B5.25 (D-190, runtime preparation): explicit ephemeral loopback WG
client IR for an exact saved assignment and one live relay session,
single-use session claim, runtime currentness guard. No saved endpoint
mutation, QR export or ordinary subscription activation. Tests compile
the relay IR and reject invalid port, wrong identity/fingerprint,
changed assignment, reused and stale relay. CI 04b2713 6/7 PASS,
Android candidate blocked by Maven HTTP 429; new CI pending.
Native Xray source socket ownership/binding, relay pumping, Android
integration and physical CGNAT remain open.

B5.25 (D-190, lifecycle): explicit single-worker relay session owner
with attach/step/stop, generation guard before/after each exchange,
callback invalidation and immediate local socket retirement, confirmed
vs ambiguous detach, no retry or fallback. New tests cover stale
attach, stale receive, callback race, graceful stop and ambiguous
responses. CI 37134c7: 6/7 PASS, Storage regression PASS; Android
candidate blocked by Maven HTTP 429. New CI pending. Android service
and recovery-plan integration, real CGNAT remain open.

B5.25 (D-190, продолжение): real native WireGuard fixture extended
to HTTPS relay, local ephemeral CA trust and hostname validation,
same TCP/UDP/DNS and peer handshake assertions, transport request
evidence and revoke. Explicit createBound for future platform network
binding, no implicit fallback. CI e1409ce 7/7 PASS including native
fixture build and connection:test. New CI pending. No public listener,
Android runtime binding, failover or physical CGNAT acceptance.

B5.25 (D-190, продолжение): cross-language native WireGuard fixture
with two independent generated keys and userspace netstack peers;
real UDP through Kotlin relay API and fixed-peer adapters; TCP echo,
UDP echo, tunnel DNS and server-side handshake timestamp assertions.
Linux Storage regression builds the test executable and runs the JVM
driver; ordinary tests explicitly skip absent fixture. CI d7255f4
7/7 PASS, new CI pending. No APK integration, real TLS in this
particular fixture, public listener or physical CGNAT acceptance.

B5.25 (D-190, начало): laboratory connected UDP adapter with fixed
IPv4 loopback peer, explicit single upload/download step, bounded
read, oversize/truncation rejection and fail-closed ambiguous transport
failure. Real loopback UDP fixtures use the existing pair-scoped
frame exchange in both directions. CI 0d41b4a 6/7 PASS (Storage
regression PASS; Subscription fetch blocked by Maven HTTP 429).
New CI pending. No native WG integration, public listener, automatic
fallback or physical CGNAT acceptance yet.

B5.24 (D-190, продолжение): отдельный HTTPS POST adapter для
relay, одноразовый attach и повторная проверка role capability
на каждом обмене, без remote pair selection. Общая TLS boundary
D-174/D-178, strict response types, no retry. Добавлены API и
loopback TLS fixtures (wrong token, trust/hostname, bidirectional
datagrams, revoke). CI 7af6de9: 6/7 PASS, Storage regression
в процессе на момент проверки. Новый CI ожидается. Не production
listener, WireGuard socket adapter или CGNAT acceptance.

B5.24 (D-190, продолжение): versioned bounded binary frame и локальный
session-bound dispatch для SEND/RECEIVE/DETACH, без назначения в теле.
Регрессии: malformed/truncated frame, двусторонний обмен, изоляция,
backpressure, expiry и отзыв. CI bd6044b 7/7 PASS; новый CI ожидается.
Это не сетевой транспорт; TLS, authenticated remote session, WireGuard
socket adapter, deployment и физический CGNAT остаются открытыми.

B5.24 (D-190, начало): volatile pair-scoped opaque datagram
relay core, independent capabilities per role, one-shot attach,
FIFO bounded queues, quotas/TTL, revoke/close, no arbitrary
destination or private keys. No network listener, remote
provisioning, persistent registry linkage or auto fallback.
D-189 CI 5/7 PASS: unused Unit expression under -Werror
in Android test removed. Новый CI ожидается.

B5.23 (D-189, продолжение): mandatory session-bound DNS
payload via Xray; reject skipped/no-byte evidence, native
loopback server peer handshake timestamp and wrong-key/protect
negative regression. Fix non-Unit JUnit discovery candidate
and explicitly select Android client ticket/recovery tests.
D-188 CI 6/7 PASS, Kotlin compile succeeded, JUnit discovery
failure. Новый CI ожидается. Runtime client handshake
timestamp, physical device acceptance and relay still open.

B5.23 (D-188, продолжение): fix D-187 nullable Prepared
compile error; opt-in RAM-only broker capability in explicit
client start, guarded verified endpoint refresh after network
reattach, same peer/TUN, no fallback on configured broker
failure. D-187 CI 5/7 PASS; DPTS and Android APK failed
compileDebugKotlin. Новый CI ожидается. Device acceptance,
native handshake/cleanup evidence and relay remain open.

B5.23 (D-187, продолжение): same-TUN bounded client reattach,
confirmed previous worker stop, 2 s stable validated network,
60 s wait, up to 3 reattaches per explicit run, exact assignment,
mandatory payload probe, stop/revoke guard and revision-safe
status. D-186 CI 6/7 PASS, Subscription fetch in progress.
Новый CI ожидается. Endpoint refresh inside service, actual
device acceptance, independent native cleanup/handshake and
relay still open.

B5.23 (D-186, продолжение): Android explicit saved-pair client
via existing VPN Service in isolated debug package, exact
assignment, separate consent, single-use ticket, exclusive
storage/client lease, physical network socket binding and
payload probe. Loss -> blocked failure until explicit Stop.
D-185 CI 5ccb211 7/7 PASS. Новый CI ожидается.
Physical device acceptance, native cleanup/handshake evidence,
automatic roaming and relay remain open.

B5.23 (D-185, продолжение): ephemeral personal WG client IR
через Xray, single peer, IPv4 only / IPv6 BLOCK, tunnel DNS,
one-shot prepared TUN spec and existing orchestrator, no
subscription mutation/fallback, pair/network generation guard.
D-184 CI 4be1d20 7/7 PASS. Новый CI ожидается.
Android client entry point, exclusive runtime lifecycle,
network reattach and native handshake evidence ещё открыты.

B5.23 (D-184, продолжение): opt-in owner polling внутри
Android debug-only LAN server, scoped credentials, actual
listener address, sequential loop and backoff, stale guard,
non-secret UI status. D-183 CI cc152ca 7/7 PASS. Новый CI
ожидается. Physical network loss stops existing server;
automatic restart, integrated client WG executor, verified
public endpoint and production broker remain open.

B5.23 (D-183, продолжение): network generation coordinator,
verified commit + recovery plan, stale attempt invalidation,
explicit Android refresh saved pair через physical network HTTPS
binding и StorageRecoveryGate, без сохранения capability.
D-182: CI ab56b3a 6/7 PASS, Android APK PASS, Storage regression
Maven 429. Новый CI ожидается. Не автоматический roaming:
network callback, owner scheduling, WG activation/handshake
executor и deployment ещё открыты.

B5.23 (D-182, частично): bounded caller-scoped broker cycle,
submit/receive/cancel, distinction pending/refused, verified
assignment commit guarded by local pair generation; explicit
owner poll/reply from live roster and trusted endpoint.
D-181: CI b0978b4 6/7 PASS, ROOT netns PASS, Android APK
Maven 429. Новый CI ожидается. Не runtime roaming: scheduler,
physical network binding и authenticated handshake executor
ещё открыты, production broker не развёрнут.

B5.22 (D-181, продолжение): executable JVM CLI loopback
HTTPS broker, explicit PKCS12/key/port, offline local register,
issue/revoke/remove, bounded request framing, worker pool,
interactive credential input. D-180: CI 56b98e0 6/7 PASS,
Android APK PASS; ROOT netns fixture bind 40529 failed.
Fixture uses separate ports per case; новый CI ожидается.
Не public listener, нет hard server I/O deadline, remote
provisioning или автоматического endpoint recovery.

B5.22 (D-180, продолжение): file-backed broker host, canonical
directory JVM gate + OS file lock, exclusive lifecycle, stale
API invalidation и release on failed open. Separate process
lock probe и close/reopen fixtures. D-179: CI a480015 7/7 PASS,
включая Android APK. Новый CI ожидается. Production server
listener, key provisioning и rollback policy ещё открыты.

B5.22 (D-179, продолжение): encrypted persistent broker registry,
версионированный bounded binary format, atomic mutation, restart
без повторной выдачи действующих capabilities, revoke/remove
persisted, отказ corrupted/unknown format и fail-closed при
ошибке записи. Очереди, handles и budgets volatile.
D-178: CI f944919 6/7 PASS, Android APK остановлен на Maven 429.
Новый CI ожидается. Exclusive process lease, rollback policy,
production key management, HTTP listener и runtime ещё открыты.

B5.22 (D-178, продолжение): HTTPS binding бинарного broker API,
одна общая HTTP граница с D-174, fixed origin, per-operation
bounds, canonical handles, loopback TLS fixture с полным обменом,
отменой и отзывом. D-177: CI 36fa737 6/7 PASS, Android candidate
APK остановлен на Maven Central HTTP 429. Новый CI ожидается.
Production listener, постоянный реестр и remote provisioning
ещё открыты; автоматического обновления endpoint нет.

B5.22 (D-177, продолжение): бинарный POST dispatch для
submit/receive/cancel/poll/respond, отдельный credential на
каждой операции, opaque wire handles и explicit session API.
Сквозной локальный fixture проверяет зашифрованное назначение,
cross-role, revoke/expiry и malformed frames. D-176: CI
908dce5 6/7 PASS, Subscription fetch остановлен на Maven 429.
Новый CI ожидается. Реальный HTTP listener/client binding,
provisioning и persistent registry ещё открыты.

B5.22 (D-176, частично): bounded local broker core, owner
registration, отдельные случайные capabilities, выдача/отзыв
grants, маршрутизация opaque mailbox и отмена ожидающих обменов,
лимиты owners/clients/queue и submit/poll budget. D-175: CI
6b35c05 7/7 PASS, включая TLS fixture. Новый CI ожидается.
Нет remote broker API, регистрации с Android, сохранения
реестра брокера и автоматического объявления endpoint.
Следом — сетевой контракт и loopback broker integration.

B5.21 (D-175, продолжение): client admission с отдельным
capability и точной областью пары, отказ до вызова сервера,
повторная проверка MAC и живого реестра. Реальный loopback HTTPS
fixture с временным сертификатом и штатной проверкой CA/имени,
неверным токеном, успешной сменой endpoint и отзывом.
D-174: CI 2f0425c 7/7 PASS. Новый CI ожидается. Сетевой
брокер, выдача/отзыв transport credentials, Android binding
и эксплуатационные лимиты ещё не реализованы.

B5.21 (D-174, частично): HTTPS client adapter с явным endpoint,
отдельным bearer capability, системной TLS-проверкой, запретом
redirect и ограниченным ответом; локальная owner authorization
граница polling/reply. Fixtures проверяют HTTP policy, deadline,
неправильные credentials и чужой delivery. B5.20: CI 25f72ab
7/7 PASS. Новый CI ожидается. Реальный TLS стенд, сетевой брокер,
выдача и отзыв transport credentials, Android network binding
и лимиты оператора ещё открыты; production не активирован.

B5.20 (D-173): межпроцессный JVM fixture с отдельным серверным
процессом, независимыми ключами и TCP loopback; успешный обмен,
tamper, replay и отзыв, контроль exit code и принудительное
завершение при отказе. B5.19: CI 17911bc 7/7 PASS, в том числе
Android candidate APK. Новый CI ожидается. Это тестовый framing,
не публичный транспорт или TLS. Следом — защищённый транспорт
и отдельная авторизация polling.

B5.19 (D-172): явный транспортный контракт request/response,
общий обмен через сохранённую пару, проверка одноразового ответа и
повторная проверка назначения перед записью. Добавлены loopback TCP
fixtures (два конца в одном JVM), отзыв, tamper, expiry, размер,
transport failure и конкурентное изменение пары. B5.16–B5.18:
CI ed43431 6/7 PASS; Android candidate APK остановлен на Maven Central
HTTP 429. Новый CI ожидается. Нет production transport, listener,
регистрации, relay или подтверждённого WG handshake. Следом —
раздельные процессы, TLS и отдельная авторизация polling.

B5.16–B5.18 (D-168/169/170/171): pair-bound authenticated
rendezvous challenge и encrypted endpoint response, bounded local
mailbox, encrypted client pair save/load/forget, STUN Binding
диагностика IPv4/IPv6 на отдельном сокете (Android UI: явные IPv4
наблюдатели и физический network binding), наблюдаемая NAT mapping,
bounded recovery planner. Сквозные JVM fixtures проверяют смену
endpoint с прежним ключом и отзыв, tamper/expiry, relay selection
и retry budget. CI B5.13–B5.15 7/7 PASS, новый CI ожидается.
Не развёрнут сетевой rendezvous; нет регистрации сервера по сети,
same-socket WG mapping, hole punching, relay data plane, roaming
runtime или production activation. Следом — explicit transport
adapter и сетевой стенд, затем согласование relay deployment.


B5.13–B5.15 (D-165/166/167): opt-in exact private Wi-Fi IPv4
ingress (v2), дополнительных 30 точных целей + DNS, проверка
локальных маршрутов, client CONF private endpoint, private IPC
снимок per-peer dispatched traffic, UI приращений, stop-and-revoke
только после Wait с прежним storage lease. CI B5.10–B5.12
7/7 PASS, в том числе debug APK; новый CI ожидается.
Не доказаны внешний Wi-Fi handshake, реальный uplink, публичный
listener и firewall isolation; CGNAT/rendezvous остаются в плане.


B5.10–B5.12 (D-163/164): отдельный opt-in debug package
.personalvpn, staging и проверка точного worker в APK, JNI
владелец и foreground lifecycle, исключение storage reset/import
и смены реестра до Wait, привязка исходящих сокетов к текущей
validated физической сети, остановка при наблюдаемой смене.
UI показывает фазы loopback experiment, только DNS allowlist.
Нет внешнего listener, активных клиентов и одновременного VPN.
CI B5.8–B5.9 7/7 PASS; новый CI и физическая приёмка ожидаются.


B5.8–B5.9 (D-161/162): проверяемый отдельный worker (exact inode,
SHA-256, fd 3 protection/fd 4 executable), host smoke с настоящим
бинарником; Android ARM64 PIE candidate и манифест в CI, проверка установленного
артефакта для будущего отдельного debug package, без APK.
Ручное публичное назначение одобренному клиенту, fingerprint из
независимого канала, локальный клиентский ключ, WireGuard CONF
и защищённый QR/буфер. UI черновика не запускает сеть, не хранит
приватный ключ клиента на сервере, не подтверждает endpoint.
CI B5.6–B5.7 7/7 PASS; новый CI ожидается. Следом — Android
поставка, отдельный lifecycle и привязка выходной сети,
подтверждённый listener, rendezvous.


B5.6–B5.7 (D-159/160): отдельный host-only protected-egress режим,
явный allowlist IPv4/порт/протокол, DNS port 53 только для разрешённой
цели, default deny и проверка при каждом открытии сокета, connected UDP,
лимит 64 сокета, защита через унаследованный IPC. Общий Kotlin-компилятор
проверяет тот же ограниченный формат и привязку к реестру. Синтетический
сетевой стенд двух клиентов, TCP/UDP/DNS, запрета локальных/межклиентских
целей, отзыва через Stop/Start и отказа защиты. Новый CI ожидается.
Android launcher и привязка к реальному uplink/VPN, IPv6 и
публичный listener не реализованы. Предыдущий B5.5 CI 7/7 PASS.


B5.5 (D-158): отдельный host-only лабораторный процесс
cmd/dppass-personal-vpn, private IPC существующего workerproc,
узкая проверка конфигурации D-155, запуск только loopback/blackhole,
ACK после Start. Тесты конфликта порта, отказа конфигурации,
повторного запуска и освобождения порта. Сборка и тесты добавлены
в Go CI; результаты ожидаются. Android-поставка, защищённая
маршрутизация и подключение клиентов остаются открытыми.


B5.4 (D-157): локальный экран «Личный VPN-сервер» из «Раздачи»,
AppGraph и защищённое хранилище, явное создание идентичности,
ручное разрешение проверенного публичного ключа и удаление,
fingerprint, адреса и число разрешённых ключей. Нет listener,
активных клиентов или экспорта private key. Go-стенд B5.2 прошёл
CI 47559262280 после исправления loopback finalRules; отдельный
Storage CI 47559262262 остановился на HTTP 429 Maven Central.
Следующий блок: отдельный владелец исполнительного процесса,
отказ запуска/cleanup и политика egress.


B5.3 (D-156): явная инициализация и постоянная идентичность через
EncryptingBlobStore, без замены ключа при ошибке, проверка реестра,
отдельный формат. Исправление TCP timeout лаборатории: явные узкие
исключения для двух локальных echo-целей, весь прочий выход заблокирован.
Реальный исполнитель и интеграция Android-графа ещё не подключены.


B5.2 (D-155): генерация и восстановление идентичности WireGuard
через X25519 JCA, проверка RFC-вектора, привязка компилятора к
реестру, лабораторный loopback/blackhole документ (не CompiledConfig).
Отдельный Go-тест закреплённого upstream: аутентифицированные TCP/UDP
echo и освобождение порта; штатный мост по-прежнему отвергает inbound.
Тесты добавлены, результаты CI/Android не предполагаются. Следом:
постоянное зашифрованное хранение идентичности, изолированный владелец
исполнителя, проверка отказа старта и политика реального выхода.


B5.1 (D-154): реестр публичных ключей клиентов, стабильный fingerprint
сервера, ограниченный пул IPv4, одноразовые приглашения с TTL и
привязкой к ключу, атомарное зачисление и отзыв. Реестр не запускает
listener, не хранит приватный ключ и не удостоверяет сетевое соединение.
Следующий блок: проверить WireGuard inbound закреплённого Xray на
хостовом стенде, включая обнаруженный риск cleanup при IpcSet/Up, привязать генерацию ключей к штатному исполнителю,
проверить изоляцию и отказ выхода. B4: физическая приёмка и независимые
доказательства AP/offload остаются открыты; production-запуск запрещён.


- [ ] Исследовать серверные бэкенды с открытым стандартизованным
      протоколом, аутентификацией и совместимыми клиентами. Первый
      кандидат — WireGuard; альтернативы — после проверки лицензии,
      платформы, размера и возможности одновременного клиента/сервера.
- [ ] Явно включаемый личный сервер: создавать отдельные ключи/профили
      клиентов, выдавать конфигурацию/URI/QR или ссылку приглашения,
      отзывать доступ, ограничивать число клиентов, видеть статус.
      Код не является заменой криптографической аутентификации:
      одноразовое/ограниченное по сроку приглашение, достаточная энтропия,
      защищённая передача и защита от перебора.
- [ ] Разделить входящие подключения и выбранный выход смартфона
      (его интернет или действующий VPN, если поддерживается).
      Изоляция клиентов и локальной сети по умолчанию, отсутствие
      открытого relay, маршрутизация DNS и IPv6, лимиты ресурсов.
- [ ] Привязать приглашение к стабильной идентичности сервера и ключу.
      Клиент запоминает идентичность и получает актуальные адреса через
      аутентифицированный rendezvous. Сервер обновляет регистрацию
      исходящим подключением после смены Wi-Fi/LTE, IP или перезапуска.
      Владельцу и клиенту не требуется заново вводить динамический IP.
- [ ] Пробовать прямой IPv4/IPv6 или UDP NAT traversal, если это возможно.
      Под CGNAT, при симметричном NAT или фильтрации UDP обеспечить
      доступ через доступный обеим сторонам relay. Relay пересылает
      сквозное зашифрованное соединение с проверкой ключей сторон.
      Выбор размещения, оператора, лимитов, сроков хранения и протокола
      relay согласуется перед развёртыванием. Поддержать самостоятельное
      размещение как вариант. Если нет достижимого маршрута, показать
      состояние и продолжать ограниченные попытки восстановления.
- [ ] При смене сети заново обнаруживать адрес и восстанавливать туннель
      с теми же ключами без нового приглашения. Стабильные внутренние
      адреса дают возможность сохранить потоки при коротком перерыве.
      После истечения тайм-аутов приложения могут открыть их заново.
- [ ] Android: foreground-жизненный цикл, уведомление, смена сети,
      выключение и перезагрузка; не требовать ROOT без необходимости.
      Проверить системное ограничение VPN и возможность совмещения
      ролей. Личное использование; публичный сервис продажи
      подписок и платёжная инфраструктура не входят в этот план.
- [ ] Критерий: соединение из другой сети стандартным клиентом
      (где поддерживается) и DPpass, правильный внешний IP,
      отзыв ключа, недействительный код, отказ маршрута, DNS/IPv6,
      потеря связи, нагрузка и длительный тест батареи на устройстве.
      Прямой и relay-режимы различаются в UI и отчётах. Отдельно проверить
      две внешние сети, сервер за CGNAT, симметричный NAT, блокировку UDP,
      переход прямой ↔ relay и смену IP с прежним приглашением. Фиксировать
      время восстановления туннеля и состояние открытого TCP/UDP потока.

## Порядок реализации и критерий 1.0

B1 выполняется крупными блоками: инвентаризация и проверка UDP,
нейтральный импорт и выбор бэкенда, интеграция ядер, приёмка и выпуск.
Подписанный Android 0.9.1 следует после приёмки B1 по согласованной
матрице. B2–B5 остаются в последовательной программе 1.0.0.

B1 и B2 — совместимые основания импорта, хранения и бэкендов.
B3 — единая политика для действующих исполнителей, затем её интеграция
с B4 и B5. B4 использует существующую работу D-120; B5 использует
совместимые протоколы B1 и общую политику B3, но не требует завершения
физических тестов B4 для начала исследования. Работы группируются
по связанным изменениям, код, тесты и документы — в одном PR.
До релиза — полная проверка hostcheck, физические испытания, обновление
модели угроз, аудит лицензий, отсутствие регрессий существующих
подписок и локального AUTO, проверка подписанного обновления и
воспроизводимости. Не закрывать недоступные физические тесты по CI.

## Справочные основания для проектирования

- Android VpnService: https://developer.android.com/develop/connectivity/vpn
- Android tethering offload: https://source.android.com/docs/core/data/tethering-offload
- Android Auto Backup: https://developer.android.com/identity/data/autobackup
- Remnawave HWID: https://docs.rw/features/hwid-device-limit/
- Android owner UID: https://developer.android.com/reference/android/net/ConnectivityManager
- Пример ограничений NAT traversal и relay: https://tailscale.com/docs/reference/connection-types
