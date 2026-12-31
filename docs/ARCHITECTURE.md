# Архитектура DPpass

Актуальные [решения](direction/DECISIONS.md), [план стабилизации](direction/ROADMAP/STABILIZATION_0_9_2.md)
и [поддержка движков](direction/BACKEND_SUPPORT.md).

### Границы сеанса и интерфейса (D-201)

| Владелец | Отдельный компонент | Ответственность |
| --- | --- | --- |
| Android, `DPpassVpnService` | `TunnelNotification.kt` | Закрытый текст, публичная версия для экрана блокировки и действия |
| Android, `DPpassVpnService` | `TunnelCounters.kt` | Выборка и запись агрегированных счётчиков |
| Android, `Zapret2AutoTestScreen` | `DptsArchiveDialogs` | Сохранение, просмотр, сравнение и удаление отчётов |
| Android, `QrFrame` и `QrImage` | `QrDecoder` | Чтение QR, включая инвертированный код |
| Ядро, `XrayCompiler` | `XrayRouting` | Проверка геокодов, сборка правил маршрутизации и DNS без чтения ключей профиля |
| Desktop, `DesktopSession` | `SessionStatus.kt` | Состояния сеанса, блокировки, уведомлений и раздачи |

### Политика и настройки (D-202)

В `connection` модель UserPolicy, построение правил PolicyBuilder,
хранение PolicyStore с кодеком PolicyCodec и применение PolicyService
разделены по файлам.
В Android диалоги моделей вынесены из SettingsScreen в ModelSettings.
Экраны плана подключения, истории активаций и проверки маршрута
находятся в отдельных файлах.
Фильтр 18+ хранится в AppPrefs и DesktopPrefs. При компиляции Xray
читает настройку один раз и применяет её поверх любого источника профиля.
Проверка маршрута использует ту же категорию через движок и учитывает
исключённые приложения.

Ниже приведена исходная схема модулей на 4 октября 2026 г. (D-24).
Она описывает путь данных до появления Desktop.

## 1. Обзор

```
            app/ (Android)                     cli/ (JVM)
   VpnService · Keystore · оболочка     команды · модель сети · замеры
                    \                         /
                     ─────── DPpassCore ──────            connection/
                    /     │         │        \
        активация (LKG)  план   оркестратор  отчёт
           │              │         │
   ┌───────┼──────────────┼─────────┼───────────────┐
 engine/  subscriptions/  network/  tunnel/      storage/
 граница   ревизии,       пробы,    TunnelSpec   атомарно,
 ядра,     ссылки,        бюджет,                шифрование,
 mock,     метаданные     классы                 карантин
 xray
   │          │                       │
   └────── config/ ──────────────────┘
        формат, IR, проверка
              │
          routing/  маршрутизация и DNS (смысл, эталонный вычислитель)
              │
           core/    IP, CIDR, хосты, строгий JSON, Clock, SHA-256
              │
        diagnostics/ коды, Outcome, Secret, Redactor, журнал, отчёт
```

Три свойства, которые держат эту схему:

1. **Ядро не знает Android** (D-02): всё ниже `app/` — чистый
   Kotlin/JVM, собирается и проверяется на хосте; `cli` — вторая
   оболочка над тем же `DPpassCore`.
2. **Домен не знает ядро прокси** (D-04): конфигурация — собственный IR
   (D-05), ядро — за `ProxyEngine`/`BackendCompiler` с матрицей
   возможностей.
3. **Всё, что может отказать, возвращает `Outcome`** с диагностикой и
   причинами (D-22); время — через `Clock` (D-21).

Матрица B1 в [документе о поддержке бэкендов](direction/BACKEND_SUPPORT.md)
показывает фактические границы интерфейсов. Для дополнительных ядер D-130
требует проверять профиль вместе с политикой и режимом входа. UDP
приложений и транспорт ядра до сервера учитываются отдельно.

Персональный VPN (D-154, B5): `PersonalVpnEnrollment` и
`PersonalVpnPeerStore` в connection/ управляют только реестром
публичных ключей и временными приглашениями. Серверный исполнитель,
защищённый канал регистрации и сеть обнаружения адреса — отдельные
границы, ещё не подключённые к Android.

D-155 добавляет `PersonalVpnIdentity` и `PersonalVpnLabCompiler`
в engine/, а `PersonalVpnLabPlan` в connection/ привязывает документ
к реестру. Документ стенда не реализует CompiledConfig; штатный мост
не принимает WireGuard inbound.

D-156: `PersonalVpnIdentityStore` в connection/ использует только
EncryptingBlobStore, кодек идентичности в engine/. Ни загрузка, ни
инициализация не открывает сетевых ресурсов. Единственный владелец
в графе и UI остаются отдельным этапом.

D-157: AppGraph создаёт PersonalVpnManagement на общем зашифрованном
хранилище; PersonalVpnScreen показывает локальный реестр и не
выдаёт статус сетевого сервера. Защита восстановления хранилища
распространяется на операции управления.

D-158: отдельный host-only `cmd/dppass-personal-vpn` использует
workerproc для закрытого управления лабораторным WireGuard inbound,
без доступа к shared Xray, без поставки в APK и без egress.

D-159/160: host-only worker имеет отдельный явно выбранный режим
protected-egress с allowlist, default deny и mandatory socket protection.
Подключение Android/общего движка отсутствует. Тестовый remap TEST-NET
в loopback доступен только из тестового бинарника.

D-161/162: проверяемый запуск отдельного worker с закрытым каналом
защиты; Android-кандидат ещё не поставляется. Публичное назначение
сервера и локальная клиентская компиляция CONF разделяют ключи.
Ни UI, ни назначение не запускают сервер.

D-163/164: отдельная debug APK с verified personal VPN worker,
закрытый foreground service и собственный JNI slot. Exclusive
storage gate до подтверждённого Stop, физический network binding,
никакого публичного listener или автоматического восстановления.

D-165/166/167: experimental Wi-Fi ingress is exact private IPv4;
explicit IPv4 target policy and Android non-default route veto.
Bounded per-peer traffic snapshot over private IPC; stop-and-revoke
commits only after worker Wait, under the exclusive lease.

D-168–D-171: authenticated pair-bound rendezvous envelope,
in-memory mailbox reference, separate encrypted client pairing,
explicit diagnostic STUN socket and bounded recovery planner.
No remote service, actual relay or automated connection yet.

D-172: `PersonalVpnRendezvousExchange` в connection/ связывает
явно переданный транспорт, challenge/response и повторную проверку
сохранённой пары. Транспорт не владеет ключом; сетевой fixture
только loopback, production-адаптер ещё не выбран.

D-173: межпроцессный JVM fixture в connection/src/test: отдельная
серверная идентичность, TCP loopback и контроль жизненного цикла
дочернего процесса. Никакого production listener или нового модуля.

D-174: `PersonalVpnRendezvousHttps` — явный HTTPS client transport
в connection/; `PersonalVpnRendezvousOwner` — локальная граница
авторизации polling/reply. Нет сетевого брокера и автозапуска.

D-175: `PersonalVpnRendezvousAdmission` ограничивает exchange
одной парой и capability до server MAC/registry check. Реальный
HTTPS listener только в JVM fixture, не в production.

D-176: `PersonalVpnRendezvousBroker` — закрытый bounded mailbox,
локальная регистрация владельца, grants и отзыв очередей.
Нет remote API или persistent registry.

D-177: `PersonalVpnRendezvousBrokerApi` и explicit broker session
задают бинарный exchange contract без listener и remote
administration. Wire handles не заменяют credential.

D-178: `PersonalVpnRendezvousBrokerHttps` связывает explicit
broker session с HTTPS origin, общая ограниченная HTTP граница
D-174. Server HTTPS только в test fixture.

D-179: optional encrypted broker registry, отдельный key
`broker/personal-vpn-registry`, atomic mutations и fail-closed.
Очереди не сохраняются; storage lease принадлежит оператору.

D-180: `PersonalVpnRendezvousBrokerHost` владеет exclusive
file lease до остановки broker. Отдельный data/; lock advisory,
не удаляется. Нет listener или production key provisioning.

D-181: JVM-only `cli/rendezvous-broker` uses D-180 host and
D-177 API; local interactive administration, HTTPS loopback
only. Not part of APK or production public deployment.

D-182: `PersonalVpnRendezvousCycle` — caller-scoped bounded
refresh через broker, локальный pair generation guard;
`PersonalVpnRendezvousOwnerStep` — один poll/reply. Нет
scheduler или tunnel activation.

D-183: `PersonalVpnRecoveryCoordinator` связывает verified
commit и generation-bound recovery plan; Android explicit
refresh via physical Network.openConnection, no tunnel activation.

D-184: `PersonalVpnRendezvousOwnerLoop` lives inside opted-in
Android LAN server run; actual listener address, RAM-only
capability, sequential polling/backoff and stop guard.

D-185: `PersonalVpnClientRuntime` prepares an ephemeral
single-peer Xray WG IR and guarded one-shot TUN execution.
No ordinary subscription mutation, fallback or IPv6 forwarding.

D-186: existing Android VPN Service in debug personalvpn
package accepts only explicit saved-pair ticket; exclusive
client lease, physical binding, DNS payload probe and
blocked failure on network loss.

D-187: Android personal client coroutine keeps the original
TUN across bounded physical-network reattach; only after
confirmed engine stop, same assignment and stable network.
No retry after failed probe or unconfirmed stop.

D-188: opt-in client broker capability is process-only and
one-shot; verified endpoint refresh after stable physical
reattach, before restarting the same TUN and peer.

D-189: strict Xray session-bound payload probe; real Go
WireGuard peer fixture reads server handshake timestamp,
not an Android client runtime handshake API.

D-190: `PersonalVpnRelay` is a volatile pair-scoped opaque
datagram queue contract with independent role capabilities,
bounded operations/TTL and explicit retirement. No listener.

## 2. Модули и границы

Граница модуля — граница ответственности. Таблица ниже — единственный
источник допустимых направлений зависимостей: `tools/hostcheck/check_modules.py`
сверяет с ней `settings.gradle.kts` и каждый `build.gradle.kts`
(компилятор ловит отсутствующую зависимость, но не лишнюю). Новый модуль
или новое направление — правка этой таблицы в том же изменении.

<!-- check_modules: begin -->
| Модуль | Отвечает за | Может зависеть от |
|---|---|---|
| `diagnostics` | коды и категории отказов, `Outcome`, `Diagnostic` с причинами, `Secret`, `Redactor`, структурный журнал, локальный отчёт | — |
| `core` | IP, CIDR и дополнение маршрутов, хосты и порты, идентификаторы, строгий JSON, `Clock`, SHA-256 | `diagnostics` |
| `routing` | модель маршрутизации и DNS, эталонный вычислитель, перенос правил приложений на уровень VpnService, проверки смысла правил, свои списки сайтов (`SiteLists`, D-93) | `core` |
| `config` | формат документа, миграции, IR, нормализация, проверка, запись (полная и отредактированная) | `routing` |
| `engine` | граница ядра: `ProxyEngine`, `BackendCompiler`, матрица возможностей и сверка с ней; фиктивное ядро (тестовая фикстура); Xray — матрица, компилятор, `XrayRuntime` (объявления JNI моста), `XrayProxyEngine`, проба выхода IPv6 через сервер (`XrayIpv6`, D-66), оглавление набора геоданных и его перенос (`GeodataManifest`, `GeodataInstaller`, D-27); учёт соединений ядра — снимок `EngineConnections`, смысл маршрута и входа (`RouteKind`, `InboundKind`), D-106 | `config` |
| `network` | пробы сети, бюджет проб, классификация ограничений; пробы на сокетах (`SocketProber`, QUICv1 Initial — `QuicInitial`, ориентиры — `Landmarks`, D-60); когда проверять сеть после её смены (`NetworkChangeChecks`) и какая сеть — под туннелем (`UnderlyingNetworks`), D-67; задержка TCP до серверов по действию пользователя (D-41); синтетическая модель сети для тестов (тестовая фикстура) | `core` |
| `storage` | атомарное хранилище «ключ → байты», шифрование, карантин | `core` |
| `subscriptions` | подписка как версионированный объект, источник (адрес или встроенный список, D-42), тело (документ, ссылки, base64), метаданные, конвейер обновления, расписание (D-39) | `config` |
| `tunnel` | `TunnelSpec` из IR, черты платформы, интерфейс платформы TUN | `config` |
| `connection` | `DPpassCore`: активация с last-known-good, политика пользователя (D-38), подписки в хранилище, распознавание импорта (D-42), план кандидатов с задержкой (D-41) и выученной устойчивостью (D-44), оркестратор подключения, здоровье, адаптивная модель (`StabilityModel`, `StabilityBook`, наблюдатель сессии, D-44), раздача туннеля (`ShareService`, D-51), устройства раздачи (`RelayService`, D-55, D-110), сопряжение по коду (`Pairing`, D-56), учёт трафика через сервер (`UsageService`, D-92), импорт профиля маршрутизации Happ (`HappRouting`, D-93), списки поставщика подписки (`ProviderListsView`, D-94), подключение без VPN (`LocalProxyService`, D-95), анализатор соединений и журнал уникальных (`ConnectionAnalyzer`), таблица без интерфейса — порядок, поиск, цвета (`ConnectionTable`), текст ячеек (`ConnectionCells`), D-106, отчёт | `engine`, `network`, `storage`, `subscriptions`, `tunnel` |
| `cli` | оболочка JVM: команды, модель сети, замеры | `connection` |
| `desktop` | оболочка ПК — Linux (D-74) и Windows (D-97); платформа выбирается при запуске (`DesktopHost`, `DesktopTunnels`, `DesktopProbeNetwork`: Linux — `LinuxHost`, Windows — `WindowsHost`, `WindowsTunnels` с описанием адаптера `SystemTun` для ядра, `DpapiKeyWrapper`, `WindowsProbeNetwork`, тема приложений от моста и уведомления из области уведомлений — `TrayNotify`, функции моста `WindowsNative`, самопроверка комплекта `WindowsSelfCheck`; запускатель `dppass.exe`, установщик `setup.exe` и `uninstall.exe`, ярлык `dppass-start.exe` с задачей планировщика — `desktop/windows/`, на C, T18, D-100); один DPpass на пользователя — замок каталога данных `DesktopLock`; общее: сборка зависимостей, туннель TUN (`LinuxTunnelProvider`: адреса, маршруты и правила командой `ip`, метка `SO_MARK` сокетов ядра — `LinuxRoutes`), функции моста для ПК (`LinuxNative`), хранение в `$XDG_DATA_HOME/dppass`, сеанс подключения, автообновление подписок, пока открыто окно (D-77: `SubscriptionAutoUpdate`), наблюдатель сеанса и смена сервера (D-78: `SessionWatch`), закрепление сервера и восстановление без снятия туннеля (D-115: `ServerPin`, `SessionRecovery`), замер А/Б эксперимента на Linux (D-117: `DesyncTrialDialog`, `TrialText`), проверка сети мимо туннеля и режим (D-79: `LinuxProbeNetwork`, `DesktopNetworkCheck`), смена сети (D-80: `NetworkWatch`), разбиение ClientHello к серверу (D-81), сайты напрямую с разбиением (D-82), без сервера (D-83), раздача на точке доступа ПК (`DesktopShares`, `ShareWatch`; D-84: `LinuxShareInterfaces` — общие сети NetworkManager через `nmcli`; D-101: `WindowsShareInterfaces` — частная сторона ICS от моста), анализатор соединений — вкладка `ConnectionsPanel`, процесс у соединения `SocketOwners` (Linux — `LinuxSockets` из `/proc`, Windows — `WindowsSockets` от моста; D-106); устройство раздачи и сопряжение по коду (`RelayNetworks`, `RelayPairing`; D-85: `LinuxRelayNetworks` — шлюзы из `/proc/net/route`; D-102: `WindowsRelayNetworks` — сети ПК от моста, сокеты поиска привязаны к интерфейсу, сокеты ядра — к сети устройства), окно Swing со значком `AppIcon` (рисунок `dppass.svg`) | `connection` |
| `app` | оболочка Android: сборка зависимостей, `VpnService`, интерфейсы раздачи (`TetherInterfaces`, D-51), плитка быстрых настроек, задание обновления подписок, Keystore, интерфейс (пакет `app.ui`, D-34), QR с картинки (`QrImage`, ZXing core, D-65) и камерой (`QrCamera` на Camera2, `QrFrame`, D-71), анализатор соединений — экран `ConnectionsScreen` с таблицей `GridTable`, приложение у соединения `AppOwners` (D-106) | `connection` |
| `tests/integration` | межмодульные сценарии | `connection` |
| `tests/regression` | корпус регрессий `tests/data/` | `connection` |
| `tests/fuzz` | мутационный fuzz разбора | `connection` |
<!-- check_modules: end -->

Правила, которые Gradle не выражает (`code.forbidden` DP Verify, правила
`android-import`, `simulation-import`, `mock-engine-import`, `native-load` —
`tools/dpverify.toml`, D-50):

- `android.*` — только в `app/`.
- Синтетическая модель сети (`network.simulation`), здоровье по ней
  (`connection.SimulatedHealthChecker`) и фиктивное ядро (`engine.mock`) —
  тестовые фикстуры Gradle (`src/testFixtures` модулей `network`,
  `connection`, `engine`): их берут тесты и `cli`
  (`testFixtures(project(":connection"))`), в основной код модулей и в APK
  они не попадают — импорт в `src/main` разрешён только `cli`, в APK их
  классы ловит `check_apk.py`. Приложение работает на Xray (D-25).
- Нативный код (`external fun`, `System.load*`) — только мост ядра:
  объявления JNI — `engine.xray.XrayRuntime`, загрузка — `AppGraph` и тест
  JNI на хосте.

Отдельный процесс `tools/xray/cmd/dppass-root-packet` реализует базовый
ROOT Packet из [плана локального ядра](direction/LOCAL_DPI_ENGINE.md).
Он зависит от каталога `tools/xray/localdpi` и Linux netlink. Сокет
принадлежит процессу, а установка и снятие сетевых правил принадлежат
владельцу сессии. Исходящая очередь получает метаданные NFQUEUE для выдачи вердикта;
отдельная входящая очередь выполняет ограниченный диагностический wsize.
В отладочной Alpine-сборке `RootPacketRuntime` запускает оба процесса
через общий координатор ROOT. Правила появляются после двух проверок
готовности и снимаются в обеих цепях до завершения процессов. Релизные APK
сохраняют прежний состав исполнителей.

Сборка: convention-плагины в `build-logic/` (`dppass.kotlin-library`,
`dppass.kotlin-application`, `dppass.test-suite`, `dppass.android-app`),
версии — `gradle/libs.versions.toml`. Байт-код — Java 17 (его принимает
D8), инструменты — JDK 21, предупреждения компилятора — ошибки. Модуль
`app` подключается, только если найден Android SDK.

## 3. Потоки данных

### 3.1. Документ → активная конфигурация

```
текст ─► ConfigLoader.load
          размер ≤ 1 МиБ → строгий JSON (глубина ≤ 32, повтор ключа — ошибка)
          → format = "dppass.config" → Migrator (до текущей версии)
          → DocumentMapper (IR; неизвестное поле — ошибка)
          → Normalizer (только то, что не меняет смысл)
          → ConfigValidator (смысл, не зависящий от ядра)
       ─► LoadedConfig(ir, sha256 исходника, версия исходника)
       ─► ActivationService.activate
          VALIDATION (прочитается ли при следующем запуске: ConfigLoader)
          → CAPABILITY (матрица ядра) → COMPILE → BACKEND_VALIDATION
          → [HEALTH_CHECK] → COMMIT (одна атомарная запись)
       ─► ActivationResult.Activated | Rejected(шаг, причины)
```

Отказ на любом шаге оставляет действующую конфигурацию (D-07);
отвергнутый импорт не сохраняется — исходник у пользователя.

### 3.2. Подписка → новая ревизия

```
SubscriptionUpdater.update
  SubscriptionRequest (адрес, User-Agent DPpass, x-hwid — только с согласия, D-33)
  fetch (SubscriptionFetcher) → отказ по лимиту устройств? (x-hwid-*) → размер ≤ maxBytes
  → SHA-256 (тело и профиль маршрутизации из заголовка `routing`, D-94)
  → PayloadDecoder: документ DPpass | список ссылок | внешний JSON,
    Clash/Mihomo YAML или WireGuard CONF | те же форматы в одном слое Base64
  → MetadataParser: информационные поля применяются, директивы — нет (D-11);
    профиль маршрутизации (`routing`, `happ://routing/…` в теле) — в кандидат (D-94)
  → совпала с последней удачной? → по запросу сверить пропуски → Unchanged
  → ConfigValidator.validateProfile по каждой записи (пропуск — с причиной)
  → ProfileFilter (EngineProfileFilter: матрица ядра; исключение — с причиной)
  → маршрутизация/DNS поставщика — только при RoutingBinding.PROVIDER_ROUTING
    (согласие у подписки, D-98; id слоя `own-…`/`provider-…` — отказ с путём)
  → Ready(кандидат) | Failed (lastFailed записан, lastSuccessful не тронут)
DPpassCore.activateSubscription(base, кандидат)
  → base: политика со списками поставщика этой подписки, если они включены (D-94)
  → привязана (D-98): правила и DNS поставщика, свои списки и приложения — слоем
    поверх (ProviderPolicy); смена своих настроек перекладывает только слой
  → активация (3.1) → recordSuccess и профиль поставщика только при успехе (D-08)
```

WireGuard (D-129) преобразуется непосредственно в профиль. В CONF
повторяемы только списки адресов, маршрутов и DNS. После объединения
действуют те же ограничения, что для одной строки. Компилятор Xray
проверяет профиль и передаёт адреса и префиксы в синтаксисе Go
`net/netip`. Скобки у IPv6 нужны только в паре адреса с портом.
Эта нормализация при компиляции не изменяет ID сохранённого профиля.

Для внешних профилей из JSON и YAML преобразование в URI сохраняет
границы полей. Например, у Shadowsocks разделитель добавляется только
после проверки метода. Перед кодированием параметров проверяется
целостность пар UTF-16 после разбора экранированных символов. При
ошибке пропускается конкретная запись с её исходным индексом (D-05).

При неизменном ответе `SubscriptionService` запрашивает повторную
сверку пропусков тем же отбором профилей, что в предпросмотре.
Используются только локальные проверки документа и матрица возможностей.
Кандидат на активацию не создаётся. Отчёт текущего процесса обновляется
после сверки книги и активации, включая случай без пропусков. Ответ
без сверки или ошибка загрузки не стирают последний список. Параметры
ссылок распознаются при разборе по структуре, без анализа текста ошибок.

В приложении это `SubscriptionService` (`connection/`, D-36): список
подписок — запись `subscriptions/state`, загрузка — `SourceFetcher`
(адрес — HTTPS, встроенный список своих серверов — без сети, D-42),
основа активации — `PolicyService.baseFor` (3.5). Итог —
`SubscriptionRun`: применилось ли, нужен ли переподключение (подключённого
сервера больше нет). Обновление по расписанию (D-39): `UpdateSchedule`
решает, пора ли (интервал подписки; после отказа — не раньше чем через
30 мин), `refreshDue` обновляет только активную подписку; задание
`SubscriptionJobService` (`app/`) — раз в час при любой сети.
Напоминание о конце подписки (D-76): `ExpiryReminders` решает, когда
звучать — по сроку поставщика, порогам и времени суток из настройки
телефона, по разу на порог и срок; `ExpiryAlarms` (`app/`) ставит
будильник Android на ближайшее напоминание и показывает уведомление.

### 3.3. Подключение

```
NetworkAssessor.assess  (пробы по одной, с бюджетом) → NetworkAssessment
CandidatePlanner.plan   (детерминированно, ≤ maxAttempts, с причинами) → ConnectionPlan
ConnectionOrchestrator.connect
  для каждой попытки (пауза между попытками):
    compile (предупреждения — в журнал) → engine.validate → engine.start →
    HealthChecker (полезная нагрузка, тайм-аут) → успех: Connected | отказ:
    stop, backoff в HealthBook
    с разбиением ClientHello (D-68) отказ рукопожатия TLS/REALITY
    (SplitFallback) → та же попытка без разбиения, сервер — в SplitMemory
    у DPpassCore: до перезапуска без разбиения (D-69)
    ядро ещё держит прежний сеанс (BACKEND_ALREADY_RUNNING) → план
    прерывается сразу: это отказ телефона, серверы не встают на паузу
  → ConnectionReport (каждая попытка — причина из плана и исход)
Отказ в работе («подключено, но пусто»): ActivationService.rollback → предыдущая.
```

### 3.4. Туннель

`TunnelSpecBuilder.build(ir, selfPackage, PlatformTraits)` → `TunnelSpec`
(адреса `172.19.0.1/30` и `fdfe:dcba:9876::1/126`, маршруты, исключения
или дополнение маршрутов, DNS `172.19.0.2`, MTU, политика приложений,
IPv6) → `TunnelProvider.establish` (Android: `AndroidTunnelProvider`,
один к одному в `VpnService.Builder`) → `TunnelHandle(fd)` → `TunInput`
→ `ProxyEngine.start`. На Android это делает `DPpassVpnService`
(этап 2, работа 6): TUN поднимается, затем `DPpassCore.connect` перебирает
кандидатов плана. Каждый проверяется запросом DNS через сервер профиля к
DNS-серверу конфигурации (`XrayProxyEngine.probeHealth`, D-32). Ни один
не прошёл — TUN закрывается: без ядра он «съел» бы весь трафик
устройства. Остановка — сначала ядро, потом fd TUN (D-25). Остановка и
запуск идут по очереди, целиком: переподключение отменяет прежнее
подключение и дожидается его. Проба здоровья — блокирующий вызов ядра,
и запущенный ею сеанс освобождает ядро, только когда она вернётся. Из
нескольких выборов сервера подряд подключается последний
(`service_reconnect_superseded` у промежуточных).

### 3.5. Политика пользователя

`UserPolicy` (D-38) — что пользователь выбрал на экране «Настройки»:
режим маршрутизации (всё через туннель | российское напрямую | авто,
D-45), блок рекламы, DNS-резолвер, приложения (все | кроме | только),
IPv6, свои списки сайтов (D-93) и их переключатель (D-94). Запись
`settings/policy` (документ `dppass.policy` v3, v2 читается со
включёнными списками, v1 — без списков; испорчена — в карантин и
политика по умолчанию). `PolicyBuilder` строит из неё маршрутизацию и DNS
IR: свои списки — первыми (блокировать, через туннель, напрямую; по имени и
по адресу — отдельными правилами `own-…`), затем списки поставщика
применённой подписки, если пользователь их включил (`provider-…`, D-94;
`DPpassCore.activeProviderLists`), правило рекламы — следом, затем, в режиме
«российское напрямую», российские сайты (`geosite`) и адреса (`geoip`)
явными правилами. Режим «авто» (D-45) вместо явных правил включает
`automatic_domestic` — отечественное назначение уходит напрямую запасным
правилом после всех правил пользователя, без выбора сайтов; имена
российских сайтов в обоих режимах — системному резолверу. Источник
маршрутизации активной конфигурации:

```
активная конфигурация — свой документ пользователя (источник user-import)?
  да  → его маршрутизация и DNS (политика не применяется)
  нет → PolicyBuilder.ir(политика) — основа для подписок и смены политики
PolicyService.change(политика)
  → активные серверы + маршрутизация и DNS политики → активация (3.1)
  → сохраняется только при успехе; отказ — прежняя политика и конфигурация
```

D-214 распространяет журнал активации на `settings/policy`. При смене
политики сериализуем изменения с подписками и активацией в том же
порядке, что при смене согласия D-213. Восстановление различает
`policy-undo-v1` и `subscription-undo-v1` по формату. Для политики
разрешена только подтверждённая пара. Без активной конфигурации
проверяем отдельную запись настроек повторным чтением.

### 3.6. Раздача туннеля

Другие устройства пользователя — по точке доступа, USB- или
Bluetooth-модему — ходят через туннель по прокси на телефоне (D-51):
Android ведёт трафик раздачи мимо `VpnService`.

```
ShareService.current()            — settings/share, dppass.share v3, порт и ключи SS2022,
                                    сопряжённые устройства со своими входами (D-56)
  выключена → без входов
  включена  → TetherInterfaces.find() дважды через 1,5 с, адреса из обоих снимков
                                        — поднят, широковещательный, частный IPv4,
                                          не сеть ConnectivityManager (не узнать — пусто)
            → ShareSettings.spec(адреса) → ShareSpec → CompilePlan.share
XrayCompiler: вход SS2022 на каждом адресе раздачи (D-110)
              первое правило — на входы раздачи только из подсетей раздачи
              и не с адресов телефона, остальное — block;
              «напрямую» раздачи — исходящий dppass:direct-share, закрытый
              для loopback телефона (копии правил direct для входов раздачи)
мост (D-25):  пропускает вход, кроме TUN, только такой (T11)
ConnectionOrchestrator: ядро с входами раздачи не запустилось → та же попытка
              без раздачи (ConnectionReport.Connected.shareRefused), сервер
              не наказан; отмена посреди проверки здоровья останавливает ядро
DPpassVpnService: опрос интерфейсов раз в 5 с, смена против предложенных
              адресов → переподключение
```

Для локального прокси (D-95, D-219) формат хранит `LocalProxyCodec`,
запись проверяет `LocalProxyStore`. В одном ядре `LocalProxyService`
последовательно выполняет первое чтение, изменение и публикацию
настроек. Пробу порта на 127.0.0.1 выполняет без замка. После пробы
сверяет снимок по идентичности, чтобы выключение и повторное включение
с тем же паролем тоже отменяло предыдущую попытку. Занятый порт
заменяет только после подтверждения записи.

В одном ядре `ShareService` последовательно изменяет настройки и
проверяет запись через `ShareStore` до публикации (D-217). Для
сопряжения Android сохраняет снимок при открытии диалога. После
подтверждения на обоих устройствах сервис проверяет актуальность
снимка, сохраняет нового гостя и формирует предложение. При отказе
проверки первый следующий доступ заново читает хранилище.

Правила пользователя, раздельный маршрут (D-45) и блокировка действуют
и для раздачи; правила по приложениям — нет (пакетов других устройств
DPpass не знает).

**Прозрачная ROOT-раздача (D-120)** проектируется отдельно от входов
D-51. Предпочтительный вариант — управляемая локальная точка доступа без
системной пересылки, отдельный вход пакетов в ядро и явный выбор выхода:
VPN или локальные стратегии. Обычная системная раздача непригодна без
доказательства, что аппаратное и BPF-ускорение не обходят обработку.
Первый компонент, `RootHotspotPreflight`, только проверяет наличие
утилит и доступность IPv4/IPv6 `FORWARD` и `INPUT`; он не меняет систему и не
включает пересылку. `RootHotspotAdmission` проверяет, что все
подтверждения относятся к одному поколению точки доступа и маршрута,
индексу интерфейса и режиму, включая отсутствие обхода через offload,
изоляцию DNS и блокировку IPv6 на первом этапе. `RootHotspotIngress`
классифицирует пакеты с приватного входа: IPv4 TCP и отдельный обработчик
TCP/UDP DNS; IPv6, фрагменты и прочие протоколы отклоняются. Это не
заменяет системную изоляцию и не выполняет пересылку. Компоненты пока
не подключены к запуску раздачи.

Изолированный тест `tests/data/root/hotspot-route-guard.sh` проверяет часть
этого контракта на ядре Linux и на Android 12L (Zenfone Max Pro M1):
отдельная таблица маршрутизации с терминальным `unreachable` не позволяет
пакетам с интерфейса клиента уйти по основному маршруту, если TUN удалён.
Дополнительное терминальное правило для того же входного интерфейса
блокирует поиск в основной таблице даже при потере всей таблицы шлюза.
Остальной трафик по-прежнему использует основную таблицу. Это проверка
решения ядра о маршруте, не пересылки реальных пакетов, DNS или offload;
сеть вне тестового пространства имён не меняется. На Zenfone отдельный
тест `tests/data/root/hotspot-input-guard.sh` проверяет порядок установки
и чтение правил `INPUT`: клиентский IPv4 допускается к локальному DHCPv4,
остальной клиентский IPv4 и весь IPv6 блокируются. Дополнительно тест
проверяет применение `INPUT` на реальном ICMP-пакете в loopback: ping
проходит до установки запрета, а после него растёт счётчик `DROP`.
Это не тест трафика по Wi-Fi; DNS не открыт до подключения обработчика.
Тест `tests/data/root/hotspot-tun-lifetime.py` на Linux проверяет передачу
дескриптора приватного TUN по Unix-сокету через `SCM_RIGHTS`: после
закрытия исходного дескриптора получатель читает IPv4-пакет, а закрытие
последнего дескриптора удаляет интерфейс. Это не проверка межпроцессной
передачи между ROOT и приложением под SELinux. На Zenfone отдельный
ARM64-тест `tests/data/root/hotspot-tun-android.go` подтвердил открытие
`/dev/net/tun`, передачу дескриптора от ROOT к дочернему процессу с UID 2000 без смены домена SELinux и удаление
TUN после закрытия последней ссылки при SELinux Enforcing. Отдельный
инструментальный тест `RootHotspotManual.receiveTun` прошёл на Zenfone:
ROOT-помощник из `unshare -n` передал TUN в процесс приложения через
сокет в его приватном каталоге при SELinux Enforcing.
`RootHotspotTunReceiver` готовит принимающую сторону: проверяет UID
подключённого peer, ограничивает ожидание, требует один дескриптор
символьного устройства TUN (10:200) и передаёт вызывающему собственную
копию. Имя ожидаемого интерфейса сверяется с записью `iff:` ядра для
полученного дескриптора; наличие этой записи подтверждено на Zenfone.
Это не проверка поколения сессии, флагов интерфейса или пересылки через
ядро DPpass. ROOT-помощник не настраивает основную сеть.

### 3.7. Подключение через устройство раздачи

Другой телефон с DPpass, который раздаёт свой туннель (§3.6), — сервер
особого вида (D-55, D-110). Защищённый вход SS2022 работает на частном IPv4 своей сети.

```
RelayService            — settings/relays, dppass.relays v2, имя, адрес (null — шлюз), порт, ключи
  добавить вручную или ссылкой dppass-relay://… («Поделиться входом» того телефона, импорт D-42)
выбор (AppPrefs.selectedRelay) → DPpassVpnService:
  RelayNetworks.locate  — шлюзы IPv4 сетей Wi-Fi, Bluetooth, Ethernet/USB (не VPN)
                          или сеть, в подсети которой явный адрес;
                          проверка доступности порта без передачи ключей → адрес и сеть
  DPpassCore.relayConfig — основа пользователя (свой документ или политика) + один профиль
  DPpassCore.connectVia  — план из одного кандидата (выбор пользователя), активация не меняется;
                           проверка здоровья не прошла — RELAY_UPSTREAM_FAILED (D-59): сбоит туннель того телефона
  защитник сокетов: protect + Network.bindSocket(сеть устройства); сеть под туннелем — она же
XrayCompiler → Shadowsocks 2022 BLAKE3 AES-256-GCM с ключами сервера и клиента
```

Сопряжение по коду (D-56): хозяин — `PairingLink.acceptOne` на адресах
раздачи, порт 47521, две минуты, одно соединение; гость —
`PairingLink.connectToHost` на шлюзе своей сети; между ними `Pairing`
(P-256, обязательство, 6-значный код на обоих экранах, AES-GCM) →
`ShareService.issueOffer` (собственный вход, D-217) → `RelayService.add` у гостя.

На стороне гостя (D-220) `RelayService.resolve` возвращает пустой
результат только при отсутствии выбора. Сбой чтения или отсутствие
записи выбранного устройства прерывает запуск. `RelayStore` проверяет
сохранённые байты, сервис последовательно меняет список и выдаёт
его только для чтения. После поиска и создания TUN оболочки сверяют
выбор. Перед запуском через устройство `connectVia` заново проверяет
его запись и адрес.

Открытый порт подтверждает только доступность. Ключ проверяется при
защищённом соединении. Старые ссылки `socks5://` требуют повторного
сопряжения.

### 3.8. Импорт

`ImportClassifier.classify(текст)` (D-42) — без сети и записи:
пусто | документ DPpass | адрес подписки (`https://`) | ссылки на
серверы (сколько годных из скольких, причины пропуска) | не распознано.
Источники в `app/`: буфер обмена, файл (≤ 1 МиБ), «Поделиться» текстом.
Ничего не применяется без подтверждения: документ — `importAndActivate`,
адрес — подписка, ссылки — подписка со встроенным списком (без
автообновления), `http://` — отказ с причиной.

## 4. Конфигурация и IR

Формат документа — `docs/CONFIG_FORMAT.md`. IR (`config/Ir.kt`):
`ConfigIr` = имя + профили + `RoutingPolicy` + `DnsPolicy`. Профиль —
id, имя, `Endpoint`, протокол (`Vless`, `Trojan`, `Shadowsocks`,
`Hysteria2`), транспорт (`Tcp`, `WebSocket`, `Grpc`, `XHttp`,
`HttpUpgrade`, `Native`), защита (`None`, `Tls`, `Reality`) и подсказки
(`priority`, `reachableUnderAllowlist`). Класс транспорта профиля
(`TCP_STREAM`, `HTTP_CDN`, `UDP_QUIC`) выводится из протокола и
транспорта — по нему политика подбирает кандидатов под сеть.

IR не содержит полей ни одного ядра; секреты в нём — `Secret`.
Проверка в два слоя: `ConfigValidator` — смысл, общий для всех ядер
(сочетания протокола, транспорта и защиты, форматы ключей, ссылки,
пределы); `CapabilityChecker` — что умеет конкретное ядро.

## 5. Маршрутизация и DNS

Модель — D-09, D-10. Эталонный смысл — `RouteEvaluator`: приложение вне
туннеля → `DIRECT` до всяких правил; затем первое сработавшее правило;
при `domain_resolution = if_no_domain_match` — повтор по IP после
резолва; при `automatic_domestic` (D-45) — запасное: отечественное
назначение (`geosite:category-ru`, `geoip:ru`) → `DIRECT` **после** всех
правил пользователя; иначе — действие по умолчанию. Используется для
объяснения решений, сверки компиляторов и тестов; трафик маршрутизирует
ядро (`XrayCompiler` добавляет те же два правила отдельными, не И, D-45).
Геоданные вычислителю даёт `GeoResolver`: в тестах — таблица, при
объяснении решения (`DPpassCore.explain` → `ProxyEngine.explain`) — набор
самого ядра (§6), поэтому объяснение не расходится с ядром (D-27).

`AppLowering` переносит **ведущие** правила «только приложения →
`direct`» в политику приложений `VpnService` (исключение из туннеля).
Правило с приложениями после правила с другими условиями перенести
нельзя (более раннее правило перестало бы действовать) — оно требует
от ядра `APP_RULES_IN_ENGINE`, иначе отказ.

`RoutingValidator` находит пустые, повторённые и затенённые правила
(достаточное условие тени: пропущенная тень — не ошибка, ложная — была
бы), и правила `proxy`/`block` для приложений вне туннеля. `DnsValidator`
проверяет ссылки на серверы, системный резолвер через туннель
(невозможно) и риск утечки (защита включена, а сервер по умолчанию —
напрямую).

## 6. Граница ядра

`EngineCapabilities` — матрица одной версии одного ядра: протоколы,
транспорты, защиты, flow, возможности (`APP_RULES_IN_ENGINE`,
`DOMAIN_RESOLUTION_IF_NO_MATCH`, `DNS_DOH`, `DNS_DOT`, `DNS_RULES`,
`GEOSITE`, `GEOIP`, `TUN_FD`, `NETWORK_CONDITION`, `HYSTERIA2_UPSTREAM`,
`HYSTERIA2_CUSTOM_ALPN`, `HYSTERIA2_TLS_FINGERPRINT`). Смена версии ядра —
смена матрицы; `capabilityDiff` — обязательная часть обзора обновления
(D-18).

`BackendCompiler.compile(ir, CompilePlan)` → `CompiledConfig`
(содержимое с секретами не печатается, в журнале — SHA-256).
`ProxyEngine.validate` — проверка ядром без запуска; `start` → одна
`EngineSession` за раз; `explain` — решение `RouteEvaluator` на
геоданных этого ядра (у фиктивного геоданных нет — `GeoResolver.None`). Фиктивное ядро: `MockBackend.FULL` (всё из IR v1)
и `MockBackend.LIMITED` (без XHTTP, Hysteria2, DoT, правил DNS и
приложений в ядре) — второй бэкенд для доказательства абстракции.

Для Xray право на новую сессию возвращается только после подтверждения
остановки (D-199). На Android отмена запуска допускает позднюю передачу
владельца для очистки. Сервис дожидается завершения запуска вне замка
состояния. При ошибке Stop он удерживает TUN, а после уничтожения сервиса
повтор привязан к прежней сессии и разрешению хранилища. Повреждённое
подтверждение JNI требует завершения процесса. Сессия без прав на Stop
не останавливает ядро по косвенному признаку активности.

Для исходящих WebSocket, HTTPUpgrade, gRPC, XHTTP, Hysteria 2 Xray и HTTPS CONNECT на Linux и Android
мост связывает физические сокеты с конкретным запуском Xray.
В Xray 26.11.9 клиенты gRPC, XHTTP и Hysteria 2 хранятся в глобальных кешах и могут заново
запросить соединение с другим контекстом. После проверки конфигурации
мост помечает приватную копию `SocketConfig` номером сессии в неизвестном
поле protobuf 51001. Поле существует только в памяти. При конфликте
с полем схемы или уже имеющимися неизвестными данными запуск отклоняется.

До сборки конфигурации Xray мост проверяет `xhttpSettings` и
`splithttpSettings`, включая параметры из `extra` (D-132). Отдельный
транспорт загрузки `downloadSettings` не входит в формат DPpass и
позволил бы создать подключение без отметки сеанса. Мост отклоняет
его и диапазон `scMaxEachPostBytes` с неположительным началом, кроме
нулевого значения по умолчанию. Внутреннюю [смену клиента XHTTP](research/TRANSPORT_RETENTION.md#фоновая-отправка-xhttp)
при исчерпании лимита запросов выполняет ядро.

Для gRPC и XHTTP тот же номер проверяется перед входом в штатный
транспорт Xray, включая обращения к уже открытым каналам. Обёртка
действует только на исходящих потоках. Сеанс учитывает каждый поток
отдельно от физического соединения. Закрытие одного потока освобождает
его контекст и сохраняет общий канал для остальных.
При ошибке до получения соединения XHTTP может вернуть поток без
локального и удалённого адресов. Мост закрывает такой поток и
возвращает ошибку до отправки данных протокола.

На [стенде Xray 26.12.22](research/TRANSPORT_RETENTION.md#транспорты-xray-261222)
кеши gRPC и XHTTP принадлежат конкретному исходящему обработчику.
Адаптер передаёт вызов закрытия владельцу кеша. Реестр сокетов,
проверка номера сеанса, синхронизация закрытия gRPC и логика
HTTPS CONNECT общие с приложением. Различия подключения к API ядра
вынесены в `transport_xray.go` и `xhttp_xray_linux.go`.

Для Hysteria 2 в Xray учитывается внешний UDP-сокет QUIC. Номер сеанса
попадает в системный dialer и при использовании `finalmask`. Реестр
сохраняет тип `PacketConnWrapper` и не оборачивает логические соединения.
Клиент Xray проверяет конкретный тип `InterConn` при отправке UDP.
Закрытие сокета при Stop проверено на Linux. Внутри Xray остаётся
[гонка при закрытии UDP](research/HYSTERIA_UDP_RACE.md).

При Stop и откате запуска `retireTransportSession` отзывает номер,
отменяет подключения, закрывает учтённые TCP- и UDP-сокеты, затем
потоки и ждёт завершения вызовов dial. Суммарный срок ожидания
этих операций составляет две секунды. Запоздалый результат закрывается.
При неподтверждённой остановке действует D-199. Старые клиенты не могут
применить защиту сокетов нового сеанса. Сами записи приватных кэшей
Xray остаются под управлением ядра. На Windows системный dialer нужен
Wintun, и этот учёт физических сокетов не подключён.

Для [HTTPS CONNECT](research/TRANSPORT_RETENTION.md#границы-сеанса-https-connect)
на всех трёх платформах мост после проверки политики помечает исходящие
HTTP с TLS и TCP. Каждый выход получает собственный обработчик D-223.
Настройки прокси, маршрутизация, TLS и счётчики остаются у Xray.
Обработчик хранит один канал HTTP/2 для повторного использования внутри
этого выхода. При параллельном открытии дополнительный канал закрывается
после своего запроса. Для HTTP/1.1 каждый CONNECT получает свой сокет.
До подтверждения CONNECT данные приложения остаются у клиента.

Для TCP без масок мост отслеживает VLESS с TLS или REALITY, VMess
и Trojan с TLS, а также HTTPS CONNECT. Сокет сохраняется до завершения
рукопожатия. Если Xray вернул ошибку без сокета, мост немедленно
закрывает сохранённый сокет. Подлинность сервера проверяет Xray.
Проверка ALPN для HTTP применяется только к CONNECT. На Linux и Android
физический сокет также входит в реестр сеанса. Stop закрывает его,
даже если сервер принял ClientHello и перестал отвечать. Для Vision
сохраняется конкретный тип соединения TLS, uTLS или REALITY, который
использует Xray. Прежний клиент после перезапуска не получает доступ
к сокетам нового сеанса. [Проверка REALITY](research/XRAY_LOCAL_WORKER.md#сокеты-vless-с-reality)
выполняется на локальных адресах обоих семейств.

В [сквозной проверке VLESS](research/XRAY_LOCAL_WORKER.md#сквозная-проверка-vless-с-reality)
для 26.12.22 сервер и клиент работают в разных процессах. У сервера
собственные маршруты к контрольным целям, у клиента разрешён только
адрес сервера. Старый и новый API используют одни и те же данные
и критерии доставки. В новом API при запрете UDP/443 Vision сначала
читает вход до EOF или простоя, затем возвращает ошибку. Это учтено
в стенде, сетевые тайм-ауты приложения не менялись.

На [стенде 26.12.22](research/XRAY_LOCAL_WORKER.md) диспетчер получает
конкретный маршрутизатор Xray. Поэтому адаптация локального подключения
происходит в обработчике уже выбранного выхода `proxy`. Право на такую
замену определяется до сброса принудительной метки ядром. Проверки
домена, SNI, срока, наличия профиля и допуска общие с 26.11.9.
В анализатор DPpass записывается фактический выход. Журнал маршрутизации
самого Xray формируется раньше и отражает базовое решение.

Для отдельного процесса D-152 и D-153 компилятор подставляет пустой
`blackhole` с меткой `proxy`. Мост проверяет его до сборки Xray
и повторно сравнивает с эталонным protobuf своей версии перед заменой
в частной копии. Внутренний маркер без канала текущего поколения
недостаточен для запуска. Назначение каждой ассоциации UDP фиксировано.
Адресаты одного входа TUN разделяются до выбора маршрута, поэтому
отзыв допуска одного адресата не прерывает обмен с остальными.

SOCKS4/4a (D-192) и Hysteria 2 upstream (D-134) используют один путь
подготовки исходящего `proxy`. Мост проверяет его тег и параметры до
построения маршрутов. Затем он заменяет только единственную заглушку,
совпадающую с полной конфигурацией `blackhole` без параметров.
В [Xray 26.12.22](research/HYSTERIA_UDP_RACE.md#адаптеры-исходящих-dppass)
тип protobuf одинаков у блокировки и прямого выхода. Различия API
регистрации и счётчиков изолированы в `outbound_xray.go` каждого стенда.

Общие для обеих версий части диспетчера ведут учёт соединений,
проверяют правила допуска и отзывают потоки. После закрытия диспетчера
запрещены и обращения без метки входа, включая запоздалые пробы.
Резолвер сессии прекращает приём запросов, отменяет поиск, ждёт
завершения вызовов и отзывает общий UDP-канал. Ответ, полученный
после начала отзыва, отбрасывается.

На [стенде 26.12.22](research/HYSTERIA_UDP_RACE.md#диспетчер-и-dns-сеанса)
диспетчер и DNS устанавливаются перед инициализацией маршрутов
и исходящих. Возврат канала из `Dispatch` ещё не означает, что исходящий
обработчик закончил работу. Поэтому при закрытии стенд отдельно ждёт
завершения вызовов обработчиков, до двух секунд. Закреплённое ядро
подключает компоненты через фабрики `dispatcher_xray.go` и
`session_features.go`.

В режиме [проверки моста на Linux](research/XRAY_LOCAL_WORKER.md#мост-и-jni-на-linux)
файл `bridge_xray.go` каждой версии отвечает за сборку экземпляра
и доступ к диспетчеру, маршрутам и статистике. У 26.12.22 обработчик
входа создаётся после сборки диспетчера. Только проверенный вход
`dppass:local` получает фабрику локального SOCKS5. Обе версии используют
общие проверки политики до запуска, учёт принятых соединений
и остановку в `session_retire.go`. Транспортом при запуске через мост
управляет владелец сеанса. Отдельная проверка исходящих без слушателей
по-прежнему готовит транспорт сама.

Для [сравнения Android JNI](TESTING.md#проверка-следующей-версии-xray)
те же исходники кандидата помещаются во временный модуль с относительными
путями к исходникам C, как в приложении. Обе версии собирает один
`native.py`. При сборке кандидата он читает копии каталога версий
и Kotlin-объявлений. Проверяются зависимости из метаданных самой
библиотеки. [Проверка уведомлений](../tools/xray/testdata/candidate/android_notices.py)
сопоставляет эти модули с пакетами для того же ABI и сверяет
каталоги пакетов с перечнем вложенных лицензий. Генератор для APK
и ПК использует только проверенные пути закреплённых модулей.
Выходы стенда не входят в каталоги JNI задачи Gradle.
Проверка системного TUN Linux отдельно запускает обе версии моста
с файловым дескриптором от платформы в изолированном сетевом пространстве.

Для входа `tun-in` на 26.11.9 диспетчер регистрирует синхронные
вызовы `DispatchLink` с UDP до выбора обычного выхода или отдельного
процесса. При закрытии он запрещает новые вызовы, отменяет активные
потоки и ждёт возврата обработчиков до двух секунд. Это закрывает окно,
когда Stop уже подтвердил завершение, а исходящий UDP-порт ещё занят.
Если ожидание истекло, ошибка закрытия экземпляра сохраняет запрет
нового запуска по D-199.

При Stop и откате запуска мост отзывает обработчики HTTPS CONNECT и
SOCKS4/4a, отменяет запросы и ждёт до двух секунд суммарно по выходам.
SOCKS4 завершает учёт потока после закрытия TCP-сокета, включая отмену
во время подключения и рукопожатия. В 26.11.9 Xray опускает ошибку
закрытия исходящего обработчика, поэтому мост проверяет завершение до
`Instance.Close`. При тайм-ауте повторный запуск запрещён по D-199.

Для gRPC на обеих платформах моста штатный dialer Xray вызывается
через обёртку потока. Она допускает параллельное чтение и запись.
Закрытие отменяет контекст RPC, дожидается возврата операций ввода-вывода
и однократно вызывает Close. Это исключает одновременные `SendMsg`
и `CloseSend` в grpc-go. Протокол на проводе и версия ядра сохранены.

После Stop за дескрипторы Android отвечает `TunnelOwner` (D-206).
При ошибке закрытия он хранит сомнительный дескриптор отдельно от
принятой замены. `XrayTunnelLifecycle` запрещает повторный запуск при
такой ошибке или отзыве VPN. Последующее отключение завершает работу
с оставшимся TUN, сохраняя информацию о первой ошибке.

На ПК `DesktopSessionResources` (D-203) хранит сеанс и TUN в течение
подключения и очистки. При восстановлении через прежний TUN смена
сессии возможна после STOPPED. При неподтверждённой остановке окно
показывает отдельное состояние `CleanupRequired`. Закрытие окна с
выходом из процесса завершает только известную сессию.

В направлении DPpass 0.9 сокетный ROOT-помощник
`tools/xray/cmd/dppass-root-socket` работает отдельным процессом.
Он принимает локальные TCP-соединения и получает исходное назначение
от ядра. Владелец Android-сессии проверяет готовность процессов перед
установкой правил и снимает их перед остановкой слушателей. Подключение
к общему выбору локального AUTO реализовано на Android.
Контракт и границы описаны в [плане локального ядра](direction/LOCAL_DPI_ENGINE.md).

**Xray** (`engine.xray`, D-24) — первое реальное ядро, версия 26.11.9.
`protocol.backend=upstream` у Hysteria 2 (D-134) выбирает отдельный
клиент Hysteria 2 внутри моста. Компилятор задаёт собственный тип
исходящего. Мост строит маршрутизацию Xray с тем же тегом `proxy` и
назначает ему реализацию Hysteria 2. Она открывает QUIC через системный
dialer с платформенной защитой, а переданные пакеты учитывает в общих
счётчиках. Публичный формат ядра Xray этот тип исходящего не определяет.

Для UDP у клиента Hysteria 2 upstream граница записи зависит от адреса
назначения. В буфер клиента помещается сообщение вместе с заголовком.
Мост проверяет каждую датаграмму отдельно до передачи клиенту и учитывает
полезные байты после успешного вызова `Send`. Получение на сервере
проверяет отдельный стенд. Непригодная датаграмма не должна менять
назначение или препятствовать передаче следующих пакетов группы.

`XrayBackend.CAPABILITIES` — всё из IR v1, кроме `DNS_DOT`,
`APP_RULES_IN_ENGINE` и `NETWORK_CONDITION`. `XrayCompiler` строит JSON
Xray так, чтобы смысл IR сохранился, а где Xray понял бы иначе или
молча проигнорировал — отказывает с путём (D-05):

- исходящие `proxy` (профиль), `direct` (`freedom`, имя резолвит DNS
  ядра по DnsPolicy без отката к системе), `block`, с TUN — `dns-out`;
  первым стоит исходящий действия по умолчанию — его Xray берёт, когда
  ни одно правило не сработало; с разбиением ClientHello (D-68,
  `CompilePlan.splitClientHello`) у TCP с TLS или REALITY — ещё
  `dppass:split` (`freedom` с `fragment`), через него `proxy` открывает
  соединение с сервером (`sockopt.dialerProxy`); со списком «Напрямую с
  разбиением» (D-72, `CompilePlan.splitSites`) — `dppass:direct-split`
  (`freedom` с тем же `fragment` и той же `domainStrategy`, что у
  `direct`);
- без сервера (D-73, `compileServerless`, `ServerlessPlan`; конфигурацию
  для TUN строит `connection.ServerlessMode`, когда серверов нет):
  исходящего к серверу нет, `proxy` — прямой с `fragment` (по его
  счётчикам — трафик сеанса, через него — проба DoH напрямую), правила
  списка D-72 ведут TCP на `proxy`, по умолчанию — `direct` или `proxy`;
  DNS — только напрямую (`https+local` или `localhost`);
- правила: с раздачей (D-51) первым — `dppass:share-guard` (на входы
  раздачи только из подсетей раздачи и не с адресов телефона, остальное
  — `block`); перехват DNS из TUN (адрес `172.19.0.2:53` → `dns-out`),
  затем маршрут запросов каждого DNS-сервера, идущего через диспетчер
  ядра (по тегу сервера: через туннель или напрямую — до правил
  пользователя, T4), затем со списком D-72 — `dppass:split-quic` (UDP 443
  к сайтам списка → `block`) и `dppass:split-sites` (TCP →
  `dppass:direct-split`), только для входа TUN, затем правила пользователя по порядку с
  `ruleTag` = id; правила, перенесённые `AppLowering` на уровень
  VpnService, в ядро не попадают;
- `DnsEndpoint` проверяет адреса DNS без сетевых вызовов. `XrayDns`
  (D-207) компилирует политику обоих режимов, проверяет зарезервированные
  имена UDP и сохраняет маршрут каждого сервера. В конфигурации ядра
  по записи сервера на правило DNS в порядке правил
  (`finalQuery`, `skipFallback`), сервер по умолчанию — единственный
  запасной: имя видит только сервер первого сработавшего правила;
- вход TUN с распознаванием имени только для маршрутизации
  (`routeOnly`); `domainStrategy` с TUN — всегда `AsIs` (у соединения
  из TUN всегда есть адрес);
- журнал ядра выключен (D-11); полей, выключающих проверку
  сертификата, нет (T5);
- у исходящего `proxy` нет `sockopt`: имя сервера резолвит система вне
  туннеля, а не DNS ядра (D-29).

Ядро в процессе (D-25): мост Go `tools/xray/bridge` (одно ядро на
процесс, входы — TUN и, при раздаче, SOCKS с паролем на адресах раздачи
(D-51), хук `protect()` с отказом, закрывающим
путь, счётчики `proxy`) и экспорт JNI `tools/xray/jni` →
`libdppassxray.so`; в Kotlin — `XrayRuntime` (`JniXrayRuntime`) и
`XrayProxyEngine`. `TunInput` несёт `SocketProtector`
(`TunnelHandle.protect`, на Android — `VpnService.protect`).
Библиотеку собирает `tools/xray/native.py` из того же `tools/xray/go.mod`:
для APK — задача `:app` `xrayNative<Вариант>` (NDK из каталога, три ABI,
выравнивание 16 КБ), для хоста — шаг «Xray: мост и JNI», где тот же мост
проверяет `XrayJniTest` в JVM хоста. Всё — в одном процессе
приложения, мост fd → ядро — вход TUN Xray (D-30). Геоданные — свой
набор из dlc и DB-IP в APK, переносится в `noBackupFilesDir/geodata`,
обновляется с приложением (D-27). Объяснение решения берёт geosite и
geoip у того же набора: `XrayGeoResolver` → `XrayRuntime.geoMatch` →
`bridge.GeoMatch`, тот же сопоставитель, что у маршрутизатора Xray
(`docs/research/BACKEND_STRATEGY.md`, §7); ядро для этого не
запускается. Что на устройстве ещё не проверено — `TODO.md`.

Для Stop и отката запуска мост связывает локальный вход D-95,
встроенный UDP DNS и системный поиск с экземпляром Xray. После проверки
политики `withConnTracking` помечает их настройки во внутренней копии.
Фабрики в `tools/xray/bridge/session_features.go` сохраняют штатные
обработчики. Резолвер прекращает приём запросов, отменяет контекст
встроенного DNS и освобождает каналы через отдельный реестр. Системный
поиск не принимает отмену. Мост ждёт его до двух секунд и отбрасывает
поздний результат. На Windows привязки сокетов снимаются после возврата
последнего запроса даже при превышении этого срока. Для SOCKS5 закрытие
управляющего TCP завершает приём UDP до остановки диспетчера.
Оба механизма независимы от включения анализатора. Неподтверждённое
завершение сохраняет занятость ядра по D-199.
При сочетании UDP и системного DNS обёртка применяется к политике
с единственным окончательным выбором сервера для каждого имени.
До её установки `checkPolicy` запрещает автоматическое переназначение
системного DNS на шлюз TUN на всех платформах. [Границы проверки](research/UDP_DISPATCHER_RACE.md)
учитывают поведение системного поиска при остановке.

Компилятор проверяется на хосте самим ядром (`docs/TESTING.md`,
«Эталоны Xray»): `tools/xray` — модуль Go вне сборки Gradle, собирает
upstream `xray` и `dppass-xray-probe` из `tools/xray/go.mod`.
MTU и DNS-адрес TUN записаны и в `tunnel/`, и в `XrayBackend` (`engine`
от `tunnel` не зависит) — совпадение проверяет `XrayTunnelContractTest`.

## 7. Сеть

`network/` отвечает на вопрос «что сейчас пропускает эта сеть» (D-14).

**Пробы** (`ProbePlan.STANDARD`, от дешёвого к дорогому, отечественный
ориентир раньше зарубежного): CAPTIVE, DNS, TCP к отечественному; DNS,
TCP, TLS, UDP, BULK (передача > 32 КБ) к зарубежному у сети доставки; TCP,
TLS, UDP — ко второму зарубежному у другого поставщика (D-62), вперемежку
с первым. Перехват страницей входа прекращает прогон. Доступность TCP, TLS и
UDP в оценке — лучшее из двух зарубежных ориентиров.

**Исполнитель на сокетах** (`SocketProber`, D-60; сеть — `ProbeNetwork`:
на Android — сеть под туннелем, `app/NetworkCheck`). Ориентиры
(`Landmarks`): отечественный `ya.ru`, зарубежные `speed.cloudflare.com` и
`www.google.com` (D-62).
DNS — резолвером сети (только частные, служебные, нулевые адреса —
`DNS_TAMPERED`); TCP — соединение с 443; TLS — рукопожатие с платформенной
проверкой сертификата и имени (T5); UDP — QUICv1 Initial с SNI ориентира
(`QuicInitial`, RFC 9000/9001), прошло — любой ответ на наше соединение;
BULK — HTTPS 64 КБ, ≥ 32 КБ — прошло, встало после начала — `STALLED`,
ответ не 2xx — `INCONCLUSIVE`; CAPTIVE — сведения системы
(`NET_CAPABILITY_CAPTIVE_PORTAL`), своего HTTP-запроса нет. Запуск — по
кнопке «Проверить сеть» (экран «Проверка сети») и, пока туннель поднят,
после смены сети (D-67): `DPpassVpnService` слушает сети без VPN
(`NetworkCallback`), сеть под туннелем выбирает `UnderlyingNetworks.pick` →
`NetworkChangeChecks` (пауза 20 с, не больше 4 за час) → `NetworkCheck.run`;
проверка — одна за раз, выключатель — в настройках. Итог — на экран и в
журнал без адресов. В план идёт только белый список — мягко, через память
режима (D-64, §8).

В Android `ServiceNetworkWatch` (D-210) связывает колбэк с его
регистрацией. При потере сети наблюдатель вызывает
`NetworkChangeChecks.onNetworkLost`. Только текущая проверка той же
физической сети может обновить память режима и состояние сеанса.
При переподключении сохраняется срок ожидания из D-67, а новый
наблюдатель получает собственную проверку на остаток паузы.
`TunnelRestarts` под общим замком жизненного цикла отдаёт приоритет
ожидающим командам. Восстановление по D-113 сверяет поколение сети
до и после паузы, при входе под замок и при оценке попытки.

D-218 отделяет цикл восстановления Android (`ServiceRecovery`) от
управления VPN. Он хранит счётчик попыток вместе со снимком сети,
сбрасывает его при разрыве и снимает прежнее уведомление. Отсутствие
сети под замком запуска не завершает ожидание. На ПК `SessionRecovery`
учитывает пропажу сразу, даже если следующий опрос уже увидел сеть.
Обе оболочки отбрасывают результат после отмены восстановления.

**Замер через туннель** (D-61): `bridge.SpeedTest` → `XrayJni.nativeSpeedTest`
→ `XrayProxyEngine.speedTest` (`XraySpeed`, `SpeedReport`). Через исходящий
`proxy` ядра, одно TLS-соединение к `speed.cloudflare.com`: 10 малых запросов
(пинг — медиана, jitter — среднее модулей разностей соседних) и загрузка не
больше 25 МБ и не дольше 8 с. По кнопке на экране «Проверка сети», только с
поднятым туннелем; пока идёт замер скорости или проверка сети и 15 с
после (`network.QuietWindow`), наблюдатель сессии пробы не начинает, а
начатую не учитывает.
После замера — пауза с отсчётом на кнопке (`network.Cooldown`: 60 с, после
отказа 15 с); у проверки сети пауза — из бюджета проб (`ProbeBudget.waitForMillis`).
Время последнего байта загрузки отличает вставшие данные (L7) от медленного
канала: тишина ≥ 2 с до конца срока — «данные встали через N с».

Обычные пробы здоровья, прямого DNS и IPv6 привязаны к EngineSession
и к поколению Xray (D-209). Каждый запрос цепочки использует поколение,
сохранённое при старте. Остановка не ждёт сетевого обмена под блокировкой
сеанса. При переподключении результат старого запроса теряет силу.

Для пробы D-32 через DoH мост Xray запрашивает DNS-сообщение по
одноразовому соединению HTTPS. До проверки ID, вопроса и целостности
записей мост требует HTTP 200 и один тип `application/dns-message`
без сжатия. Пределы для заголовков и тела проверяются
[по отдельности](TESTING.md). Неверный ответ не подтверждает
работоспособность профиля и не вызывает переход на системный DNS.

Наблюдатель D-215 разделяет историю выбора серверов и подтверждение
сбоя подключения. `SessionSupervisor` ведёт в памяти статистику проб
только для текущего сеанса и поколения сети. При смене сети или режима
сбрасывается серия наблюдений, включая базовую задержку. Сохраняются
общий опыт, предел переключений и пауза. После сохранения модели
Android и Desktop повторно проверяют условия переподключения.

Для Android Xray TUN расписание `ServiceProbeSchedule` принадлежит
одному наблюдателю. При прямой смене сети колбэк заменяет ожидаемую
пробу заданием с поколением сети (D-224). Завершение старой пробы
не снимает новое задание. На время подтверждения отказа отложить
автоматический замер D-67 можно только в пределах 12 с сверх обычной
паузы. Решение о переподключении остаётся у `SessionSupervisor`.
Локальный прокси и путь через устройство раздачи сохраняют свой ритм.

**IPv6 через сервер** (D-66): `XrayProxyEngine.probeIpv6` (`XrayIpv6`) —
запрос DNS по TCP через исходящий `proxy` к адресам IPv6 Cloudflare и
Google, при отказе обоих — к IPv4 Cloudflare; не больше трёх проб по 5 с.
Раз за сессию, после удачной пробы наблюдателя и вне `QuietWindow`; итог —
`TunnelState.ipv6`, строка в «Почему этот сервер». Маршрут и DNS не
меняются.

**Бюджет** (`ProbeBudget`): к одному ориентиру — не чаще раза в 1,5 с,
всего — не больше 12 проб за 60 с. Проба, не допущенная бюджетом, —
`SKIPPED`, это не наблюдение о сети.

**Исход → доступность:** `SUCCESS` → OK; `STALLED`, `DNS_TAMPERED` →
DEGRADED; `SKIPPED`, `INCONCLUSIVE` или нет пробы → UNKNOWN; прочее →
BLOCKED. `SKIPPED` и `INCONCLUSIVE` в число проведённых проб не входят.

**Классификация** (`NetworkClassifier`; правила по порядку, первое
сработавшее решает; каждое срабатывание пишет строку в `evidence`):

| # | Условие | Класс | Уверенность |
|---|---|---|---|
| 1 | система сообщает: сети нет | `OFFLINE` | высокая |
| 2 | страница входа (по сведениям системы, D-60; в модели — HTTP перенаправлен) | `CAPTIVE` | высокая |
| 3 | отечественный ориентир не отвечает (и это известно), зарубежные DNS/TCP/TLS — ни одного OK/DEGRADED | `OFFLINE` | высокая, если зарубежные все BLOCKED, иначе средняя |
| 4 | отечественный доступен, зарубежные TCP и TLS — BLOCKED (у обоих ориентиров); DNS BLOCKED обязателен, только если зарубежный ориентир один (D-62) | `ALLOWLIST_LIKE` | высокая, если и DNS, и UDP BLOCKED, иначе средняя |
| 5 | проведено меньше 4 проб; или зарубежные TCP и TLS не проверены (пропуск бюджета — не вывод, 17.10.2026) | `UNKNOWN` | низкая |
| 6 | хотя бы один признак: зарубежный DNS не OK; TCP OK, а TLS нет; зарубежный TCP BLOCKED при живом отечественном; один зарубежный ориентир закрыт по TCP или TLS, другой открыт — закрыты адреса поставщика (L4, D-62); крупная передача остановилась; медиана задержки > 1500 мс | `DEGRADED` | высокая при ≥ 2 признаках, иначе средняя |
| 7 | иначе | `NORMAL` | средняя, если хоть одна зарубежная проба не проверена, иначе высокая |

Блокировка UDP при рабочем TCP — наблюдение (`udp = BLOCKED`), а не
класс: планировщик исключает UDP/QUIC-кандидатов, остальное работает.
Проверяется `NetworkClassifierTest` (`network/`) и корпусом условий
сети; изменение правил — изменение таблицы, тестов и корпуса вместе.

**Модель сети для тестов** (`network.simulation.SimulatedNetwork`,
тестовая фикстура `network`) — синтетические условия (`docs/TESTING.md`,
«Модель сети»), не снимки операторов.

## 8. Подключение

`ConnectionPolicy` (ориентиры первой версии, меняются по замерам):
до 4 кандидатов за подключение, пауза 2 с между попытками, проверка
здоровья — до 10 с, пауза кандидата после отказа — 30 с × 2ⁿ⁻¹, не
больше 30 мин.

`CandidatePlanner` (D-15): при `OFFLINE`/`CAPTIVE` попыток нет (вердикт
с причиной); исключаются неподдержанные ядром, неотмеченные при
`ALLOWLIST_LIKE` (D-13), UDP/QUIC при заблокированном UDP, кандидаты на
паузе. Порядок: выбор пользователя → last-known-good → здоровье (здоров,
не проверялся, отказывал) → **выученная устойчивость (D-44)** → штраф
TCP-потока, если режутся TLS или крупные передачи → приоритет → задержка,
если измерена (D-41) → id; соседние попытки — по возможности разных классов
транспорта. `HealthBook.lastGood()` — кандидат, который последним
**передал данные**, а не просто был активирован.

Режим сети (D-64): `RegimeMemory` (`connection/`, в памяти процесса)
помнит итог последней проверки сети и непрозрачный ключ сети;
`NetworkCheck.regime` отдаёт белый список, пока он свежий (30 мин) и в
той же сети. Сервис передаёт его в `DPpassCore.connect`, наблюдателю и
выбору замены (`degraded`) как `regime`. Режим сессии берётся заново при
смене сети и после проверки новой (D-67): наблюдатель меняет контекст опыта
(`SessionSupervisor.changeContext`). Всё — мягко: без исключений, а опыт
под списком (`StabilityModel` в его контексте, без переноса из других
сетей) стоит в порядке сразу после выбора пользователя. Подключился
сервер из `failingUnder(regime)` — режим опровергнут и забыт.

Задержка (D-41) — время установки TCP-соединения до сервера, только по
действию пользователя: `LatencyBook.measureAll` идёт по серверам по
одному с паузой 150 мс, тайм-аут 3 с, не больше 128 за прогон; UDP-серверы
(Hysteria2) не измеряются. `TcpLatencyProbe` (`network/`) — единственное
место вне ядра, где разрешается имя сервера; результат живёт в памяти
процесса и не сохраняется.

### 8.1. Адаптивная устойчивость (D-44)

`StabilityModel` учится на исходах попыток и проб здоровья (D-32) по паре
«грубый контекст сети, сервер» (`NetworkContext` — тип сети и класс
ограничения, без идентификаторов, T14). По каждой паре — затухающий
агрегат `StabilityStats`: надёжность Beta с априором и полураспадом
(нижняя граница доверия, пессимизм), SRTT/RTTVAR (RFC 6298), джиттер
(RFC 3550), EWMA «замерзаний», накопитель Пейджа — Хинкли (смена режима).
Оценка `0.55·надёжность + 0.25·джиттер + 0.12·задержка + 0.08·стабильность`
— устойчивость, не скорость. `TransportAdvisor` — один слой
(логистическая регрессия), переносит опыт класса транспорта на серверы
без своей истории. `CandidatePlanner` берёт оценку как сигнал порядка —
жёсткие исключения и выбор пользователя она не трогает.
`SessionSupervisor` (чистая логика) по потоку наблюдений решает
«держать/переподключиться» с гистерезисом и пределом переключений в час;
на устройстве его кормит `DPpassVpnService` пробами D-32, переподключение
не закрывает TUN. Хранение — `StabilityBook` в зашифрованном хранилище
(`adaptive/state`, D-19); повреждение — карантин (D-06).

Подтверждённая деградация (D-58) — `DPpassCore.degraded`: отказ в
`HealthBook` (сервер перестаёт быть «последним удачным» и уходит на
паузу) и ответ `Degradation` — переподключиться по плану, спросить о
замене выбранного пользователем сервера (`Ask`) или заменить его с
согласием заранее (`Switch`, тумблер «Автопереключение»). Замена —
первый кандидат плана без выбора пользователя; устройство раздачи (D-55)
и единственный сервер не заменяются.

Автопереключение выключено (D-113) — сервер сессии закреплён: выбранный
пользователем, в режиме «Автоматически» — тот, к которому подключились.
`DPpassCore.connect(…, pinned = true)` строит план из него одного; без выбора
пользователя сервис не подставляет другой. Пропажа системной сети —
не отказ сервера: пробы наблюдателя не делаются, журнал здоровья не пишется,
TUN остаётся. Сеть вернулась — `DPpassVpnService` восстанавливает соединение
с тем же сервером по расписанию `Recovery`; не вышло — уведомление
«Нет соединения с сервером» с предложением сменить (`DPpassCore.alternativeTo`).

Эксперимент с началом соединения (D-116) — только замер А/Б: `DesyncTrial`
(`connection/`) на каждую попытку компилирует план с `CompilePlan.desync`
(исходящий `dppass:exp-<вид>` и `dialerProxy` к нему) и запускает ядро без
TUN; приём делает мост (`tools/xray/bridge/desync.go`, обёртка над
стандартным набирателем Xray — хук защиты D-25 действует), счётчики —
`ProxyEngine.desyncCounters`. Обычное подключение приём не собирает.

Оболочка ПК (D-115) — то же: `ServerPin` закрепляет сервер сеанса,
`SessionWatch` раз в 2 с смотрит сеть ПК и при её пропаже кончает
наблюдение без пробы, а `DesktopSession` переходит в
`SessionStatus.Blocked` — ядро и туннель стоят, трафик мимо VPN не уходит.
`SessionRecovery` ждёт сеть и восстанавливает соединение тем же сервером:
проба через работающее ядро, затем ядро заново при прежнем TUN — где туннель
держит трафик без ядра (`DesktopTunnel.outlivesCore`: Linux да, Windows нет).
Три неудачи при живой сети — уведомление и в окне «Перейти на …»,
«Перезапустить подключение», «Подождать».

## 9. Хранение

`BlobStore` — «ключ → байты», ключ — сегменты `[a-z0-9._-]` через `/`
(без `..`). `FileBlobStore`: временный файл → fsync → `ATOMIC_MOVE`;
без атомарной замены — отказ, а не неатомарная запись.
`EncryptingBlobStore` (D-19): `1 | nonce(12) | AES-256-GCM(данные) | тег(16)`,
дополнительные данные — ключ записи; подмена или порча записи →
`STORAGE_CORRUPTED`.

Ключ данных — `WrappedKeyProvider` (`storage/`): конверт из 32 случайных
байт, обёрнутых неизвлекаемым ключом (`KeyWrapper`; на Android —
`KeystoreKeyWrapper` в Keystore), обёрнутый ключ — записью своего
`FileBlobStore` (атомарно). Отказ ключа — не порча записи, а свой код:
`STORAGE_DATA_KEY_UNAVAILABLE` (временный: ничего не записано, следующий
вызов пробует снова) или `STORAGE_DATA_KEY_LOST` (ключ-обёртки нет,
обёрнутый ключ испорчен, или его нет при существующих записях). Новый
ключ поверх существующих записей молча не создаётся; ключ, который не
удалось сохранить, не используется.

По D-211 ключ в памяти привязан к конкретному конверту. Повторный
доступ сверяет конверт без повторной расшифровки в Keystore. При
создании проверяется обратное преобразование ключа до записи конверта.
Обычное удаление защищено той же проверкой, что и запись.
Для файловых хранилищ замок операции выбирается по нормализованному
пути каталога ключей и действует в одном процессе. Сброс сохраняет
полную копию и проверяет отсутствие новых записей после обращения
к платформе, прежде чем снять старый конверт.

Сохранённое не затирается непрочитанным: `ActivationService` пишет,
только когда состояние прочитано (или повреждённое отложено в
карантин); иначе активация и откат отказывают с причиной, а перед
следующей записью чтение повторяется. Выход при утрате ключа —
`DPpassCore.resetStorage()` действием пользователя (`StorageReset`):
сначала создаётся и сверяется полная копия записей и доступного конверта
в `lost/<время>/` (D-204). Для архива к восьми сегментам ключа можно
добавить два сегмента префикса. Затем очищаются исходные записи,
последним снимается прежний конверт. Ошибка перечисления записей при
отсутствии конверта означает временную недоступность. В интерфейсе — кнопка
«Сбросить хранилище…» с подтверждением в окне любого отказа, где в цепочке
причин `STORAGE_DATA_KEY_LOST` (`StorageLost`); такой итог восстановления
при запуске показывается сразу.

Одиночную запись активации (D-216) проверяем тем же чтением, что
и отдельную запись настроек. `ActivationCodec` отвечает за формат
документа. `ActivationStore` сверяет байты до публикации и не запускает
карантин при проверке записи. Если результат не подтверждён,
`ActivationService` требует обычного восстановления перед следующим
изменением, включая откат и запись истории отказов.

При обновлении подписки журнал `activation/subscription-undo` (D-205)
содержит прежнюю активацию и контрольные суммы старой и новой пары.
Если на диске обе старые или обе новые записи, восстановление оставляет
их на месте. Если записана только новая активация, восстановление
проверяет неизменность журнала, возвращает прежнюю активацию и сверяет
обе записи перед удалением журнала. Неизвестное сочетание блокирует запись.
D-212 применяет ту же проверку пары до обновления состояния в памяти.
Перед второй записью проверяем первую, прежнюю книгу и принадлежность
журнала операции. Решение о фиксации или откате принимается по
повторно прочитанным данным. При неподтверждённом результате книга
перечитывается после восстановления. Удаление журнала проверяется
отдельно.

Для изменения согласия на списки, маршрутизацию и DNS поставщика
у применённой подписки D-213 требует подтверждения обеих записей.
При включении маршрутизации ответ относится к исходному снимку
активации и книги. Изменение списков и отвязка используют текущую
политику пользователя без записи в `settings/policy`. Для отдельной
записи книги также проверяется её содержимое после записи.

Фоновая загрузка по D-39 возможна только при совпадении активной
конфигурации с последней принятой ревизией в книге. Сверяются ID
подписки, номер ревизии источника и контрольная сумма. Номер активации
может измениться при правке политики пользователя. После отката к иной
ревизии интервал сохраняется, но до ручного применения нет ни срока
следующей загрузки, ни запроса к поставщику. Это состояние видно на
Android и ПК. У восстановленного офлайн-снимка сохраняется отдельное
правило явного выбора интервала.

Ручное и фоновое обновления фиксируют снимки книги и активации
до запроса. Сеть не удерживает блокировки. Если за время загрузки
пользователь откатился или выбрал другой документ, запоздалый ответ
не должен заменять его выбор или обновлять метаданные прежней ревизии.
При успешной проверке без изменения серверов сдвигается время проверки.
Отказ, случившийся до неё, остаётся в истории и исчезает с карточки
подписки. Экран и расписание используют один признак актуальности отказа.

При совпадении времени карантин сохраняет отдельные копии и проверяет
содержимое записей до подтверждения успеха.

Записи: `activation/state` — состояние активации документом
`dppass.activation` v1 (записи активной и предыдущей конфигурации,
сами конфигурации в полном виде, история до 32 записей). Если в паре
«ревизия и конфигурация» отсутствует одна часть, указан неверный статус,
предыдущая ревизия осталась без активной или нарушена кодировка UTF-8,
весь документ отправляется в карантин. Нечитаемая запись истории пропускается с
находкой `STORAGE_CORRUPTED` и местом; без читаемого `next_revision`
счёт ревизий продолжается после самой поздней записи, а не с 1;
`subscriptions/state` — подписки (`SubscriptionCodec`, версия 4:
источник — адрес или встроенный список, интервал автообновления,
последняя удача и отказ, признак «имя задал пользователь», D-53;
профиль маршрутизации поставщика, прежний профиль и согласие на его
списки, D-94); `settings/policy` — политика пользователя
(`dppass.policy` v3, D-38, D-93, D-94); `settings/local-proxy` —
подключение без VPN (`dppass.local-proxy` v1, D-95: включено ли, порт,
логин и пароль; не читается — карантин, режим выключен, пароль новый);
`settings/share` — раздача туннеля
(`dppass.share` v3, D-110, D-217). Для сервера, основного клиента
и каждого гостя нужен отдельный ключ SS2022. При порче, повторе ключа
или старом формате v1/v2 сохраняем исходник в карантине, создаём новые
ключи и выключаем раздачу. В `settings/relays` храним устройства раздачи
(`dppass.relays` v2, D-110), их имена, адреса или шлюз, порты и ключи.
Нечитаемый список попадает в карантин и заменяется пустым.
`settings/analyzer` — анализатор соединений (`dppass.analyzer` v1,
D-106: включён ли, «Сохранять уникальные соединения»; не читается —
карантин, оба выключены); `connections/unique` — журнал уникальных
соединений (`dppass.connections` v1, D-106: приложение, адрес, порт,
сеть, число подключений, начало последнего; не больше 50 000 строк; не
читается — карантин, журнал пуст);
`quarantine/<вид>-<время>.data` и `.reason` — то, что DPpass хранил и не
смог прочитать (D-06); `lost/<время>/…` — отложенное сбросом хранилища.

## 10. Диагностика

Контракт (D-22):

- `FailureKind` — категория для пользователя («что сломалось»,
  18 значений: сеть, DNS, разбор, формат, проверка, возможности ядра,
  компиляция маршрутов, проверка ядром, запуск ядра, TUN, сервер, TLS,
  аутентификация, здоровье, загрузка подписки, подписка, хранение,
  внутренняя). Набор закрыт и мал.
- `DiagCode` — стабильный код с категорией и серьёзностью по умолчанию.
  **Коды не переименовываются и не удаляются, только добавляются**: по
  именам написаны ожидания корпуса и будут написаны переводы сообщений.
- `Diagnostic` — код, серьёзность, сообщение без секретов, путь в
  документе (`$.profiles[0].port`), причины (`causes`), сводка исключения
  (`ErrorSummary`: тип и отредактированное сообщение, без стека).
- `Outcome<T>` — `Success(value, находки)` или `Failure(находки ≥ 1
  ошибки)`; `then`/`map` складывают находки шагов, ничего не теряя.

Журнал: `Logger` пишет события «имя + поля»; строковые поля проходят
`Redactor` до приёмника, `Secret` становится меткой, явно безопасное —
`Safe`. `Redactor.STANDARD` убирает UUID, пути и учётные данные ссылок,
пары «секретное имя = значение», длинные токены; `STRICT` (для отчёта,
который пользователь кому-то отдаёт) — ещё IP и имена хостов: в ссылках и
в тексте ошибок Go и Xray (`lookup <имя>`, `wanted to match <имя>`,
`tcp:<имя>:443`); имена типов и кадры стека остаются. Отчёт
`DiagnosticReport` собирается локально и при выводе ещё раз проходит
`STRICT` (D-12).

Журнал на устройстве (D-26): `TeeLogSink` отдаёт событие кольцу в
памяти (`LogHistory` — источник отчёта) и `FileLogSink` — файлу в
`noBackupFilesDir/log`, который пишется в фоне (очередь с пределом,
части по 1 МиБ, начало сеанса, прошлый сеанс). `CrashRecord` — запись
о падении: синхронно, мимо выключателя. `LogExport` — текст для буфера
обмена: падение, начало и хвост сеанса в пределах ~120 тыс. символов,
`STRICT`; журнал в файл выключен — текущий сеанс из кольца памяти (D-54).

## 11. Android-слой

`app/` (D-17, D-19): `AppGraph` — единственное место, где Android
встречается с ядром (хранилище в `noBackupFilesDir`, Keystore, ядро Xray —
`XrayCompiler` и `XrayProxyEngine` поверх `libdppassxray` из APK, набор
геоданных — перенос в `noBackupFilesDir/geodata`, `PlatformTraits` по версии API).
Библиотека не загрузилась или не той версии — каждый вызов ядра отвечает
`BACKEND_NOT_AVAILABLE` с причиной. `DPpassVpnService` — foreground
`specialUse`, уведомление; поднимает TUN и подключает ядро (§3.4),
останавливается действием «Остановить», при `onRevoke` и в `onDestroy`
(уборка — в области процесса `AppGraph.scope`); пока туннель поднят —
наблюдатель сессии (D-44) снимает пробу D-32 и при подтверждённой
деградации переподключает, не закрывая TUN; о сбое выбранного сервера
спрашивает `ServerSwitch` — уведомлением канала «Смена сервера» с кнопками
«Перейти» и «Остаться» (действия сервиса `SWITCH_SERVER`, `KEEP_SERVER`) и
карточкой экрана «Подключение» (`TunnelState.offer`), на заблокированном
экране — без имён и кнопок (D-58, T9). `AndroidTunnelProvider` — `TunnelSpec` → `Builder`;
адреса — `InetAddress.getByAddress` (без DNS). `MainActivity` —
интерфейс (D-34): одна `Activity` с `FLAG_SECURE`, экраны — классы
`Screen` пакета `app.ui` на встроенных Views, логика экранов без Android —
`ui/Presentation.kt`, `ui/Explain.kt` и `ui/PullGesture.kt` (тесты на
хосте в `app/src/test`); виды и TalkBack на телефоне — `app/src/androidTest`
(`DeviceTestRunner`, свой `Instrumentation`, D-75). В «Серверах» протяжка вниз — тот же замер
задержки, что по кнопке (`PullToRefresh`, D-70). В журнале у сервера
код (`s1.…`), а не имя: поиск в «Серверах» находит и по коду, а в
«Почему этот сервер» код виден у каждой попытки.
Экраны «почему» (этап 4): «Почему этот сервер» — план D-15 последнего
подключения с исходами попыток (сервис кладёт его в `TunnelState.plan`) и
план следующего (`DPpassCore.plan`); «Почему этот маршрут» — ответ
`DPpassCore.explain` по активной конфигурации с правилом политики по его
постоянному id (D-38), локальные сети — по `TunnelSpecBuilder.LAN`;
«История активаций» — записи D-07 с источником, суммой и шагом отказа. Окна диалогов и
нижних листов — `FLAG_SECURE` через `Ui.secure`, критичные элементы —
`filterTouchesWhenObscured` (T9, T13, D-47). Состояние туннеля
для экранов и уведомления — `TunnelState` (одно на процесс, его меняет
только сервис); выбранный сервер и автопереключение — `AppPrefs`, сервис
ставит выбранный первым в план (D-34) и заменяет его только с согласия
пользователя (D-58). Уведомление сервиса — состояние, сервер и кнопка
«Отключить»; на заблокированном экране — без имени сервера (T9). `DPpassApplication` первым делом
включает журнал устройства `DeviceLog` (D-26): файл в фоне, запись о
падении; наружу журнал уходит только кнопкой «Копировать журнал» (D-47:
автокопии нет), переключатель журнала — в оболочке. Личность установки
(`applicationId` и ярлык) у личной сборки случайна (`AppIdentity`, D-47);
пространство имён кода — всегда `com.dpsmpx.dppass`. Манифест и сетевые настройки
проверяет `check_manifest.py`; API модулей ядра — `check_android_api.py`;
собранный APK, в том числе нативный код (только `libdppassxray.so` трёх
ABI, несжатая, выровнена по 16 КБ), — `check_apk.py`.

## 12. Время, потоки, детерминизм

- Время — `Clock` (`Clock.SYSTEM` на устройстве, `ManualClock` в
  тестах и `cli`); ожидание — переданной функцией `pause`, в тестах
  она двигает `ManualClock` без сна (D-21).
- Корутины: `suspend` на границах ядра, проб, проверки здоровья и
  загрузки; `withTimeoutOrNull` для проверки здоровья; `runBlocking` —
  только в `cli`.
- Состояние активации меняется только через `commit` после успешной
  записи: что не сохранено, то не активировано.
- Планировщик, классификатор, нормализация и компилятор детерминированы:
  одинаковый вход даёт одинаковый результат (проверяется тестами).

## Целевая архитектура C1–C10 по D-221

[План выпусков](direction/ROADMAP/DELIVERY.md) разделяет проектирование
при S2 и перенос кода после 0.9.2. Следующая схема задаёт требования
к будущим контрактам. Описание работающих модулей выше сохраняет силу.

Интерфейс передаёт типизированный профиль менеджеру подключений.
Политика определяет допустимые пути. Модель ранжирует доступные варианты.
Менеджер передаёт план выбранному исполнителю, получает состояние,
статистику и подтверждение освобождения ресурсов. Общие службы отвечают
за владение TUN, DNS, защиту сокетов и смену сети. Исполнители могут
работать в процессе, отдельно или в собственном пакете при наличии допуска.

| Этап | Результат и проверяемый контракт |
|---|---|
| C1 | Для Xray, Hysteria 2, V2Fly, WireGuard, локального DPI, ROOT и B5 описать владельцев ресурсов и зависимости от платформы |
| C2 | Единый жизненный цикл запуска, отмены, отзыва и остановки. До подтверждения освобождения TUN новый владелец не допускается |
| C3 | Разделить протокол, транспорт, защиту и маршрут. Проверить чтение и запись без потерь, запрещать молчаливую подмену параметров |
| C4 | Проверять возможности профиля для версии движка и ОС до подключения. Интерфейс и компилятор читают одну матрицу |
| C5 | Согласовать открытие защищённых сокетов, начальное разрешение имён и DNS туннеля. При отказе защиты завершить попытку |
| C6 | Планировщик отбрасывает запоздалые ответы старой сессии и сети, сохраняет пользовательский маршрут при восстановлении |
| C7 | Общие измерения привязаны к версии, исполнителю, профилю и сети. Ошибка чужой сессии не обучает модель |
| C8 | Повторить эталонные конфигурации и U1–U10, проверить Stop, отзыв и аварийное завершение каждого исполнителя |
| C9 | Подтвердить состав, права распространения, происхождение, подпись, обновление и возможность отключения каждого модуля |
| C10 | Сопоставить результаты с 0.9.2 по платформам. Зафиксировать отклонения, совместимость и проверенный способ возврата |

До кода каждого этапа записать решение, тесты контракта и границы
совместимости. Переносить по одному пути с возможностью возврата
к прежнему исполнителю по явному выбору. Автоматический переход на
прямой маршрут при отказе исключён.

### C1–C5. Контракт подготовки входов D-222

| Граница | Владелец и условие |
|---|---|
| C1 | Android и Desktop выбирают интерфейсы и TUN. Сервисы локального прокси и раздачи владеют подтверждёнными настройками |
| C2 | Оркестратор владеет созданным сеансом до приёмки. Устаревший сеанс останавливается в контексте, защищённом от отмены |
| C3 | Снимок входов живёт только на время попытки и не входит в сериализуемый профиль сервера |
| C4 | Проверка актуальности применяется и к обычному запуску, и к запуску с фаерволом. Отмена исключает автоматический переход к другому кандидату |
| C5 | Сверка не открывает сокеты и не читает диск. Защита сокетов и политика DNS остаются у действующего исполнителя |

Проверки до и после асинхронных операций не гарантируют отсутствия
краткого открытия порта внутри запуска. Немедленный отзыв уже работающего
входа и полный контракт владения исполнителями требуют отдельной проверки.
