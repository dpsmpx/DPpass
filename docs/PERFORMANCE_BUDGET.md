# Бюджет производительности DPpass

Срез на **4 октября 2026** (конец этапа 1). Что DPpass ограничивает
сам, сколько это стоит на хосте и что будет измерено на устройстве.

## 1. Принцип

- **Пределы — в коде, а не в надежде.** Всё, что приходит извне
  (документ, подписка, правила), ограничено до разбора; превышение —
  отказ с кодом (`DOCUMENT_TOO_LARGE`, `DOCUMENT_TOO_DEEP`,
  `SUBSCRIPTION_TOO_LARGE`, `LIMIT_EXCEEDED`), а не долгая работа (D-05, угроза T6 в
  `docs/SECURITY_MODEL.md`).
- **Хост — ориентир, не порог.** Время на хосте и на телефоне
  различается в разы; замеры хоста (§3) показывают порядок величин и
  ловят регрессии «в разы». Пороги — на устройстве (§4, этап 3 в
  `docs/direction/ROADMAP/03-device.md`).
- **Ориентиры меняются по замерам**, а не наугад (D-15): новое значение
  предела — вместе с замером, который его обосновывает.

## 2. Пределы в коде

| Что | Предел | Где | Тест |
|---|---|---|---|
| Документ конфигурации | 1 МиБ | `ConfigLimits.maxBytes` | `ConfigLoaderTest`, `FuzzTest.hugeAndDeepDocumentsAreRejectedQuickly` (`DOCUMENT_TOO_LARGE`) |
| Вложенность JSON документа | 32 | `ConfigLimits.maxDepth`; разбор останавливается, не дойдя до дна | `JsonTest.depthIsBoundedWithoutStackOverflow`, `FuzzTest.hugeAndDeepDocumentsAreRejectedQuickly` (`DOCUMENT_TOO_DEEP`) |
| Профили в документе | 512 | `ConfigLimits.maxProfiles` | `ConfigLimitsTest.profilesUpToLimitPassOneMoreIsRejected` |
| Правила маршрутизации | 4096 | `ConfigLimits.maxRules` | `FuzzTest.ruleLimitsAndDuplicatesStayFast` (4097 правил — `LIMIT_EXCEEDED` быстрее 2 с) |
| Значения во всех правилах | 100 000 | `ConfigLimits.maxRuleValues` | `ConfigLimitsTest.ruleValuesUpToLimitPassOneMoreIsRejected` |
| Тело подписки | 2 МиБ | `FetchPolicy.maxBytes` | `SubscriptionUpdaterTest` (`SUBSCRIPTION_TOO_LARGE`) |
| Записи подписки | 1000; остальные не читаются (`SUBSCRIPTION_ENTRY_SKIPPED`) | `FetchPolicy.maxEntries` | `PayloadLimitsTest.entriesUpToLimitAreReadTheRestAreSkippedLoudly` |
| Загрузка подписки | 20 с | `FetchPolicy.timeoutMillis` (соединение и чтение; в `HttpsSubscriptionFetcher` — от 1 до 120 с) | `HttpsSubscriptionFetcherTest.timeoutIsSetForConnectAndReadWithinBounds` (значение, границы и отказ по сроку; сам срок отсчитывает JDK) |
| Подписок в приложении | 64; адрес — 2048 символов, имя — 64 | `SubscriptionService.MAX_SUBSCRIPTIONS`, `MAX_URL`, `MAX_NAME` | `LimitsTest.subscriptionsUpTo64`, `LimitsTest.subscriptionUrlUpTo2048NameUpTo64` |
| Обновление по расписанию | задание раз в час; подписка — по своему интервалу (по умолчанию 12 ч); после отказа — не раньше чем через 30 мин; только активная | `SubscriptionJobService`, `UpdateSchedule` (D-39) | `UpdateScheduleTest.intervalsFailuresAndOff` |
| Обновление по расписанию на ПК | пока открыто окно: первая проверка через 1 мин, дальше — к сроку, от 1 мин до 1 ч; сеть — только при сроке | `SubscriptionAutoUpdate` (D-77) | `SubscriptionAutoUpdateTest.waitIsUntilDueButBetweenAMinuteAndAnHour`, `SubscriptionAutoUpdateTest.loopFirstChecksAfterAMinuteThenByDue` |
| Напоминание о конце подписки (D-76) | один будильник Android — на ближайшее напоминание; по разу на порог и срок; пропущенные — одно, не залп; порогов — до 5, каждый до 60 дней | `ExpiryReminders`, `ExpiryAlarms` | `ExpiryRemindersTest.onTimeIsAlarmLateIsOneNotificationNotABurst`, `ExpiryRemindersTest.thresholdsAreBounded` |
| Импорт (буфер, файл, «Поделиться») | 1 МиБ | `ImportClassifier.MAX_BYTES` | `ImportClassifierTest.plainHttpAndOversizedTextAreRefusedWithReason` |
| Картинка с QR (D-65) | файл — 32 МиБ; после уменьшения — не больше 2048² пикселей (степень двойки, с запасом на округление) | `QrImage.MAX_FILE_BYTES`, `QrImage.sampleSize`, `QrPicture` | `QrImageTest.sampleSizeKeepsPixelsWithinTheLimit` (уменьшение; чтение файла с пределом — на устройстве) |
| Приложения в политике | 1000 | `UserPolicy.MAX_APPS` | `LimitsTest.policyAppsUpTo1000` |
| Проверка задержки | по одному серверу, пауза 150 мс, тайм-аут 3 с, не больше 128 за прогон | `LatencyBook` (D-41) | `LatencyBookTest.measuresTcpOneByOneAndSkipsUdp` |
| Обновление уведомления туннеля | раз в 2 с и только при включённом экране | `NotificationPace`, `DPpassVpnService` (D-40) | `TrafficMeterTest.notificationUpdatesEveryTwoSecondsOnlyWithScreenOn` (правило; что система показывает обновления с этой частотой — на устройстве) |
| Опрос интерфейсов раздачи | раз в 5 с, только пока раздача включена и туннель поднят; новый интерфейс — после двух опросов подряд | `DPpassVpnService.SHARE_POLL_MILLIS`, `TetherInterfaces.shouldReconnect` (D-51) | `TetherInterfacesTest.goneInterfaceReconnectsAtOnceNewOneAfterTwoPolls` (решение; период — на устройстве) |
| История активаций | 32 записи | `ActivationStore` | `LimitsTest.activationHistoryKeepsLast32` |
| Пробы сети | 1 на ориентир за 1,5 с; не больше 12 за 60 с; бюджет один на процесс; проверка — 11 проб (D-62), следующая — когда уложится в бюджет, отсчёт на кнопке | `ProbeBudget`, `NetworkCheck` (D-60), на ПК — `DesktopNetworkCheck` (D-79) | `ProbeBudgetTest` (механизм — на своих параметрах) |
| Проверка после смены сети | через 20 с после последней смены, не больше 4 за час; бюджет проб — общий с кнопкой, одна проверка за раз | `NetworkChangeChecks`, `DPpassVpnService` (D-67), на ПК — `NetworkWatch` (D-80) | `NetworkChangeChecksTest`, `NetworkWatchTest.atMostFourChecksPerHour` |
| Опрос сети на ПК | раз в 2 с, пока туннель поднят: чтение `/proc/net/route`, без сети | `NetworkWatch.POLL_MILLIS` (D-80) | обзор кода |
| Разбиение ClientHello к серверу (если включено) | части 40–80 байт с паузой 1–3 мс: ClientHello ~1,7 КБ — ~30 частей, ~60 мс к каждому соединению с сервером | `XrayCompiler.SPLIT_LENGTH`, `SPLIT_INTERVAL` (D-68) | `TestClientHelloGoesInPiecesThroughSplitDialer` (части и чтения; время — на телефоне) |
| Одна проба на сокетах | соединение и чтение — 5 с; крупная передача — 64 КБ, прошло при 32 КБ, не дольше 10 с; QUIC — одна датаграмма 1200 байт | `SocketProber`, `QuicInitial` (D-60) | `SocketProberTest` (механизм — на сроках 0,7 и 1,5 с) |
| Замер через туннель | 10 малых запросов; загрузка не больше 25 МБ и не дольше 8 с; весь замер — не дольше 25 с; один за раз, только по кнопке; следующий — через 60 с (после отказа — 15 с), отсчёт на кнопке; наблюдатель сессии молчит во время замера и проверки сети и 15 с после | `XraySpeed`, `NetworkCheck` (D-61) | `TestSpeedTestStopsAtTimeLimit` (срок загрузки), `XraySpeedTest` (итог), `CooldownTest` (пауза), `QuietWindowTest` (окно тишины) |
| Проба IPv6 через сервер (D-66) | раз за сессию после удачной пробы наблюдателя, до трёх попыток при «не понять»; в попытке — не больше трёх запросов DNS по 5 с; не во время своих замеров | `XrayIpv6`, `DPpassVpnService.IPV6_TRIES` | `XrayIpv6Test` (порядок и предел проб) |
| Кандидаты за подключение | 4, пауза 2 с между попытками | `ConnectionPolicy` | `CandidatePlannerTest`, `OrchestratorTest` |
| Проверка здоровья | 10 с | `ConnectionPolicy.healthTimeoutMillis` | `LimitsTest.healthCheckThatNeverAnswersFailsTheAttemptAtTimeout` (значение; механизм — на сроке 50 мс) |
| Пауза кандидата после отказа | 30 с × 2ⁿ⁻¹, не больше 30 мин | `ConnectionPolicy` | `CandidatePlannerTest.backoffExcludesUntilItExpires` |
| Один вход fuzz | < 2 с | `FuzzTest` | каждый прогон hostcheck |

Предел без теста — долг (`TODO.md`): сам предел в коде есть, но
регрессия в нём (снятая проверка, неверное сравнение) пройдёт незамеченной.

Смена предела — правка этой таблицы в том же изменении; предел
формата документа (размер, глубина, число правил) — ещё и
`docs/CONFIG_FORMAT.md`.

## 3. Замеры на хосте

Команда — `dppass-cli bench --rules N` (`cli/`): синтетический документ
с N правилами `domain_suffix` (по два значения), один профиль Trojan+TLS;
разбор с проверкой, компиляция фиктивным ядром, 20 000 решений
`RouteEvaluator` на именах, не совпадающих ни с одним правилом (до
индекса D-89 — худший случай: перебирались все правила). Три прогона
подряд; прогрев JIT — только у разбора.

Хост: Intel Xeon 2,1 ГГц, 4 ядра, OpenJDK 21.0.11, Linux; 25 октября 2026,
с индексом правил (D-89).

| Правил | Документ | Разбор + нормализация + проверка | Компиляция (mock) | Решение маршрутизации |
|---|---|---|---|---|
| 200 | 17 КиБ | 5–6 мс | 13–15 мс | 0,79–0,85 мкс |
| 2000 | 173 КиБ | 70–77 мс | 28–29 мс | 1,1–1,3 мкс |
| 4096 (предел) | 358 КиБ | 569–677 мс | 39–42 мс | 1,4–1,8 мкс |

До индекса (4 октября 2026, Xeon 2,8 ГГц): решение — 7,1 мкс на 200
правилах, 117–125 мкс на 2000, 248–265 мкс на 4096.

Что из этого следует:

- **Решение маршрутизации почти не зависит от числа правил доменов**
  (D-89): правила с точными именами и суффиксами берутся из индекса по
  меткам имени, перебираются только кандидаты по порядку. Правила с
  подстрокой и geosite проверяются всегда — их много в документе, и
  решение снова станет линейным по ним. Трафик маршрутизирует ядро
  (`docs/ARCHITECTURE.md`, §5); `RouteEvaluator` объясняет решения и
  сверяет компиляторы.
- **Разбор документа на пределе — полсекунды на хосте**; на телефоне
  ожидается кратно дольше. Разбор и активация не идут в главном потоке
  интерфейса (этап 4); порог — на устройстве.
- Повтор замера — та же команда; результат записывается сюда с датой и
  машиной, старая строка заменяется (история — в git).

## 4. На устройстве

Пороги, которые ставятся на этапе 3 по замерам на устройствах (дата,
модель, версия Android); до этого — не обещаются.

| Метрика | Почему важна | Когда |
|---|---|---|
| Время от «подключить» до первых данных | заметно пользователю; зависит от плана кандидатов и проверки здоровья | этап 3 |
| Память процесса с туннелем | Go-ядро плюс JVM; процесс сервиса убивается системой при нехватке | этап 2–3 |
| Батарея в простое с туннелем | постоянная работа сервиса | этап 3 |
| Разбор и активация документа на пределе правил | §3: полсекунды на хосте | этап 3 |
| Размер APK по ABI | нативное ядро — основная часть размера. Замер 4 октября 2026 (хост, `check_apk.py` на debug APK): `libdppassxray.so` без сжатия — arm64-v8a 34,3 МиБ, armeabi-v7a 33,1 МиБ, x86_64 36,6 МиБ; APK с тремя ABI — 105,7 МиБ; без библиотек других ABI — arm64-v8a 36,0, armeabi-v7a 34,9, x86_64 38,3 МиБ. Выпуск — APK на ABI (D-28). Набор геоданных (D-27) в APK — замер 5 октября 2026: 24,5 МиБ без сжатия, в APK — около 5,9 МиБ на каждый APK; APK одного ABI с ним — arm64-v8a 41,9, armeabi-v7a 40,8, x86_64 44,2 МиБ. **Предел APK одного ABI — 46 МиБ** (замер плюс запас; до набора был 40; `check_apk.py`, `ABI_APK_BUDGET_MIB`) | этап 2 — замер и предел; APK по ABI — этап 5 |
| Холодный запуск приложения | расшифровка ключа хранилища, чтение состояния активации | этап 3 |


### Повторяемый сбор ресурсов (этап 3 / A8)

На ПК с авторизованным ADB: `python3 tools/device/sample_device_resources.py --scenario subscription --samples 60 --interval 30 > subscription.json`. Повторить при сопоставимой нагрузке, сети и состоянии экрана с `idle`, `local-vpn`, `root-socket` или `root-packet`. Сценарий — метка оператора, а не автоматически подтверждённый режим. Сбор только читает состояние: PSS основного процесса, доступные RSS/swap PSS, уровень батареи, внешнее питание и доступный счётчик заряда всего устройства. ROOT helpers не входят в PSS приложения; заряд не является измерением потребления DPpass. В отчёт не входят PID, serial или сырые dumpsys. При смене PID, неоднозначном выводе или отсутствии обязательного измерения серия отвергается; измерения между отсчётами не гарантируются. Не более 120 отсчётов и одного часа запланированного интервала. Для сравнения батареи использовать сопоставимые длительные серии без внешнего питания; USB ADB может питать устройство. Пороги и фактические результаты ещё не установлены.


### Сводка серий замеров

`python3 tools/device/summarize_device_resources.py idle.json subscription.json local-vpn.json --compare-baseline > summary.md` формирует Markdown-таблицу (до 20 серий). Порядок файлов задаёт порядок строк; при явном `--compare-baseline` первая серия служит базой для разницы медианы PSS, одинаковый SDK обязателен, сопоставимость устройства и нагрузки устанавливает оператор. RSS и swap PSS показываются только при наличии измерений во всех отсчётах. Изменения заряда всего устройства показываются по конечным отсчётам лишь для серии от пяти минут, одинаковой шкалы и без внешнего питания во всех отсчётах; скорость расхода не экстраполируется. Входной JSON ограничен, проверяются схема, счётчики, порядок времени и согласованность PSS. Это анализ замеров, не подтверждение функциональной или физической приёмки.


### Монотонные этапы запуска Android

Событие `app startup_phase` содержит только фиксированную категорию `phase`, `elapsed_ms` и `restore_requested` (для ACTIVITY_RESTORE). ACTIVITY_SHELL — вход onCreate до завершения showTab, не первый кадр; GEODATA_PREPARE и ENGINE_LOAD — завершённые вызовы подготовки (включая возвращённые ошибки); GRAPH_BUILD — полная сборка графа при создании экземпляра, включает вложенные этапы; ACTIVITY_GRAPH_WAIT — время получения графа в IO, может включать ожидание другого владельца или быстрый доступ к кэшу; ACTIVITY_RESTORE — вызов восстановления либо пропуск (restore_requested=false), не доказательство успешной активации; ACTIVITY_GRAPH_RENDER — установка графа и синхронный changed(), не отрисованный кадр. События могут повторяться при пересоздании Activity, не суммировать вложенные интервалы. Отменённая или незавершённая фаза не имеет записи. Не добавляются пробы, идентификаторы или периодические опросы. Время холодного старта от запуска процесса, время до первых данных и физические пороги пока не подтверждены.
