# DPpass 0.9.2 · проверка интеграции S1

Дата: **12 декабря 2026**. Срез [84cee0d2](https://github.com/dpsmpx/DPpass/commit/84cee0d2badbb1af5137d4f3da6344da15519fbc)
из [PR #200](https://github.com/dpsmpx/DPpass/pull/200) до исправлений S1.
[План стабилизации](../direction/ROADMAP/STABILIZATION_0_9_2.md) задаёт условия допуска.

## Что входит в историю

[Таблица всех ссылок](S1_REFS_84cee0d2.tsv) содержит полные SHA.
Для каждой ссылки поля `only_84cee0d2` и `only_ref` дают число коммитов
только на соответствующей стороне по `git rev-list --left-right --count`.
`same` означает равенство, `ancestor` обозначает строгое вхождение в историю.
Состояние PR на GitHub учитывается отдельно от достижимости по Git.

| Источник | Всего | Тот же SHA | Предки | Вне истории |
|---|---:|---:|---:|---:|
| Ветки (216 разных SHA) | 236 | 1 | 206 | 29 |
| PR #1–208 | 208 | 1 | 199 | 8 |
| Тег v0.9.1 | 1 | 0 | 1 | 0 |

- Получены все `refs/heads/*` и `refs/pull/*/head` через Git.
  Список PR сверен с GitHub за три выборки по дате создания (100 + 100 + 8).
  Слиты 171, закрыты без слияния 36, открыт только #200.
  У #191–199 проверены и предки, и комментарии со ссылкой на #200.
- [От main](https://github.com/dpsmpx/DPpass/compare/ff53b04c7af7c6c948e8860df6147cb350c43d47...84cee0d2badbb1af5137d4f3da6344da15519fbc)
  накоплено 380 коммитов. [От v0.9.1](https://github.com/dpsmpx/DPpass/compare/08f8891b6d08e6f213e2ddb150038536cda6a87a...84cee0d2badbb1af5137d4f3da6344da15519fbc)
  добавились 23 коммита, 63 файла изменены. Это B5.61–80, изменение
  импорта WireGuard и два изменения документации. Сохранены версия 0.9.1 и код 175.
- Все восемь расходящихся PR совпадают с вершинами учтённых веток.
  У 29 ссылок 25 разных вершин. В сумме вне истории 162 разных коммита.
  Сравнение `git log --no-merges -p --no-renames` через `git patch-id --stable`
  охватило 161 коммит против 1889 в рабочей истории. Исключены файлы
  поставки APK, ZIP и tar.gz из независимых веток. Совпало 14 патчей,
  для 147 точной пары нет. Единственное слияние `640eece8` имеет то же
  дерево, что его второй родитель `6f03d3b3`.
- Поле `matched_patches` относится к коммитам конкретной ссылки.
  Одинаковые коммиты нескольких веток учитываются в каждой строке.
  Совпадение патча само по себе не доказывает наличие функции в пакете.

## Решения для всех расходящихся веток

Обозначения в первой колонке совпадают с `disposition` в таблице.
Для групп с общей историей проверена разница от общей базы до вершины.
См. также [предыдущие сверки](../direction/BRANCH_INTEGRATION_2026-11-27.md).

| Группа | Решение и проверяемый результат |
|---|---|
| delivery | Шесть независимых историй поставки. Сохранить дистрибутивы и контрольные суммы в исходных ветках. В apk-0.5.0 есть старый генератор ключа Termux, в apk_debug есть копия скрипта подписи, в linux_debug есть PKGBUILD. Генерация другого ключа несовместима с обновлением. Скрипты той поставки и старые бинарники в новый пакет не переносятся. |
| pr34 | Оба интервала 4000–30000 мс из `a252aba6` есть в `SessionRecoveryTest` модуля `desktop`. Остальные правки обслуживали разовую сборку PR #34. |
| signing | `008b7811` совпадает с `d8467563`. В `tools/release/resign-apk.sh` сохранены выбор JKS/PKCS12 по содержимому и пароль хранилища по умолчанию. |
| device · #14 | В [TODO](../../TODO.md) сохранён полевой результат D-26 за 4 октября. Старые счётчики задач и пример ранней оболочки утратили актуальность. |
| geodata · #19 | `93635531` совпадает с `7c723c58`. Прежний пробел с сочетаниями атрибутов закрыт в текущем формате геоданных. Контроль через `GeodataTest` и корпус `limited-backend-xray-geosite-attrs`. |
| dialog · #39 | `0c5cd048` совпадает с `8a0bb861`. В `SettingsScreen.kt` диалог показывается до `Ui.secure(dialog)`. |
| formatter | Из 133 файлов Kotlin в `9b192160` у 128 совпадает содержимое в `a7db4ad6`, у пяти согласованы правки. Временный workflow не нужен. Текущий критерий D-63 сохраняется. |
| rc15, rc16 | Изменялись workflow доставки Desktop, продвижение черновика и номер Android. Эти действия привязаны к старым кандидатам. Для новой поставки действует S10. |
| alpha | Шесть выпусков 0.7.54. Переводы и исправление QUIC есть в истории. Текущее разделение выбранной стратегии и принудительного TCP проверяет `XrayCompilerTest`. Старые номера, эмулятор и сценарии публикации привязаны к alpha. |
| alpine · #36 | Альтернативный порт терминала. Вариант Alpine содержит `AlpineTerminalActivity`, `AlpineFiles` и тесты `AlpineArgsTest`, `AlpineCommandHistoryTest`. Полная совместимость ANSI и интерфейс пакетов старого порта не подтверждены. Сохранить эксперимент отдельно, проверить границы поставки в S9. |
| doh · #43 | Для Quad9 есть HTTP/2 в `zapret2_dns_probe.go` и проверка `TestQuad9StyleDoHHTTP2ExchangeOnVerifiedPinnedSocket`. [Перебор всех A-записей и отчёт статусов](../research/ZAPRET2_QUAD9_HTTP2_FULL_RRSET_2026-11-23.md) остаются отдельным экспериментом. В S9 сверить сценарии с текущей матрицей DPTS. |
| components · #49 | [Исходные измерения](../research/field-logs/2026-11-23-mobile-youtube-component-split.md) сохранены. Сценарии DPTS и журнал различают проверку компонентов и воспроизведение. Старое управление AUTO из проб не переносится. В `DptsLearningTest` проверен отказ `duplicate_probe_identity`. Полевое сравнение остаётся в S3. |
| fallback · #50 | [Старый отчёт](../research/2026-11-23-youtube-multiservice-fallback-quic-metrics.md) содержит отдельный резерв для хоста и счётчики QUIC. Их паритет с текущим AUTO не доказан. В S3/S9 сверить срок действия результатов и метрики, не подменять современный протокол отчёта. |
| dpts · #56 | Действуют `DptsScript` и `DptsLearning` с собственными тестами. [Ранний интерпретатор](../research/DPTEST_SCRIPT_V1_2026-11-24.md) имеет иной язык, набор методов и правила обучения. В S9 сверить нужные операции с каталогом, второй интерпретатор не включать. |

## Реестр текущих функций и ограничений

В таблице указаны точки проверки в исходниках. Для Kotlin приведены
модуль и имя файла или класса. Тест в таблице указывает способ проверки.
Фактические результаты относятся только к SHA соответствующего запуска.
Состав вариантов Android задан в [app/build.gradle.kts](../../app/build.gradle.kts).
Содержимое подписанного APK 0.9.2 и доступность функций на устройстве
предстоит подтвердить в S9–S10.

| Источник и функция | Реализация и регрессия | Поставка и открытое условие |
|---|---|---|
| S2 · `295bf272`, `2b988eb2` · владелец туннеля и завершение JNI | `tunnel/TunnelOwner`, `tools/xray/bridge/callback_gate.go`, `TunnelOwnerTest`, `callback_gate_test.go` | Общий код и Android. На телефоне нужны Stop, revoke и повторный Start при ошибке очистки. |
| S2 · `11973e2f`, `e4a63396` · восстановление | `connection/Activation`, `app/StorageRecoveryGate`, `StorageRecoveryTest`, `StorageRecoveryGateTest` | Общая активация и Android Keystore. Проверить потерю ключа и прерывание записи при обновлении. |
| S3 · #191, #192 · выбор AUTO и снимок | `tools/xray/localdpi/auto.go`, `app/ConnectScreen`, `LocalAutoSnapshot`, `auto_test.go`, `DptsAutoSnapshotTest` | Android VPN и ROOT. На каждом исполнителе нужна физическая A8. |
| S3 · #194, #195 · проверка ROOT | `app/RootPidfdCleanup`, `RootSocketRuntime`, `NetworkComparison`, `RootPidfdCleanupTest`, `NetworkComparisonTest` | В сравнении недоступная подписка явно исключается. Проверить оба ROOT-режима на устройстве с подходящим ядром. |
| S3 · #199 · время обучения | `connection/StabilityBook` сохраняет метку в V2 и читает старый заголовок. Проверка в `StabilityBookTest`. | Общий код Android и Desktop. Проверить перенос и повторный запуск с реальными данными. |
| S4 · #199, #202, #203 · частичный импорт | `subscriptions/ExternalOutbounds`, `ClashYaml`, `ExternalOutboundsTest`, `ClashYamlTest` | Общий код. Один бюджет записей и пути ошибок. Границы диалектов описаны в [матрице](../direction/BACKEND_SUPPORT.md). |
| S4 · `45866b5f` · WireGuard | `subscriptions/WireGuardImport`, `WireGuardImportTest`, `WireGuardExternalImportTest`, `core/Address.kt` | Общий импорт в Xray. Один peer и полные маршруты. Двусторонний UDP и DNS на устройстве открыты. |
| S4 · `1c6ca3bd` · V2Fly | `engine/V2FlyCandidateCompiler`, `app/V2FlyTunOwner`, одноимённые тесты | Android debug `.v2fly`, release отключён. Проверить TUN, остановку процесса, лицензии и отдельные платформы. |
| S5 · `c24ded9f`, `e4a63396` · зашифрованный архив | `connection/PortableSubscriptionArchive`, `PortableArchiveFlow` в app и desktop, `PortableArchiveCipherTest`, `PortableArchiveFileTest` | Android и Desktop. Проверить SAF, импорт старого архива и откат при отказе записи. |
| S6 · #201, `15cf7b92` · профили и фаервол | `connection/ServiceProfiles`, `ServiceProbeScheduler`, `ServiceProfilesTest`, `ServiceFirewallControllerTest` | Общая политика Android и Desktop. Автоадаптация локальна. Проверить сохранение запретов после смены сети. |
| S7 · `9bf5d172`, `f12b54a8` · точка доступа | `app/RootHotspotController`, `RootHotspotDiagnosticsScreen`, `RootHotspotNeighborEvidenceTest`, `RootHotspotDeviceTests` | Эксперимент ROOT выключен в release. Отдельная раздача D-51 сохраняется. Нужен гостевой клиент и проверка потери VPN. |
| S8 · #204–208, B5.61–80 · персональный VPN | `app/PersonalVpnClientScreen`, `PersonalVpnRunOwner`, `connection/PersonalVpnRelaySession`, `PersonalVpnRunOwnerTest`, `PersonalVpnRelaySessionTest`, `PersonalVpnRecoveryCoordinatorTest` | Android debug с отдельным идентификатором, release отключён. Нужны обе роли, смена сети и очистка ресурсов. V2Fly и этот вариант взаимно исключаются. |
| S9 · #196, #197 · экранные проверки и журнал DPTS | `alpine-android.yml` передаёт библиотеку JNI хоста. `app/DptsMediaField`, `DptsMediaFieldPathTest`, `DptsMediaFieldTest` | Android, чтение старых журналов. Нужна проверка воспроизведения на устройстве. |
| S9 · `e15206f` · Desktop | `desktop/DesktopSession`, `SessionRecoveryTest`, `WindowsShareInterfacesTest`, `LinuxShareInterfacesTest` | Пакеты Windows и Linux. Ветка `ci/dp-windows` на срезе уже дошла до `2b988eb2`, он в истории. Проверить установку обоих пакетов. |
| S10 · #193 · миграция | [Проверка обновления RC6](../../tools/device/verify_rc6_migration.py) и `test_verify_rc6_migration.py` | Инструмент хоста. Для 0.9.2 требуется проверка обновления с 0.9.1 с сохранением данных. |
| #198 · программа B1–B5 | [План продукта](../direction/PRODUCT_1_0.md) и матрица бэкендов | Описание требований. Решение о допуске каждого режима остаётся за S2–S10. |

## Проверка состава RC2 от 13 декабря 2026 г.

Исходный коммит [cab24d4c](https://github.com/dpsmpx/DPpass/commit/cab24d4c1921fc652e5130f07a84b64f0c37b366)
содержит [исследование распространения](../research/DISTRIBUTION_AND_RUSTORE_2026-12-13.md).
Дерево PR `a26fc12c` совпадает с деревом этого коммита.
[Подписанный кандидат](https://github.com/dpsmpx/DPpass/actions/runs/49095614466)
и [два отладочных варианта](https://github.com/dpsmpx/DPpass/actions/runs/49090287965)
проверены по BUILD_SOURCE, SHA-256, apksigner и aapt. Все три APK
имеют версию 0.9.2-rc.2 (177), ABI arm64-v8a и автотест v2 (D-198).

| Пакет | Библиотеки в lib/arm64-v8a | SHA-256 APK |
|---|---|---|
| com.dpsmpx.dppass | libdppassxray.so | `e4e125c91300dbedf1ffc005c371768bb36ef9f09b249c0ad9ca634e24b02f4c` |
| com.dpsmpx.dppass.personalvpn | libdppassxray.so, libdppasspersonalvpn.so | `f571a00efafe437bf57deddbdef3280cc3706f5dd76f2fa63069bb57a08b24ec` |
| com.dpsmpx.dppass.v2fly | libdppassxray.so, libdppassv2fly.so | `63ca57f5fc1677152e6e1b57ed8b49534e7bbaf91b2e0badc759b468f7daffdc` |

Подпись основного пакета совпадает с RC1. Вывод aapt по AndroidManifest.xml
отличается только versionName и versionCode. У обоих debug-вариантов
сменился сертификат, обновление поверх соответствующих RC1 невозможно.
Хеши и размеры worker совпали с манифестами. Во всех трёх пакетах есть
ресурсы root-packet, root-pidfd и root-socket с проверенными SHA-256.
Наличие файлов не подтверждает работоспособность на устройстве.
Открыты физическая приёмка, лицензии и проверка обновления с данными.
Изменения остановки Xray (D-199) сделаны после сборки этих файлов.

## S4. Проверка разделения APK после RC8

Проверка состава из [автотеста](../TESTING.md) выполнена на JVM для
четырёх существующих ARM64 APK. Для каждого файла проверены основной
набор библиотек и оба экспериментальных варианта. При проверке каждого
варианта использовалось соответствующее ему имя пакета. Для debug-варианта
указывался разрешающий флаг. Тем самым проверялось, что одно различие
в составе файлов уже отделяет варианты друг от друга.

| APK | Единственный принятый вариант | SHA-256 APK |
|---|---|---|
| [0.9.1](https://github.com/dpsmpx/DPpass/releases/tag/v0.9.1) | основной | `7cdeb7e8360b06825c9e75b5208c84ed4174021ac1cf0c0115081dd7e986cc2a` |
| [RC8](https://github.com/dpsmpx/DPpass/actions/runs/52286732168) | основной | `ff44004b2882831bde356286b1be8a7b7ec1aa382f8fd7a94188004cb680fc34` |
| [CI PR #200](https://github.com/dpsmpx/DPpass/actions/runs/52454737779), V2Fly | .v2fly | `7d642c1b6c449d9958a1a7ce32cac426bbee8ead597df82d70fbb899d66f8457` |
| Тот же CI, Personal VPN | .personalvpn | `d119ce99e2bdf202a66b19944b5df48c02fe3fd952632cd861f2a983d4ab7637` |

Два debug APK относятся к проверке `15bae7db`, основной RC8 собран
отдельно из `a5c8e6f7`. Проверялся ZIP, включая манифесты worker и пути
библиотек. Проверки подписи, извлечённых файлов, загрузки библиотек
и запуска на физическом устройстве имеют отдельные критерии.
Сборочные ограничения и раздельные идентификаторы пакетов сохранены.

## Найденные регрессии

1. В [отчёте сборки](https://github.com/dpsmpx/DPpass/actions/runs/48995605307)
   на `45866b5f` одна ошибка `spacing-between-declarations-with-annotations`
   перед тестом заголовка CONF. В `84cee0d2` есть также два пробела в конце
   строки даты исследования, обнаруженные `format.text`.
2. В общем разборе IPv6 адрес `2001:db8:192.0.2.1::1` превращался в
   `2001:db8:c000:201::1`. Принимались цифры Unicode. Исправление
   ограничивает IPv4 последними 32 битами и группы IPv6 символами ASCII.
   Добавлены проверки `AddressTest`, обычного и base64 CONF в
   `WireGuardImportTest` и [случай корпуса](../../tests/data/subscriptions/wireguard-invalid-ipv6.txt).
   Действительные смешанные адреса с сокращением и без него остаются допустимы.

Полный CI исправленного коммита, физическая приёмка и проверка пакетов
учитываются отдельно. До выполнения этих условий выпуск остаётся закрыт.
