# DPpass

Клиент прокси/VPN для Android с собственной моделью конфигурации,
маршрутизации и подписок, рассчитанный на сети с ограничениями
(`docs/research/RUSSIA_NETWORK_RESTRICTIONS.md`).

**Стабильный выпуск** — [0.9.1](https://github.com/dpsmpx/DPpass/releases/tag/v0.9.1).
**Открытый предрелиз** — [0.9.2-rc.3](https://github.com/dpsmpx/DPpass/releases/tag/v0.9.2-rc.3)
для Android, Linux и Windows. [RC5](https://github.com/dpsmpx/DPpass/actions/runs/49757417659)
для Android ARM64 — отдельная подписанная тестовая сборка.

## План до 1.0.0

[Реестр выпусков и легенда](docs/direction/ROADMAP/DELIVERY.md) разделяет
готовые функции, эксперименты и будущие версии. В 0.9.2 приоритет имеют
сохранность данных, подключение и безопасное обновление. Далее идут
общие интерфейсы ядра, дополнительные движки, [сквозная проверка UDP](docs/direction/ROADMAP/UDP.md),
адаптация, защищённая раздача и персональный сервер. Для двух последних
направлений продолжается отдельная приёмка.

## Стабилизация 0.9.2

- [План S1–S10](docs/direction/ROADMAP/STABILIZATION_0_9_2.md) и
  [текущие задачи](TODO.md) описывают работу до стабильного выпуска.
- [Инструкция по проверке](docs/TESTING.md) и
  [результаты RC2 на API 32](docs/research/field-logs/2026-12-13-rc2-api32.md)
  разделяют локальные тесты и испытания на устройстве.
- [Матрица совместимости](docs/direction/BACKEND_SUPPORT.md) описывает
  поддерживаемые профили. Основной клиент использует Xray-core 26.11.9
  (D-24, D-25) и встроенные геоданные (D-27).
- [Единый локальный движок](docs/direction/LOCAL_DPI_ENGINE.md)
  для VpnService и ROOT проходит отдельную физическую приёмку A8.

В исходниках после RC2 [фильтр сайтов для взрослых](docs/research/ADULT_CONTENT_FILTER_2026-12-13.md)
включён по умолчанию для Xray на Android и Desktop. Для распознанных
доменов используется локальный список. Фильтр не проверяет отдельные
публикации и трафик вне Xray.

## Прогресс

Ниже учитываются исходные семь этапов. Готовность отдельных выпусков и B1–B5 отражена в реестре выше.

Раздел строит `tools/hostcheck/readme_progress.py` из плана, критериев
выхода этапов, журнала решений, `TODO.md` и аудитов; hostcheck
проверяет, что он не отстал от документов.

<!-- progress:begin -->
<!-- Строит tools/hostcheck/readme_progress.py из docs/direction/ROADMAP/, docs/direction/DECISIONS.md,
     TODO.md и docs/audits/ — руками не править: правится источник, потом запускается скрипт. -->

Выполнено этапов: **3 из 7**; следующий — этап 3, «Устройство: хранение, подписки по сети, пробы сети, жизненный цикл».

| Этап | Суть | Состояние | Критерии выхода |
|---|---|---|---|
| 1 | Основание: исследование, решения, ядро на JVM, фиктивное ядро, проверки | **выполнен (4 октября 2026)** | 8 из 8 |
| 2 | Реальное ядро: Xray за границей `ProxyEngine`, туннель на устройстве | **выполнен (17 октября 2026)** | 4 из 4 |
| 3 | Устройство: хранение, подписки по сети, пробы сети, жизненный цикл | в работе | 0 из 3 |
| 4 | Интерфейс продукта | **выполнен (31 октября 2026)** | 2 из 2 |
| 5 | Выпуск | в работе | 1 из 2 |
| 6 | Linux: оболочка для ПК с туннелем TUN (D-74) | в работе | 3 из 4 |
| 7 | Windows: оболочка для ПК с туннелем Wintun (D-97) | в работе | 3 из 4 |

- **Решения** (`docs/direction/DECISIONS.md`): принято 222, из них частично или полностью заменено 11; отложенных вопросов — 9.
- **Задачи и долги** (`TODO.md`): открыто 124: ближайшая очередь по D-221 — 7, фильтр контента для взрослых (D-202) — 2, повторные испытания RC3 и следующих кандидатов — 4, b1–B5 и стабилизация 0.9.2 — 2, проверка медиаконтента Zapret2 VpnService (D-119) — 10, следующее (этап 2) — 3, подписки Remnawave (цель автора) — 2, анализатор соединений (D-106) — 1, linux — этап 6 (D-74) — 20, windows — этап 7 (D-97) — 5, на устройстве — 60, после 0.9.2 — 7, исследования — 1.
- **Аудиты:** `docs/audits/INITIAL_ARCHITECTURE_AUDIT.md` (4 октября 2026); `docs/audits/MODULARITY_2026-12-13.md` (13 декабря 2026); `docs/audits/S1_INTEGRATION_0_9_2.md` (12 декабря 2026); `docs/audits/S5_HTTPS_SOURCE_POLICY.md` (16 декабря 2026); `docs/audits/SECURITY_REVIEW_0.7.48.md` (31 октября 2026); `docs/audits/SECURITY_STABILITY_AUDIT_0.5.0.md` (6 октября 2026).
<!-- progress:end -->

## Чем DPpass отличается

- **Конфигурация видна и принадлежит пользователю.** Подписка не
  меняет поведение клиента без согласия: директивы поставщика (смена
  адреса подписки, скрытие настроек, DNS, маршрутизация) отмечаются и
  не применяются; ссылки, скрывающие конфигурацию от пользователя, не
  поддерживаются (D-11).
- **Смысл не меняется молча.** Собственный формат и модель (IR), не
  поля конкретного ядра; то, что нельзя выразить без потери смысла, —
  ошибка с путём в документе, а не «ближайшее похожее» (D-05, D-06).
- **Смена конфигурации — транзакция.** Новая конфигурация становится
  активной только после всех проверок; при отказе остаётся прежняя,
  при «подключено, но данные не идут» — откат к последней рабочей
  (D-07). Подписка — версионированный объект (D-08).
- **Подключение объяснимо.** Сеть оценивается по пробам с бюджетом,
  без залпов (D-14); план кандидатов детерминирован и ограничен, у
  каждой попытки и каждого исключения есть причина (D-15).
- **Честные пределы.** DPpass не создаёт путь, которого нет в сети:
  если сеть похожа на белый список, используются только точки входа,
  отмеченные как доступные из такой сети, а без них клиент прямо
  говорит, что нужно (D-13).
- **Без телеметрии.** Ни аналитики, ни отчётов о падениях, ни
  идентификаторов устройства — даже по просьбе поставщика подписки
  (D-12). Секреты не попадают в журнал и отчёт (D-11).
- **Свой код.** Код, тексты и значки других клиентов не копируются;
  у каждой зависимости записаны лицензия и происхождение (D-20).
  Для локального DPI-движка 0.9 разрешена ограниченная интеграция
  проверенных MIT-компонентов Zapret2/ByeDPI с сохранением уведомлений
  и учётом происхождения (см. план миграции).

## Устройство

Логика — в модулях на чистом Kotlin/JVM, которые собираются и
проверяются без Android SDK; Android-приложение (`app/`) и `cli` —
оболочки над одним и тем же ядром (D-02).

```
             app/ (Android)     cli/ (JVM)
                      \          /
                      connection/          активация, план, подключение, отчёт
    ┌──────────┬───────────┼───────────┬──────────┐
  engine/  subscriptions/  tunnel/   network/   storage/
    └──────────┴───────────┘           └──────────┤
          config/      формат, IR, проверка         │
          routing/     маршрутизация и DNS          │
          core/        IP, строгий JSON, Clock  ◄───┘
          diagnostics/ коды, Outcome, Secret, журнал
```

Модули, их границы и потоки данных — `docs/ARCHITECTURE.md`; формат
документа конфигурации — `docs/CONFIG_FORMAT.md`.

## Сборка и проверка

Нужно: JDK 21, Python 3.11+; для модуля `app` и проверки APK — Android
SDK с платформой 36 и build-tools (`ANDROID_HOME` или `sdk.dir` в
`local.properties`); для проверки компилятора самим Xray — Go 1.21+
(toolchain и модули он скачивает и сверяет сам по `tools/xray/go.mod`).
Без SDK ядро собирается и тестируется, модуль `app` просто не
подключается.

```sh
./gradlew build                     # ядро и все тесты
tools/hostcheck/run.sh --quick      # быстрые проверки без сборки
tools/hostcheck/run.sh              # всё, что можно на этой машине
tools/hostcheck/run.sh --full       # полный набор с Android SDK, NDK и Go
```

Тестовые наборы, корпус регрессий и fuzz описаны в [TESTING.md](docs/TESTING.md).

GitHub Actions запускает согласованные проверки (D-118, D-122).
Сценарии `zapret2-signed-preflight.yml` и `alpine-android.yml` собирают и
проверяют подписанные Android APK. Для полного hostcheck на выбранной
ветке запустите `zapret2-auto-regression.yml` с `full_hostcheck=true`.
Артефакт `full-hostcheck-report` содержит результат и SHA проверенного
коммита. Условия слияния и физической приёмки описаны в [PROCESS.md](docs/PROCESS.md).

## Попробовать на хосте

`dppass-cli` проводит весь конвейер — разбор, проверку, активацию,
маршрутизацию, план и подключение — на фиктивном ядре и синтетической
модели сети, без обращений в сеть (`docs/TESTING.md`, «Модель сети»):

```sh
./gradlew :cli:installDist
cli/build/install/dppass-cli/bin/dppass-cli check tests/data/configs/valid-multi.json
# ACTIVATED revision=1 profile=reality-1 …
cli/build/install/dppass-cli/bin/dppass-cli route tests/data/configs/valid-multi.json --domain www.example.ru
# DIRECT (ru-direct): правило ru-direct
cli/build/install/dppass-cli/bin/dppass-cli connect tests/data/configs/valid-multi.json --condition ALLOWLIST_LIKE
# CONNECTED via domestic-relay
```

Остальные команды (`classify`, `plan`, `subscription`, `export`,
`report`, `bench`) — `dppass-cli` без параметров.

## Документы

| Что | Где |
|---|---|
| Решения (D-NN) и отложенные вопросы | [`docs/direction/DECISIONS.md`](docs/direction/DECISIONS.md) |
| План по этапам | [`docs/direction/ROADMAP/README.md`](docs/direction/ROADMAP/README.md) |
| Рамки и правила исследований | [`docs/direction/RESEARCH_SCOPE.md`](docs/direction/RESEARCH_SCOPE.md) |
| Исследования (датированные факты) | [`docs/research/`](docs/research/) |
| Архитектура | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| Формат конфигурации | [`docs/CONFIG_FORMAT.md`](docs/CONFIG_FORMAT.md) |
| Модель безопасности | [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md) |
| Тестирование | [`docs/TESTING.md`](docs/TESTING.md) |
| Бюджет производительности | [`docs/PERFORMANCE_BUDGET.md`](docs/PERFORMANCE_BUDGET.md) |
| Процесс, проверки, зависимости | [`docs/PROCESS.md`](docs/PROCESS.md) |
| Лицензии и происхождение | [`docs/legal/THIRD_PARTY_MATRIX.md`](docs/legal/THIRD_PARTY_MATRIX.md), [`docs/PROVENANCE.md`](docs/PROVENANCE.md) |
| Аудиты | [`docs/audits/`](docs/audits/) |
| Текущие задачи и долги | [`TODO.md`](TODO.md) |

Правила для всех, кто меняет код и документы, — людей и ИИ-ассистентов:
[`CLAUDE.md`](CLAUDE.md).

## Лицензия

Все права защищены — `LICENSE` (D-96; текст — из DPmetaApp,
`DPmetaApp:D-47`). Лицензии сторонних компонентов —
`docs/legal/THIRD_PARTY_MATRIX.md`; копия DP Verify в `tools/dpv/` — по
лицензии DP Verify (`docs/PROVENANCE.md`, §8).
