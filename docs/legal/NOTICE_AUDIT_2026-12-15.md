# Аудит лицензионных уведомлений — 15 декабря 2026

База: `aa7905725b89a553baf42a681d479ae1ff2ca7cd` (PR #211).
Интеграция `8804c212355ec27a7440f7bf66583472bf392beb`:
[10/10 PASS](https://github.com/dpsmpx/DPpass/actions/runs/49602612381),
в том числе full-hostcheck, Go, portable Windows и debug candidates.
PR #211: [DPTS](https://github.com/dpsmpx/DPpass/actions/runs/49609273880)
и [Desktop](https://github.com/dpsmpx/DPpass/actions/runs/49609274334) PASS.
Не переносить эти результаты на новый SHA.

| Область | Проверка исходников | Открытый вопрос |
|---|---|---|
| JVM | 5 строк §1.1; Apache-2.0, NOTICE ZXing и SnakeYAML | Сверить все фактические JAR/DEX и оригинальные copyright/NOTICE; D8/R8 синтетические классы |
| Xray и Go | 57/57 модулей go.mod совпадают с версиями §1.7; 56 строк попадают в общий консервативный каталог, плюс отдельная строка Xray и Go runtime | Точный linked module set по ABI/платформе; дополнительные LICENSE/NOTICE/PATENTS и подкаталоги, смешанные лицензии; не считать весь граф фактическим составом APK |
| Геоданные | 2 источника, MIT dlc и CC BY 4.0 DB-IP; отдельный NOTICE | Проверить оригинальные тексты и атрибуцию готовой сборки |
| DPI | Запакованные Zapret2/ByeDPI/native localdpi: отдельные LICENSE/SOURCE | Сверить бинарники и полные тексты по закреплённым исходникам |
| Alpine | PRoot GPL-2.0-or-later, talloc LGPL-3.0-or-later, musl MIT, LLVM exception указаны в NOTICE; rootfs package database теперь даёт список пакетов | Оригинальные тексты, copyright, соответствующие исходники и build scripts; проверить на реальном rootfs, не только фикстурах |
| V2Fly | MIT основной модуль; CI получает отдельную лицензионную инвентаризацию по worker SHA/ABI | Отдельный audit ZIP не в APK, корневые notices не определяют все лицензии; интегрировать подтверждённые уведомления и проверить каждый модуль до допуска |
| Personal VPN | Использует закреплённый граф Xray; отдельный worker | Проверить фактически linked модули и уведомления именно worker |
| Windows/Linux | 4 строки §1.9 Windows, NOTICE пакета; runtime/legal и Wintun LICENSE локально | Проверка реально собранных пакетов и всех вложенных текстов; Linux JDK системный, не считать его частью пакета |

Изменения: проверка точного имени, версии, лицензии, отсутствия дубликатов,
существования непустых нумерованных текстов и обязательной атрибуции,
контроль наличия дополнительных notices в APK, автоматическое перечисление
Alpine пакетов из базы внутри закреплённого rootfs. Desktop показывает
локальные файлы runtime/legal Windows, а не только java.base/LICENSE.
Никаких новых зависимостей или сетевых загрузок для этого контроля.

Проверено локально: 11/11 Python unittest на синтетических данных,
Python 3.13.5, файлы `e4f5db1213b16f92d3315783b15fe31f3eb43db3` и
`5ea0fd20b3abedb26a3d981d20a1969bdc4a2b29`.
Это структурный контроль, не автоматическая классификация лицензий
и не правовое заключение. Реальные APK/desktop/rootfs новой ревизии
не собраны локально. GitHub-hosted CI обязателен, DP не используется.


## Продолжение аудита

PR #211 на 8ac7c81: [Desktop](https://github.com/dpsmpx/DPpass/actions/runs/49619729090),
[DPTS](https://github.com/dpsmpx/DPpass/actions/runs/49619729824),
[Go/portable Windows](https://github.com/dpsmpx/DPpass/actions/runs/49619729276) — PASS.
В последнем workflow full-hostcheck и v2fly-android-candidates были
пропущены согласно фильтру целевой ветки; это не подтверждает сборку APK.

Сборщик Go ранее брал только первый LICENSE. Теперь сохраняются также
корневые NOTICE, COPYING, COPYRIGHT, PATENTS и варианты LICENSE в
детерминированном порядке, включая Go runtime и Xray. Ограничены размер
и тип файла; недопустимый UTF-8, NUL, пустой текст и симлинки отклоняются.
Текст дополнительного уведомления одного модуля не используется как
общая Apache-лицензия для Maven. Подкаталоги, исходники copyleft-компонентов
и лицензии Alpine/V2Fly ещё не прошли полную проверку.

## Уведомления V2Fly на 21 декабря 2026

Для [исходного APK aa0a63d4](https://github.com/dpsmpx/DPpass/actions/runs/50707148844)
сверены три ELF с отчётами по ABI и
[закреплённым реестром](../../tools/v2fly/observed_modules.json).
После нормализации пробелов пять полных текстов отсутствовали в общем
каталоге. Вариант V2Fly теперь получает собственный каталог с указателями
на каждый файл, включая совпадающие тексты. Результат проверки корневых
лицензий относится к следующим 16 позициям реестра.

| Текст в исходниках | Компоненты | Что сохранить |
|---|---|---|
| MIT | V2Fly, adrg/xdg, dgryski/go-metro, quic-go, seiflotfy/cuckoofilter | Тексты с уведомлениями правообладателей |
| BSD-3-Clause | Go, golang/protobuf, miekg/dns, golang.org/x/{crypto,net,sys,text}, google.golang.org/protobuf | Условия и отказ от гарантий, отдельные COPYRIGHT и PATENTS при наличии |
| Apache-2.0 | pires/go-proxyproto, riobard/go-bloom, v2fly/ss-bloomring | Полный текст лицензии и применимые уведомления |

Предварительно на Linux с Go 1.27.1 проверены каталоги пакетов и их
родители до корня каждого модуля для `GOOS=android CGO_ENABLED=1`,
`go list -deps ./dppass-worker`. Варианты arm64 и arm включили по 358
пакетов, amd64 — 359. Для пакетов Go из `src/vendor` использован их
фактический путь в GOROOT. Тексты LICENSE и PATENTS в этих каталогах
совпали с уже учтёнными по SHA-256. В `crypto/internal/boring/LICENSE`
дополнительные условия относятся к объектам BoringSSL. У всех трёх
вариантов выбраны `doc.go` и `notboring.go`, список SysoFiles пуст.

Это предварительная сверка именованных файлов, без проверки каждого
заголовка исходников и внешней линковки NDK. До допуска по D-18 проверить
также происхождение кода MetroHash, упомянутого в лицензии go-metro,
вложенные атрибуции и условия распространения. Статус `not-approved`.

Локально: 6/6 unittest Python 3.13.5 на временных каталогах;
Git blobs b943845918bd76ecfe964b70e8dfbf9eb373d790 и
db566f99ca9bca0799146c895bee01b254e4f6f0 соответствуют проверенным файлам.
Новая ревизия требует полного CI; DP не используется.

## Модули Xray в Android JNI на 31 декабря 2026

Источники — [архивы модулей](../../tools/xray/go.sum), временный граф
[кандидата](../../tools/xray/testdata/candidate/run.py) и метаданные
[шести сборок JNI](../research/XRAY_LOCAL_WORKER.md#сборка-jni-для-android).
Воспроизведение описано в [TESTING](../TESTING.md#проверка-следующей-версии-xray).
Для каждой библиотеки сверяем `go version -m -json` с `go.sum` своей
версии и с `go list -deps -buildmode=c-shared -tags=localdpi_native ./jni`
при тех же ABI, API и компиляторе NDK. Затем проверяем корень модуля,
каталоги выбранных пакетов и все каталоги между ними.

На каждом ABI по 49 внешних модулей. Семь из 56 строк общего каталога
не обнаружены в этих библиотеках — brotli, circl, btree, x/time,
wintun, wireguard/windows и gVisor. Они остаются в общем каталоге.
Версии 12 модулей различаются. У обеих версий ядра найдены шесть
общих вложенных файлов в четырёх модулях.

| Модуль из [§1.7](THIRD_PARTY_MATRIX.md) | Файл | Условия и правообладатель |
|---|---|---|
| klauspost/compress | `internal/snapref/LICENSE` | BSD-3-Clause, The Snappy-Go Authors |
| klauspost/compress | `zstd/internal/xxhash/LICENSE.txt` | MIT, Caleb Spare |
| refraction-networking/utls | `dicttls/LICENSE` | BSD-3-Clause, Gaukas Wang |
| stretchr/testify | `internal/difflib/LICENSE` | BSD-3-Clause, Patrick Mezard |
| stretchr/testify | `internal/spew/LICENSE` | ISC, Dave Collins |
| xtls/xray-core | `transport/internet/masque/connectip/LICENSE` | MIT, Marten Seemann |

Полный текст snapref уже есть в корневом LICENSE модуля.
Остальные пять текстов отсутствовали в каталоге, собранном до правки.
[Генератор](../../tools/legal/notice_sources.py) добавляет их из тех же
архивов с относительными путями. С учётом подписей в матрице каталог
для Android вырос с 230 694 до 236 772 байт до сжатия. Генератор и
проверка APK сверяют SHA-256 полных блоков этих четырёх модулей
в UTF-8 без внешних пробелов и переводов строк. Обе записи Xray
указывают на один блок. Смена текста требует проверки по D-43.

Только у 26.12.22 добавились `common/http2/LICENSE` и
`common/http2/PATENTS`. [Стенд](../../tools/xray/testdata/candidate/android_notices.py)
сверяет SHA-256 их исходных байтов отдельно. Тексты совпали с уже
учтёнными текстами Go после нормализации пробелов. Они не добавляются
из кандидата в поставку. Других различий в собранных блоках нет.

Проверка ограничена внешними модулями Go и именованными файлами
уведомлений на путях пакетов. Отдельной проверки требуют заголовки
исходников, код вне этих путей, стандартная библиотека, нативные
зависимости, персональный сервер и точный состав комплектов ПК.
Перед обновлением ядра остаётся проверка реальной поставки по D-18.
