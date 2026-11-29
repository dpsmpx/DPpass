# Эталон Zapret2 для wsize

Источник — Zapret2 [v1.0.7](https://github.com/bol-van/zapret2/tree/038c97e5819df10f8e8c22a2f1fffe57f2f7379b).
Файл `wsize.lua` содержит тела трёх функций с отступами из пробелов.
Текст функций сверяется с исходниками после нормализации отступов.
Полный оригинальный MIT LICENSE сохранён рядом.

| Функция | Исходный путь | Git blob SHA-1 |
|---|---|---|
| `find_tcp_option`, `wsize_rewrite` | `lua/zapret-lib.lua` | `8d942964631277515a516ea5c6a9ab2ba8ee92de` |
| `wsize` | `lua/zapret-antidpi.lua` | `b768277b01114246503819d15a8ed1bb15011b5c` |
| Лицензия | [лицензия исходника](https://github.com/bol-van/zapret2/blob/038c97e5819df10f8e8c22a2f1fffe57f2f7379b/docs/LICENSE.txt) | `e4ce91f198f84c9a670ee922e5d41dc5cda47b5f` |

Целостность фрагмента и лицензии проверяет `SHA256SUMS`. Сценарий
`tools/localdpi/tests/zapret2_wsize_reference.lua` подставляет только
операции одного пакета и строит синтетический эталон на Lua 5.4.
Планировщик Go переиспользует наблюдаемое поведение на допустимых входах.
Эталон, сборщик сценариев и интерпретатор используются при проверках
исходников. В APK входит реализация Go.
