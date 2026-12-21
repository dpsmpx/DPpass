# Vision и одновременная передача HTTP/3

## Статус S4

Открытый дефект зависимости для проверки перед выпуском. В обычной
сборке DPpass и в тестовом APK используется неизменённый Xray 26.11.9
из [PROVENANCE](../PROVENANCE.md). [Патч для исследования](vision-filter.patch)
под MPL-2.0 применяется только вручную к отдельной копии. Встроенные
проверки CI не запускают этот сценарий Vision с детектором гонок.

На Linux с Go 1.27.1, в тесте `TestVisionProxyPayload/tls/valid`
на основе 73cd5612, клиент передаёт POST по HTTP/3 через VLESS Vision
и принимает ответ от локального сервера. В [proxy/proxy.go](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/proxy/proxy.go)
`VisionReader.ReadMultiBuffer` читает `TrafficState.NumberOfPacketToFilter`
на строке 235. Одновременно `VisionWriter.WriteMultiBuffer` вызывает
`XtlsFilterTls`, который меняет это поле на строке 629. В трассе обе
операции относятся к `proxy/vless/outbound`. Похожая проблема на сервере
описана в [XTLS/Xray-core#7443](https://github.com/XTLS/Xray-core/issues/7443).

| Один локальный прогон с `-race` | Результат |
|---|---|
| Короткий тест на d4c517df до добавления HTTP/3 | 100 из 100 без сообщения о гонке |
| Тест с HTTP/3, штатный Xray | 4 из 100 завершились ошибкой детектора |
| Тот же тест с экспериментальным исправлением | 100 из 100 без сообщения о гонке |

Частота зависит от планировщика. Успешная доставка HTTP/3 сама по себе
не доказывает отсутствие гонки. По этому результату нельзя оценить
частоту отказов у пользователей или сделать вывод о повреждении данных.

## Проверка на Linux

Из корня проекта в Bash. Для контрольного запуска оставить `GOWORK=off`.
При воспроизведении гонки Go возвращает ненулевой код.

```bash
(cd tools/xray && GOWORK=off go test -race -count=100 -timeout=120s \
  -run '^TestVisionProxyPayload$/^tls$/^valid$' ./bridge)
```

В эксперименте используется отдельный каталог. Не редактировать кеш
модулей и не менять `go.mod` или `go.sum`. Патч без контекста рассчитан
строго на указанный файл. Проверяются SHA-256 исходника и результата.

```bash
(
  set -eu
  root="$PWD"
  cd tools/xray
  export GOWORK=off
  go mod verify
  src=$(go list -mod=readonly -m -f '{{.Dir}}' github.com/xtls/xray-core)
  lab=$(mktemp -d)
  echo "Каталог исследования $lab"
  cp -R "$src" "$lab/core"
  chmod u+w "$lab/core/proxy" "$lab/core/proxy/proxy.go"
  (
    cd "$lab/core"
    echo '2fbb0ccef9d4a6d81139976494289b349c26e8468076a491d5f80481136a2b84  proxy/proxy.go' | sha256sum -c -
    git apply --unidiff-zero "$root/docs/research/vision-filter.patch"
    echo '02c6a480e6c6110ffe2f5bc82d4b58b44d1adaf09999081820f69a1e6913fc84  proxy/proxy.go' | sha256sum -c -
  )
  (cd "$lab" && go work init "$root/tools/xray" "$lab/core")
  export GOWORK="$lab/go.work"
  test "$(go list -m -f '{{.Dir}}' github.com/xtls/xray-core)" = "$lab/core"
  go test -race -count=100 -timeout=120s \
    -run '^TestVisionProxyPayload$/^tls$/^valid$' ./bridge
)
```

Исправление синхронизирует состояние фильтра в пределах одного соединения.
Запись использует согласованные значения флагов после фильтрации.
Блокировка не удерживается при чтении или записи сетевого потока.
Остальные версии модулей в двух проверенных сборках совпали.
Дополнительно с патчем прошли 50 передач HTTP/3 с Vision через TLS
и REALITY, включая отдельный тест разрешённого UDP/443 через TLS.

Для закрытия дефекта требуется проверить штатный модуль с исправлением
по D-18, повторить этот тест, проверить совместимость с неизменёнными
узлами и выполнить приёмку на устройствах. Эксперимент не разрешает
замену зависимости или включение изменённого Xray в поставку.
