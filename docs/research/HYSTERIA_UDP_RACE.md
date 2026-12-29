# Закрытие UDP у клиента Hysteria 2 в Xray

## Два разных дефекта

На Linux с Go 1.27.1 и Xray 26.11.9 тест `TestXrayHysteriaTCPAndUDP`
передаёт TCP, UDP, DNS по обоим транспортам и HTTP/3 через сервер Hysteria 2
core/v2.12.2 на loopback. У клиента собственный процесс с временным
доверенным сертификатом. Одна из проверок передаёт 32 КиБ и принимает
64 КиБ по HTTP/3. Внешний транспорт Hysteria 2 также использует QUIC.

1. До исправления моста при успешном Stop на IPv4 и IPv6 оставался
   открытым внешний UDP-сокет Xray. Повторный запуск оставлял ещё один.
   DPpass теперь включает транспорт `hysteria` в реестр сокетов сеанса
   Linux и Android. На Linux тест сопоставляет устройство и inode до и
   после Stop, поскольку дескриптор мог получить другой сокет. Проверка
   проходит и при остановке во время рукопожатия, в том числе с Salamander.
2. При завершении внутреннего HTTP/3 детектор Go обнаружил гонку в
   [conn.go](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/transport/internet/hysteria/conn.go#L132).
   `InterConn.Write` читает `closed` на строке 132 без синхронизации.
   `udpSessionManager.close` меняет тот же флаг на строке 183 под
   блокировкой менеджера. В стеке закрытия виден возврат из
   `proxy/hysteria.(*Client).Process`. Гонка воспроизведена также с
   исходным `transport_session.go` из `614eca95`, до учёта сокета.
   Это отдельная проблема от [гонки диспетчера](UDP_DISPATCHER_RACE.md).

В штатном ядре дефект флага остаётся. Установка времени ожидания после
Stop не синхронизирует эти операции. Влияние на передачу данных на
смартфоне пока неизвестно. Вариант `dppass_backend=upstream` использует
другую реализацию UDP и проверяется отдельно. Автоматической смены
клиента нет.

## Воспроизведение

Из каталога `tools/xray` на Linux выполнить

```sh
go test -count=1 -run '^Test(Xray|Upstream)Hysteria' ./bridge
go test -race -count=2 -timeout=90s -run '^TestXrayHysteriaTCPAndUDP$' ./bridge
```

Срабатывание детектора зависит от планирования. В проверенной серии
вторая команда воспроизвела гонку на обоих семействах адресов.
Для изолированной проверки [экспериментального изменения](hysteria-close.patch)
из корня репозитория выполнить

```bash
(
  set -eu
  root="$PWD"
  cd tools/xray
  export GOWORK=off
  go mod verify
  src=$(go list -mod=readonly -m -f '{{.Dir}}' github.com/xtls/xray-core)
  lab=$(mktemp -d)
  trap 'chmod -R u+w "$lab" && rm -r -- "$lab"' EXIT
  cp -R "$src" "$lab/core"
  (
    cd "$lab/core"
    file=transport/internet/hysteria/conn.go
    chmod u+w transport/internet/hysteria "$file"
    echo "d14c8699bc3c749ee0d186faebc0c8ae1fe56813854bfefc2c4d777fb6258c72  $file" | sha256sum -c -
    git apply --unidiff-zero "$root/docs/research/hysteria-close.patch"
    echo "d3536f86a384d2e0fb273d623bdc31f83b10612fe6bdf9a9ceab5a71457303ba  $file" | sha256sum -c -
  )
  (cd "$lab" && go work init "$root/tools/xray" "$lab/core")
  export GOWORK="$lab/go.work"
  test "$(go list -m -f '{{.Dir}}' github.com/xtls/xray-core)" = "$lab/core"
  go test -race -count=3 -timeout=155s -run '^Test((Xray|Upstream)?Hysteria.*|TransportSession.*)$' ./bridge
)
```

В эксперименте `atomic.Bool` синхронизирует чтение и установку флага.
Три прогона без сообщения о гонке подтверждают результат только для
проверенных сценариев. Уже начатая отправка может завершиться после
установки флага. Кэш модулей, `go.mod`, `go.sum` и сборка приложения
остаются без изменений. Для закрытия задачи требуется проверка
исправленной версии зависимости по D-18 и повторение сценария на Android.

## Проверка Xray 26.12.22

В [релизе 26.12.22](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22)
[флаг уже атомарный](https://github.com/XTLS/Xray-core/blob/cb0b20ee851d7fd68a903756b0c6ae3cd6486349/transport/internet/hysteria/conn.go#L93).
Проверен модуль `v1.260327.1-0.20261222153708-cb0b20ee851d`,
`h1:fKiNm8MvviHMyYHbkBGort9bV0C5zzbIeDYP7h1Inaw=`. Файл LICENSE
совпадает с 26.11.9. Проверка `go mod verify` прошла. Для сборки
использованы отдельные копии go.mod и go.sum с ключом `-modfile`.

Прямая замена версии останавливается на разрешении импортов моста
до запуска тестов. В исходниках и тестах `tools/xray/bridge` найдено
13 путей без прежних пакетов Go. Среди них `features/routing`,
`features/dns`, `transport/pipe` и `transport/internet/finalmask`.
В [реестре транспортов](https://github.com/XTLS/Xray-core/blob/cb0b20ee851d7fd68a903756b0c6ae3cd6486349/transport/internet/config.go#L12)
теперь используются конструкторы клиентов. Отдельно нужно адаптировать
gRPC, XHTTP и HTTPS CONNECT и повторить проверки владения сокетами и
потоками. Выбранная графом модулей версия quic-go меняется с
`v0.61.1-0.20260806010916-184d081eef3e` на
`v0.65.1-0.20261109005002-2895f039137a`. Нужна проверка совместимости
с клиентом Hysteria 2 core/v2.12.2. Сетевой обмен с 26.12.22 не проверен.
