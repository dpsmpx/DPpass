# Полевой отчёт автора — RC3, 14 декабря 2026

Android API 35, unified, MOBILE, 0.9.2-rc.3.
SHA-256 установленного APK в обоих отчётах:
`bfe2310eed979f237e0a83cda27b81efbd2db139383be86a45c1dd2d6d8e5d4f`.
Соответствие опубликованному артефакту здесь не проверено; хеш предоставлен устройством.

| Проверка | VPN выключен | VPN включён |
|---|---|---|
| Состояние | idle → idle | connected_xray_tun → connected_xray_tun |
| changed | false | false |
| app_vpn | false | false |
| scope | android_app_default | xray_outbound |
| APK, ARM64 JNI, geodata, root assets, routing, DPTS, WireGuard | PASS | PASS |
| Xray validate | PASS 15 ms | INCONCLUSIVE partial 4 ms |
| Archive | PASS 2262 ms (seal 1231, open 1031) | PASS 2058 ms (seal 1034, open 1024) |
| Google | INCONCLUSIVE javascript_required, IPv4 HTTP 200 93892 B, 814 ms | не проверено |
| YouTube feed | FAIL tls_timeout IPv4 5117 ms | не проверено |
| YouTube thumbnail | PASS jpeg_header_verified IPv4 HTTP 200 22712 B, 654 ms | не проверено |
| YouTube comments | FAIL tls_timeout IPv4 5104 ms | не проверено |
| YouTube web start | INCONCLUSIVE player_start_unconfirmed 23158 ms | не проверено |
| Xray Cloudflare | не проверено | PASS https_65536_bytes 2412 ms |
| Итог | PASS=11 FAIL=2 INCONCLUSIVE=2 SKIPPED=0; 35023 ms | PASS=10 FAIL=0 INCONCLUSIVE=1 SKIPPED=0; 2591 ms |

## Интерпретация и следующий шаг

- В исходном коде `NetworkComparison.appRoute` поле app_vpn определяется
  по TRANSPORT_VPN активной сети приложения, а не состоянию DPpass.
  Отсутствие этого признака не доказывает утечку трафика других приложений.
- `checkSeries` при активной сессии допускает только захваченный Xray
  transfer probe; автоматического перехода на прямую сеть нет.
- [Реализация автотеста](../../../app/src/main/kotlin/com/dpsmpx/dppass/app/DeviceSelfTest.kt)
  помечает результат валидации INCONCLUSIVE при
  BACKEND_VALIDATION_PARTIAL даже если validate вернул success.
- Первая пара замеров архива намного быстрее отчёта RC2 на API 32,
  но устройства/API различаются; это не контролируемое измерение ускорения.
- Положительный ответ Cloudflare не удостоверяет TUN, DNS, IPv6,
  медиаконтент или отсутствие утечек; root_execution=not_tested в обоих прогонах.
- Сохранить запрет на неявный прямой fallback. Отдельная физическая
  проверка приложения, включённого в TUN, и контролируемые DNS/IPv6
  измерения нужны для S2/A8. Не менять настройки VPN по этому отчёту.
- Дополнение отчёта фиксирует отсутствующие четыре HTTPS-проверки,
  три этапа плеера и Xray transfer как SKIPPED с причинами. Уже наблюдённые
  строки не заменяются. Это изменение отчётности, не новый сетевой тест.
