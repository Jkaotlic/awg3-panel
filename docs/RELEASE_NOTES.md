## AWG3 Panel v0.5.3

- Установщик и сеть: генерация `H1..H4` в пределах `[5, math.MaxInt32]`, очистка `.stage-*`, поддержка удалённого `access.txt` и разбор `config.yaml` при проверке/повторном запуске, блокировка CGNAT `100.64.0.0/10` и финальный `DROP` в `AWG3P_FWD`, проверка всех 4 цепочек в `doctor.sh`, очистка архива и проверка юнитов в `rollback.sh`, усиление `awgtop.service` и `awg3panel.service`.
- Автоподбор Keenetic и мост: выровненная иерархия таймаутов, ретраи на HTTP `409`, проверка рукопожатия при росте трафика в ту же секунду, `Engine.Recover`, проверка прав токена `0600`/без симлинков, запрет unspecified/link-local upstream и корректные состояния `error`/`broken` в `keenetic-tune-bridge.py`.
- Ядро, протокол и валидация: 1-байтовый QUIC Initial PN `0x00` и пустой `legacy_session_id` (RFC 9000/9001), поддержка `MimicryDTLS`, проверка пересечений CIDR и `Jmax < MTU`, защита `iface.Save` через `openRequestDir` + `lockRequestDir`, классификация ошибок `PlanAttach`/`PlanDetach` (`400`/`404`/`409`), строгая валидация портов/интерфейсов/endpoint и отказ от симлинков в `checkServicePath`, перенос `.awg3panel.lock`/`.pending` в `StateDir` с обратной совместимостью при восстановлении.
- Веб-консоль, API и сборка: перевод `/api/manage/preview` на `POST` с CSRF-защитой, JSON 404 в `junktune`, исправления гонок и состояний UI (`editform`/`editrotate`, `#qrdlg`, `fmtAgo`, `newiface`, `junktune`, `manage`, `copyText`, `#reload`), модульное разделение веб-ассетов (с физическим исключением мутирующего JS из `readonly`-сборки) и `internal/issuer/service.go`, переход на `go.yaml.in/yaml/v3`, исправления `release-bundle.yml` / `publish-release.sh` / `build-bundle.sh`.

## Установка

На чистом VPS выполните:

```bash
curl -fsSLo install.sh https://github.com/Jkaotlic/awg3-panel/releases/download/v0.5.3/install.sh
sudo bash install.sh --version v0.5.3
```

На действующей установке сохраните согласованный снимок конфигурации и состояния перед заменой бинарника панели. [Подготовка VPS, первый вход и откат](https://github.com/Jkaotlic/awg3-panel/blob/v0.5.3/docs/install.md)
