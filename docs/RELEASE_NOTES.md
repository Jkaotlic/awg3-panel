## AWG3 Panel v0.5.5

- Автообновление с GitHub Releases прямо из веб-консоли: кнопка версии в шапке (`#updatebtn`) с индикатором доступного обновления, модальное окно (`#updatedlg`) с описанием релиза и версией движка из `BUILD_INFO`, а также обновление в 1 клик (`GET /api/update/status`, `POST /api/update/apply`).
- Безопасный фоновый апдейтер `systemd.path` (`awg3panel-updater.path`, `awg3panel-updater.service`, `/usr/local/libexec/awg3panel/updater`): скачивание по HTTPS (`TLS 1.2+`), сверка `SHA256`, проверка безопасности tar-архива до распаковки, preflight-проверка живого `config.yaml` до замены бинаря, атомарный перезапуск `awg3panel.service` без разрыва активных VPN-туннелей (`awgtop.service` не перезапускается), healthcheck и автоматический откат при сбое.
- Сохранена строгая изоляция `-tags readonly` (модуль автообновления не компилируется в `readonly`-сборку) и песочница `ProtectSystem=strict` для `awg3panel.service`.

## Установка

На чистом VPS выполните:

```bash
curl -fsSLo install.sh https://github.com/Jkaotlic/awg3-panel/releases/latest/download/install.sh && sudo bash install.sh
```

Либо с закреплённой версией `v0.5.5`:

```bash
curl -fsSLo install.sh https://github.com/Jkaotlic/awg3-panel/releases/download/v0.5.5/install.sh
sudo bash install.sh --version v0.5.5
```

На действующей установке сохраните согласованный снимок конфигурации и состояния перед заменой бинарника панели. [Подготовка VPS, первый вход и откат](https://github.com/Jkaotlic/awg3-panel/blob/v0.5.5/docs/install.md)
