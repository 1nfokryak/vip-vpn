# Android Phone Provisioning Tool

Скрипт [provision_phone.py](file:///d:/VIP%20VPN/android/tools/provision_phone.py) добавляет отдельный клиентский UUID для телефона на VPS `fornex-419583`, собирает одноразовый `vip-vpn-config` v1 bundle в памяти, устанавливает APK и передаёт файл на телефон через `adb`.

## Безопасность

- По умолчанию работает в режиме `--dry-run` (строго чтение, без изменений на VPS и ПК).
- Скрипт на VPS передаётся через `ssh ... python3 -` (stdin).
- `privateKey`, `shortId`, `UUID`, `pbk` и полная ссылка `vless://` не печатаются и не пишутся в журналы.
- При `--provision` создаётся бэкап в `/root/vpn-backups/config.json.pre-android-<UTC>` с правами `600`, сохраняются `uid:gid:mode` исходного конфига, выполняется `xray run -test` и при ошибке выполняется автооткат.
- На Android начальная политика маршрутов: `default: Vpn`, `rules: []` (правила `.exe` с ПК не переносятся).

## Команды

```powershell
python -m py_compile "d:\VIP VPN\android\tools\provision_phone.py"
python "d:\VIP VPN\android\tools\provision_phone.py" --check-syntax
python "d:\VIP VPN\android\tools\provision_phone.py" --dry-run
```

Для реального выпуска (только после подключения телефона, установки APK и одобрения перезапуска `xray-reality.service` на 1–2 с):

```powershell
python "d:\VIP VPN\android\tools\provision_phone.py" --provision
```
