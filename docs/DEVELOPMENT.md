# Разработка, сборка и публикация

## Необходимые инструменты

| Инструмент | Назначение |
|---|---|
| Python 3.12+ | Сервер, агент, тесты и release-утилита |
| Git | Исходники и GitHub |
| PyInstaller 6 | Windows onedir-агент |
| Inno Setup 6 | Единый EXE-установщик |
| Windows 10/11 x64 | Сборка и приёмка агента |
| Linux + systemd | Приёмка сервера и патчей |

Не устанавливайте зависимости в системный Python: используйте отдельное виртуальное окружение.

## Локальная проверка

```bash
python -m venv .venv
# Linux:
.venv/bin/pip install -e ".[server,windows,build]"
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v

# Windows PowerShell:
.venv\Scripts\pip install -e ".[server,windows,build]"
$env:PYTHONPATH = "src"
.venv\Scripts\python -m unittest discover -s tests -v
```

Проверка версий и структуры:

```bash
python tools/infiltrator_release.py check --project . --run-tests
```

Версии должны совпадать в `pyproject.toml`, `src/infiltrator/__init__.py`, `src/infiltrator/server/__init__.py` и `packaging/setup.iss`.

## Сборка Windows-агента

Запускайте в Windows PowerShell с активированным окружением:

```powershell
.\packaging\build-agent.ps1
.\dist\infiltrator-agent\infiltrator-agent.exe self-test
```

Результат: `dist/infiltrator-agent` и `dist/agent-release.zip`. Self-test не подключается к серверу и не выполняет сценарии.

## Сборка установщика

Откройте `packaging/setup.iss` в Inno Setup или выполните:

```powershell
& 'C:\Program Files (x86)\Inno Setup 6\ISCC.exe' .\packaging\setup.iss
```

Результат: `packaging/Output/InfiltratorSetup.exe`.

Установщик запрашивает HTTPS-сервер и одноразовый код, затем запускает регистрацию службы. Он не содержит адрес вашего сервера, токены, сценарии или подключённых агентов. Для production рекомендуется подписать установщик и агент собственным Authenticode-сертификатом.

## Подписанный релиз

```bash
python tools/infiltrator_release.py build \
  --project . \
  --output ../release-0.4.1 \
  --key ../private/release-ed25519.key \
  --generate-key \
  --wheelhouse ../wheelhouse \
  --agent-dir dist/infiltrator-agent \
  --installer packaging/Output/InfiltratorSetup.exe \
  --self-test --run-tests
```

Ключ создаётся один раз. Для следующих выпусков уберите `--generate-key` и используйте тот же защищённый ключ. Держите его вне проекта, релиза и Git.

Проверка готового комплекта:

```bash
python tools/infiltrator_release.py verify \
  --bundle ../release-0.4.1 \
  --public-key ../private/release-ed25519.pub
```

## Offline wheelhouse

Серверный пакет может включать заранее загруженные wheels. Они должны соответствовать ОС, архитектуре и версии Python целевого сервера. Прилагаемый набор предназначен для Linux x86_64 / Python 3.14.

Пример обновления набора на совместимом Linux:

```bash
python3.14 -m pip download --only-binary=:all: \
  -r requirements-server.lock -d wheelhouse
python3.14 -m pip download --only-binary=:all: \
  setuptools wheel -d wheelhouse
```

Проверьте чистую установку в отдельной VM. Не смешивайте wheels CPython 3.12 и 3.14.

## Публикация на GitHub

Перед commit:

```bash
git status
git diff --check
git ls-files | grep -Ei '(^|/)(\.env|.*\.db|.*\.key|config\.json)$' && exit 1 || true
```

Рекомендуемые поля репозитория:

- **Description:** `Windows fleet monitoring and secure remote administration through a Linux server and Telegram bot.`
- **Topics:** `windows-administration`, `remote-monitoring`, `telegram-bot`, `python`, `fastapi`, `pyinstaller`, `ed25519`, `systemd`.
- **Release title:** `Infiltrator Agent 0.4.0`.
- В Assets добавьте установщик, agent/server ZIP, `SHA256SUMS.txt` и примечания из `docs/GITHUB_RELEASE.md`.

Не добавляйте в репозиторий бинарные каталоги `build`, `dist`, локальные wheelhouse, базы, ключи и реальные конфигурации. Бинарные артефакты публикуются через GitHub Releases, а не через историю исходников.

После публикации проверьте клонирование в чистый каталог, запуск тестов и загрузку Release Assets.
