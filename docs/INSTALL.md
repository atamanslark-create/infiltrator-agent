# Установка и первоначальная настройка

Ниже используются условные значения. Замените `agents.example.com`, `SERVER`, `OWNER_ID` и пути на собственные. Не публикуйте токен бота, PIN, коды привязки, `server.env`, `signing.key` и закрытые ключи релизов.

## 1. Что подготовить

### Сервер

- Ubuntu/Debian или совместимый Linux с systemd.
- Python 3.14 x86_64 для offline-установки из прилагаемого wheelhouse. Для Python 3.12+ возможен режим `--online`.
- Права `sudo`, свободные 2 ГБ диска и исходящий HTTPS-доступ к `api.telegram.org`.
- Домен, например `agents.example.com`, с A/AAAA-записью на сервер.
- Открытые порты 80 и 443 для проверки домена и HTTPS.

Проверка:

```bash
python3 --version
uname -m
systemctl --version
df -h /opt /var/lib
```

### Telegram

1. Создайте бота через официальный `@BotFather` и получите токен.
2. Узнайте числовой Telegram ID владельца. Он задаётся в `INFILTRATOR_OWNER_IDS`.
3. Не используйте токен в командах, скриншотах или Git.

### Рабочее место администратора

- Windows 10/11 x64 для запуска установщика.
- Доступ по SSH к серверу.
- Для самостоятельной сборки: Python 3.12+, PyInstaller и Inno Setup 6.

## 2. Загрузка дистрибутива

Скопируйте каталог исходников и `artifacts` на новый сервер, например в `$HOME/infiltrator-release`:

```bash
mkdir -p "$HOME/infiltrator-release"
# Пример с рабочей машины:
# scp -r infiltrator-agent artifacts USER@SERVER:$HOME/infiltrator-release/
```

Проверьте файлы до установки:

```bash
cd "$HOME/infiltrator-release/artifacts"
sha256sum -c SHA256SUMS.txt
```

`SHA256SUMS.txt` защищает от случайного повреждения, но не заменяет цифровую подпись. Получайте его по тому же доверенному каналу, что и дистрибутив.

## 3. Автоматическая первая установка сервера

Скрипт создаёт пользователя `infiltrator`, каталоги `/opt/infiltrator`, `/var/lib/infiltrator`, `/etc/infiltrator`, виртуальное окружение и systemd-службу.

В команде ниже возьмите SHA-256 серверного ZIP из `SHA256SUMS.txt`:

```bash
cd "$HOME/infiltrator-release"
read -rsp "Telegram bot token: " INFILTRATOR_BOT_TOKEN; echo
export INFILTRATOR_BOT_TOKEN

sudo --preserve-env=INFILTRATOR_BOT_TOKEN python3 \
  infiltrator-agent/deploy/install-server.py \
  artifacts/infiltrator-server-0.4.0.zip \
  --sha256 'SERVER_ZIP_SHA256' \
  --owner-ids 'OWNER_ID' \
  --public-url 'https://agents.example.com'

unset INFILTRATOR_BOT_TOKEN
```

Если версия Python отличается от 3.14 и сервер имеет доступ к PyPI, добавьте `--online`.

Проверка:

```bash
systemctl status infiltrator --no-pager -l
curl -fsS http://127.0.0.1:8080/health
sudo journalctl -u infiltrator -n 100 --no-pager
```

Ожидаемый ответ health: `{"status":"ok","version":"0.4.0"}`.

## 4. HTTPS через Nginx и Let's Encrypt

Установите компоненты:

```bash
sudo apt update
sudo apt install -y nginx certbot
```

Получите сертификат через standalone, пока порт 80 свободен:

```bash
sudo certbot certonly --standalone -d agents.example.com
```

Установите шаблон:

```bash
sudo cp "$HOME/infiltrator-release/infiltrator-agent/deploy/nginx.conf" \
  /etc/nginx/sites-available/infiltrator.conf
sudo sed -i 's/agents\.example\.com/ВАШ_ДОМЕН/g' \
  /etc/nginx/sites-available/infiltrator.conf
sudo ln -s /etc/nginx/sites-available/infiltrator.conf \
  /etc/nginx/sites-enabled/infiltrator.conf
sudo nginx -t
sudo systemctl reload nginx
curl -fsS https://agents.example.com/health
```

Проверьте автоматическое продление:

```bash
sudo certbot renew --dry-run
```

Не открывайте порт `8080` в публичный интерфейс: агенты должны подключаться только к HTTPS через Nginx.

## 5. Первый запуск панели

1. Откройте личный чат с созданным ботом и отправьте `/start`.
2. Главная панель покажет число агентов и ПК онлайн.
3. Откройте «Администраторы», выберите владельца и задайте уникальный PIN.
4. Создайте группу устройств или используйте привязку без группы.
5. Не передавайте PIN администратора другим пользователям.

## 6. Установка Windows-агента

1. В Telegram откройте «Группы» → нужная группа → «Привязать ПК» и получите одноразовый код.
2. На управляемом ПК запустите `InfiltratorSetup-0.4.0.exe` от имени администратора.
3. Введите:
   - сервер: `https://agents.example.com`;
   - одноразовый код привязки.
4. Дождитесь регистрации службы `InfiltratorAgent`.
5. Откройте устройство в панели и проверьте обзор, сеть и диагностику.

Код привязки действует 15 минут и удаляется после регистрации. Повторная установка на уже зарегистрированную службу блокируется; обновление выполняется через сервер.

Агент создаёт:

```text
C:\ProgramData\InfiltratorAgent\SYSTEM
C:\ProgramData\InfiltratorAgent\controller
C:\ProgramData\InfiltratorAgent\versions
C:\ProgramData\InfiltratorAgent\config.json
```

`config.json`, локальная база и каталог агента содержат чувствительные данные и не должны попадать в дистрибутив или Git.

## 7. Проверка перед эксплуатацией

- Health доступен по HTTPS, но порт приложения закрыт снаружи.
- Telegram отвечает только владельцу и назначенным администраторам.
- PIN включён и проверен на безопасной операции.
- На тестовом ПК собирается телеметрия и отображаются ошибки.
- Создан безопасный тестовый BAT с `exit /b 0`, назначен, синхронизирован и запущен.
- Зелёный статус `CYPISH_MODE` появляется только после совпадения SHA-256.
- Обновление и откат проверены сначала на одном тестовом ПК.
- Резервная копия сервера создана и проверена.

Дальше: [руководство по управлению](OPERATIONS.md).
