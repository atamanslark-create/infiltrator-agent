import asyncio
import contextlib
import html
import json
import logging
import time
import secrets
import ipaddress
import re

import httpx


class TelegramError(Exception):
    def __init__(self, message, code=None, retry_after=None):
        super().__init__(message)
        self.code = code
        self.retry_after = retry_after


class Bot:
    def __init__(self, service, token):
        self.s = service
        self.token = token
        self.client = httpx.AsyncClient(timeout=40)
        self.pending = {}
        self.catalog_watches = {}

    async def call(self, method, **payload):
        response = await self.client.post(f"https://api.telegram.org/bot{self.token}/{method}", json=payload)
        data = response.json()
        if not data.get("ok"):
            raise TelegramError(
                data.get("description", "Telegram error"),
                data.get("error_code"),
                data.get("parameters", {}).get("retry_after"),
            )
        return data["result"]

    async def panel(self, user, text, rows):
        """Показать один актуальный экран и убрать временные сообщения навигации."""
        buttons = []
        for row in rows:
            converted = []
            for title, value in row:
                token = secrets.token_hex(12)
                self.s.store.execute("INSERT INTO callbacks VALUES(?,?,?,?)", (token, user, value, time.time() + 86400))
                converted.append({"text": title[:60], "callback_data": token})
            buttons.append(converted)
        keyboard = {"inline_keyboard": buttons}
        previous = self.s.store.setting(f"panel:{user}")
        # Сначала создаём новый экран: при сбое отправки прежняя панель остаётся доступной.
        result = await self.call(
            "sendMessage", chat_id=user, text=text[:4000], parse_mode="HTML", reply_markup=keyboard
        )
        self.s.store.set_setting(f"panel:{user}", result["message_id"])
        await self.clear_transient(user, previous)

    async def clear_transient(self, user, previous_panel=None):
        """Удалить старую панель и доставленные ответы, сохраняя записи аудита в БД."""
        message_ids = []
        if previous_panel:
            message_ids.append((None, int(previous_panel)))
        notices = self.s.store.rows(
            "SELECT id,message_id FROM update_notifications "
            "WHERE user_id=? AND state='sent' AND message_id IS NOT NULL ORDER BY id DESC LIMIT 50",
            (user,),
        )
        message_ids.extend((notice["id"], notice["message_id"]) for notice in notices)
        for notice_id, message_id in message_ids:
            try:
                await self.call("deleteMessage", chat_id=user, message_id=message_id)
            except (TelegramError, httpx.HTTPError):
                # Telegram не позволяет удалить некоторые старые сообщения; навигация должна продолжиться.
                pass
            else:
                if notice_id is not None:
                    self.s.store.execute(
                        "UPDATE update_notifications SET state='cleared' WHERE id=?", (notice_id,)
                    )

    def pc_tabs(self, agent_id, active):
        """Единый порядок вкладок во всех представлениях устройства."""
        tabs = (
            ("pc", "📊 Обзор"),
            ("pcnet", "🌐 Сеть"),
            ("pcerrors", "⚠️ Ошибки"),
        )
        return [[(("• " if key == active else "") + title, f"{key}:{agent_id}") for key, title in tabs]]

    def pc_actions(self, agent_id, diagnostics_active=False):
        return [[
            ("• 🩺 Диагностика" if diagnostics_active else "🩺 Диагностика", "pcdiag:" + agent_id),
            ("▶ Выполнение", "remote:" + agent_id),
            ("CYPISH_MODE", "cypish:" + agent_id),
            ("📋 Задания", "jobs:" + agent_id),
        ]]

    async def prompt(self, user, mode, text, *args):
        self.pending[user] = (mode, args, time.time() + 180)
        await self.panel(user, text, [[("Отмена", "home")]])

    def agent(self, user, agent_id, permission="view"):
        agent = self.s.store.one("SELECT * FROM agents WHERE id=?", (agent_id,))
        if not agent or not self.s.access.allowed(user, agent, permission):
            raise PermissionError("Нет доступа к устройству")
        return agent

    def error_events(self, agent_id, limit=8):
        rows = self.s.store.rows(
            "SELECT ts,kind,detail FROM audit WHERE agent_id=? ORDER BY id DESC LIMIT 80", (agent_id,)
        )
        failures = {"error", "failed", "timeout", "interrupted", "rolled_back"}
        result = []
        for row in rows:
            detail = row["detail"]
            status = ""
            if row["kind"] == "job.result":
                try:
                    status = json.loads(detail).get("status", "")
                except (ValueError, AttributeError):
                    status = ""
            if "error" in row["kind"] or "failed" in row["kind"] or status in failures:
                result.append(row)
            if len(result) >= limit:
                break
        return result

    def health_summary(self, agent, latest):
        issues = []
        critical = []
        age = time.time() - agent["seen"] if agent["seen"] else None
        if not agent["enabled"]:
            critical.append("агент отключён администратором")
        if age is None or age >= 60:
            critical.append("нет связи более 60 секунд")
        if latest.get("cpu_percent", 0) >= 90:
            issues.append("высокая загрузка CPU")
        if latest.get("ram_percent", 0) >= 90:
            issues.append("мало свободной памяти")
        for disk in latest.get("disks", []):
            if disk.get("used_percent", 0) >= 90:
                issues.append(f"диск {disk.get('mount', '?')} заполнен")
        server = latest.get("network", {}).get("server", {})
        if server and not server.get("reachable", False):
            issues.append("TCP-проверка сервера недоступна")
        recent_errors = sum(1 for event in self.error_events(agent["id"], 20) if time.time() - event["ts"] < 86400)
        if recent_errors:
            issues.append(f"ошибок за 24 часа: {recent_errors}")
        if critical:
            return "🔴", "Критическое", critical + issues
        if issues:
            return "🟡", "Требует внимания", issues
        if not latest:
            return "⚪", "Нет телеметрии", ["агент ещё не передал снимок"]
        return "🟢", "Норма", ["критических отклонений не обнаружено"]

    def telemetry_card(self, agent, latest):
        def fmt(value, suffix=""):
            return "—" if value is None else f"{value}{suffix}"

        icon, health, reasons = self.health_summary(agent, latest)
        age = max(0, int(time.time() - agent["seen"])) if agent["seen"] else None
        uptime = latest.get("uptime_seconds")
        uptime_text = "—"
        if uptime is not None:
            days, remainder = divmod(int(uptime), 86400)
            hours, minutes = divmod(remainder // 60, 60)
            uptime_text = f"{days}д {hours}ч {minutes}м"
        ram_used = latest.get("ram_used_mb")
        ram_total = latest.get("ram_total_mb")
        ram = f"{ram_used} / {ram_total} МБ" if ram_used is not None and ram_total else fmt(latest.get("ram_percent"), "%")
        lines = [
            f"<b>🖥 {html.escape(agent['name'])}</b>",
            f"{icon} <b>{health}</b>",
            "🟢 На связи" if age is not None and age < 60 else "⚫ Нет связи",
            f"Агент: <code>{html.escape(agent.get('version') or '—')}</code> · обновлено: {fmt(age, ' сек. назад')}",
            "",
            "<b>ОБЩЕЕ СОСТОЯНИЕ</b>",
            *(f"• {html.escape(str(reason))}" for reason in reasons[:5]),
            "",
            "<b>РЕСУРСЫ</b>",
            f"CPU: <code>{fmt(latest.get('cpu_percent'), '%')}</code> · ядер: <code>{fmt(latest.get('cpu_logical'))}</code>",
            f"RAM: <code>{html.escape(ram)}</code> ({fmt(latest.get('ram_percent'), '%')})",
            f"Процессы: <code>{fmt(latest.get('process_count'))}</code> · аптайм: <code>{uptime_text}</code>",
            f"ОС: <code>{html.escape(latest.get('os') or '—')}</code>",
        ]
        for disk in latest.get("disks", [])[:4]:
            lines.append(f"Диск <code>{html.escape(disk['mount'])}</code>: {disk['used_percent']}% · свободно {disk['free_gb']} ГБ")
        sampled = latest.get("sample_time")
        if sampled:
            lines.append("<i>Снимок: " + time.strftime("%d.%m.%Y %H:%M:%S UTC", time.gmtime(sampled)) + "</i>")
        return "\n".join(lines)

    def network_card(self, agent, latest):
        def fmt(value, suffix=""):
            return "—" if value is None else f"{value}{suffix}"

        lines = [f"<b>🌐 СОЕДИНЕНИЕ / {html.escape(agent['name'])}</b>"]
        network = latest.get("network", {})
        for label, key in (("Сервер", "server"), ("Интернет", "internet")):
            item = network.get(key, {})
            ping = item.get("icmp", {})
            if item:
                lines.append(
                    f"{'🟢' if item.get('reachable') else '🔴'} <b>{label}</b>: "
                    f"TCP {fmt(item.get('latency_ms'), ' мс')} · потери {fmt(item.get('failed_probes_percent'), '%')}\n"
                    f"ICMP {fmt(ping.get('latency_ms'), ' мс')} · потери {fmt(ping.get('packet_loss_percent'), '%')} · джиттер {fmt(ping.get('jitter_ms'), ' мс')}"
                )
        wifi = network.get("wifi") or {}
        lines.append("Wi-Fi: " + (html.escape(", ".join(map(str, wifi.get("signal", [])))) or "нет данных"))
        connections = latest.get("connections", {})
        lines += ["", "<b>СОЕДИНЕНИЯ ПК</b>"]
        if connections.get("available"):
            lines.append(
                f"Всего: <code>{connections.get('total', 0)}</code> · активные: <code>{connections.get('established', 0)}</code>\n"
                f"Ожидание: <code>{connections.get('listening', 0)}</code> · TIME_WAIT: <code>{connections.get('time_wait', 0)}</code>"
            )
        else:
            lines.append("Нет данных: обновите агент или проверьте доступ к сетевой статистике.")
        lines += ["", "<b>ИНТЕРФЕЙСЫ</b>"]
        for item in latest.get("interfaces", []):
            if item.get("up") and item.get("ipv4"):
                lines.append(
                    f"<code>{html.escape(item['name'])}</code> · {html.escape(', '.join(item['ipv4']))} · {item.get('speed_mbps', 0)} Мбит/с"
                )
        return "\n".join(lines)

    def diagnostics_card(self, agent, latest):
        data = latest.get("diagnostics") or {}
        lines = [f"<b>🩺 ДИАГНОСТИКА / {html.escape(agent['name'])}</b>"]
        if not data:
            lines.append("Нет данных: обновите агент до версии с diagnostics_v1.")
            return "\n".join(lines)
        cores = latest.get("cpu_per_core") or []
        disk_io = latest.get("disk_io") or {}
        lines += [
            "",
            "<b>НАГРУЗКА</b>",
            f"CPU: {latest.get('cpu_percent', '—')}% · максимум ядра: {max(cores) if cores else '—'}%",
            f"RAM: {latest.get('ram_percent', '—')}% · процессы: {latest.get('process_count', '—')}",
            f"Диск I/O: чтение {disk_io.get('read_mb_s', '—')} МБ/с · запись {disk_io.get('write_mb_s', '—')} МБ/с",
        ]
        battery = data.get("battery") or {}
        if battery.get("available"):
            left = battery.get("seconds_left")
            left_text = f" · осталось {left // 3600}ч {(left % 3600) // 60}м" if isinstance(left, (int, float)) else ""
            lines.append(f"Батарея: {battery.get('percent')}% · {'сеть' if battery.get('plugged') else 'от батареи'}{left_text}")
        else:
            lines.append("Батарея: не обнаружена")
        storage = data.get("storage") or {}
        lines += ["", "<b>SSD / NVME / SMART</b>"]
        disks = storage.get("items") or []
        if not disks:
            lines.append("Нет данных или датчики не поддерживаются драйвером.")
        for disk in disks[:6]:
            lines.append(
                f"<b>{html.escape(str(disk.get('model') or 'Диск'))}</b> · {html.escape(str(disk.get('bus') or disk.get('media') or '—'))}\n"
                f"Здоровье: {html.escape(str(disk.get('health') or '—'))} · {disk.get('size_gb', '—')} ГБ\n"
                f"Температура: {disk.get('temperature_c', '—')} °C · износ: {disk.get('wear_percent', '—')}%\n"
                f"Ошибки R/W: {disk.get('read_errors', '—')} / {disk.get('write_errors', '—')}"
            )
        sensors = (data.get("temperatures") or {}).get("items") or []
        if sensors:
            lines.append("Датчики: " + "; ".join(f"{html.escape(str(s.get('sensor')))} {s.get('temperature_c')}°C" for s in sensors[:6]))
        network_errors = data.get("network_errors") or {}
        lines += ["", "<b>СЕТЕВЫЕ ОШИБКИ / СЧЁТЧИКИ С ЗАГРУЗКИ</b>"]
        error_items = network_errors.get("items") or []
        if not error_items:
            lines.append("Ошибок и отброшенных пакетов не зарегистрировано." if network_errors.get("available") else "Нет данных.")
        for item in error_items[:6]:
            lines.append(
                f"{html.escape(str(item.get('name')))}: ошибки {item.get('errors_in', 0)}/{item.get('errors_out', 0)} · "
                f"потери {item.get('drops_in', 0)}/{item.get('drops_out', 0)} (RX/TX)"
            )
        os_errors = data.get("os_errors") or {}
        events = os_errors.get("items") or []
        lines += ["", "<b>ОШИБКИ ОС / SYSTEM / 24 ЧАСА</b>"]
        if not events:
            lines.append("Критических событий не найдено." if os_errors.get("available") else "Журнал недоступен.")
        for event in events[:4]:
            lines.append(
                f"{html.escape(str(event.get('ProviderName') or 'Windows'))} · ID {event.get('Id', '—')}\n"
                + html.escape(str(event.get("message") or "")[:180])
            )
        return "\n".join(lines)

    async def home(self, user):
        self.pending.pop(user, None)
        rows = [[("🖥 Устройства", "agents:0"), ("▦ Группы", "groups")]]
        if self.s.access.super(user):
            rows += [
                [("▶ Сценарии", "actions"), ("🔄 Обновления", "rollouts")],
                [("👤 Администраторы", "admins"), ("🛡 Функции", "features")],
                [("📋 Журнал аудита", "audit:0")],
            ]
        agents = [
            agent
            for agent in self.s.store.rows("SELECT * FROM agents ORDER BY name,id")
            if self.s.access.allowed(user, agent, "view")
        ]
        online = sum(
            1 for agent in agents
            if agent["enabled"] and agent["seen"] and time.time() - agent["seen"] < 60
        )
        await self.panel(
            user,
            "<b>INFILTRATOR / CONTROL</b>\n"
            f"🟢 ПК онлайн: <b>{online}</b> · Всего агентов: <b>{len(agents)}</b>",
            rows,
        )

    async def callback(self, user, data):
        parts = data.split(":")
        op = parts[0]
        if op not in {"deactivate", "catalogsync"}:
            self.catalog_watches.pop(user, None)
        if op == "home":
            return await self.home(user)
        if op == "agents":
            page = max(0, int(parts[1]))
            agents = [
                a
                for a in self.s.store.rows("SELECT * FROM agents ORDER BY name,id")
                if self.s.access.allowed(user, a, "view")
            ]
            rows = [
                [(("🟢 " if time.time() - a["seen"] < 60 else "⚫ ") + a["name"], "pc:" + a["id"])]
                for a in agents[page * 8 : page * 8 + 8]
            ]
            rows += [[("←", f"agents:{max(0,page-1)}"), ("→", f"agents:{page+1}")], [("Главная", "home")]]
            return await self.panel(user, f"<b>УСТРОЙСТВА / {len(agents)}</b>", rows)
        if op in {"deactivate", "catalogsync"}:
            agent = self.agent(user, parts[1])
            if op == "catalogsync":
                job = self.s.queue_catalog(user, agent["id"])
                self.catalog_watches[user] = (agent["id"], job, time.time() + 900)
            ready = self.s.catalog_ready(agent)
            status = self.s.store.one("SELECT * FROM catalog_status WHERE agent_id=?", (agent["id"],))
            detail = status["detail"] if status else "Требуется ручная синхронизация"
            if status and status["ready"] and not ready:
                detail = "Каталог изменён, проверка устарела или синхронизация ещё выполняется."
            title = "✅ Синхронизирован" if ready else "⚠️ Не готов"
            rows = [
                [(title, "deactivate:" + agent["id"])],
                [("Синхронизировать", "catalogsync:" + agent["id"])],
                [
                    (
                        "Запустить сценарий" if ready else "🔒 Требуется синхронизация",
                        ("runlist:" if ready else "deactivate:") + agent["id"],
                    )
                ],
            ]
            if op == "catalogsync":
                detail = "Синхронизация поставлена в очередь. Статус обновится после ответа агента."
            return await self.panel(
                user,
                "<b>СИНХРОНИЗАЦИЯ КАТАЛОГА</b>\n" + html.escape(detail),
                rows + [[("Назад", "remote:" + agent["id"])]],
            )
        if op in {"pc", "pcnet", "pcerrors", "pcdiag", "cypish", "copy", "runlist"}:
            agent = self.agent(user, parts[1])
            if op == "runlist":
                if not self.s.catalog_ready(agent):
                    return await self.callback(user, "remote:" + agent["id"])
                actions = [
                    a
                    for a in self.s.store.rows("SELECT * FROM actions ORDER BY name")
                    if self.s.access.can_run(user, agent, a)
                ]
                page = max(0, int(parts[2])) if len(parts) > 2 else 0
                rows = [
                    [
                        (
                            (
                                "PowerShell"
                                if a["filename"].lower().endswith(".ps1")
                                else a["filename"].rsplit(".", 1)[-1].upper()
                            )
                            + " · "
                            + a["name"],
                            f"run:{agent['id']}:{a['id']}",
                        )
                    ]
                    for a in actions[page * 20 : page * 20 + 20]
                ]
                navigation = []
                if page:
                    navigation.append(("←", f"runlist:{agent['id']}:{page - 1}"))
                if len(actions) > (page + 1) * 20:
                    navigation.append(("→", f"runlist:{agent['id']}:{page + 1}"))
                if navigation:
                    rows.append(navigation)
                return await self.panel(
                    user,
                    "<b>ВЫБОР СЦЕНАРИЯ / SYSTEM</b>\nПоказаны только файлы, доступные этому ПК и вашей учётной записи.",
                    rows + [[("Назад", "remote:" + agent["id"])]],
                )
            if op == "cypish":
                actions = [
                    a for a in self.s.store.rows("SELECT * FROM actions WHERE enabled=1 ORDER BY filename,id")
                    if self.s.access.action_enabled(agent, a)
                ]
                states = {
                    row["action_id"]: row
                    for row in self.s.store.rows(
                        "SELECT * FROM catalog_file_status WHERE agent_id=?", (agent["id"],)
                    )
                }
                icons = {"match": "🟢", "mismatch": "🟠", "error": "🟠", "missing": "⚫"}
                ready = self.s.catalog_ready(agent)
                rows = []
                for action in actions:
                    state = states.get(action["id"], {}).get("state", "missing")
                    target = f"run:{agent['id']}:{action['id']}" if state == "match" and ready and self.s.access.can_run(user, agent, action) else "catalogsync:" + agent["id"]
                    rows.append([(f"{icons[state]} {action['filename']}", target)])
                matched = sum(states.get(a["id"], {}).get("state") == "match" for a in actions)
                lines = [
                    f"<b>CYPISH_MODE / {html.escape(agent['name'])}</b>",
                    f"Совпадает: <b>{matched}</b> из <b>{len(actions)}</b>",
                    "🟢 SHA-256 совпадает · 🟠 файл изменён · ⚫ файл отсутствует",
                    "Запуск от SYSTEM доступен только при полной готовности каталога и подтверждении PIN.",
                ]
                if not actions:
                    lines.append("На сервере этому ПК ещё не назначены сценарии.")
                rows += [[("🔄 Обновить статус", "cypish:" + agent["id"]), ("⇅ Синхронизировать", "catalogsync:" + agent["id"])]]
                if self.s.access.super(user):
                    rows += [[("➕ Добавить / изменить", "remoteupload:" + agent["id"]), ("🛡 Назначить файлы", "remoteactions:" + agent["id"])]]
                rows += [[("Назад к ПК", "pc:" + agent["id"])]]
                return await self.panel(user, "\n".join(lines), rows)
            latest = json.loads(agent["latest"])
            if op == "pcdiag":
                rows = self.pc_tabs(agent["id"], "pcdiag") + self.pc_actions(agent["id"], True) + [
                    [("🔄 Обновить", "pcdiag:" + agent["id"]), ("Устройства", "agents:0")],
                ]
                return await self.panel(user, self.diagnostics_card(agent, latest)[:4000], rows)
            if op == "pcnet":
                rows = self.pc_tabs(agent["id"], "pcnet") + self.pc_actions(agent["id"]) + [
                    [("🔄 Обновить", "pcnet:" + agent["id"]), ("Устройства", "agents:0")],
                ]
                return await self.panel(user, self.network_card(agent, latest), rows)
            if op == "pcerrors":
                events = self.error_events(agent["id"])
                lines = [f"<b>⚠️ ОШИБКИ / {html.escape(agent['name'])}</b>"]
                if not events:
                    lines.append("Ошибок в сохранённом журнале не найдено.")
                for event in events:
                    timestamp = time.strftime("%d.%m %H:%M:%S UTC", time.gmtime(event["ts"]))
                    lines.append(f"<code>{timestamp}</code> <b>{html.escape(event['kind'])}</b>\n<pre>{html.escape(event['detail'][:700])}</pre>")
                rows = self.pc_tabs(agent["id"], "pcerrors") + self.pc_actions(agent["id"]) + [
                    [("🔄 Обновить", "pcerrors:" + agent["id"]), ("Устройства", "agents:0")],
                ]
                return await self.panel(user, "\n".join(lines)[:4000], rows)
            text = self.telemetry_card(agent, latest)
            if op == "copy":
                plain = (
                    text.replace("<b>", "")
                    .replace("</b>", "")
                    .replace("<i>", "")
                    .replace("</i>", "")
                    .replace("<code>", "")
                    .replace("</code>", "")
                )
                return await self.panel(
                    user, "<pre>" + html.escape(plain[:3400]) + "</pre>", [[("Назад", "pc:" + agent["id"])]]
                )
            rows = self.pc_tabs(agent["id"], "pc") + self.pc_actions(agent["id"]) + [
                [("🔄 Обновить", "pc:" + agent["id"]), ("Копировать", "copy:" + agent["id"])],
            ]
            if self.s.access.super(user):
                rows += [
                    [("ZIP на рабочий стол", "desktopzip:" + agent["id"]), ("Обслуживание", "maint:" + agent["id"])],
                    [("Назначить группу", "move:" + agent["id"])],
                    [("Отключить ПК" if agent["enabled"] else "Включить ПК", "enablepc:" + agent["id"])],
                ]
            return await self.panel(user, text, rows + [[("Устройства", "agents:0")]])
        if op == "remote":
            agent = self.agent(user, parts[1])
            ready = self.s.catalog_ready(agent)
            actions = self.s.store.rows("SELECT * FROM actions ORDER BY name")
            runnable = [a for a in actions if self.s.access.can_run(user, agent, a)]
            status = self.s.store.one("SELECT * FROM catalog_status WHERE agent_id=?", (agent["id"],))
            text = (
                f"<b>▶ УДАЛЁННОЕ ВЫПОЛНЕНИЕ</b>\nПК: <code>{html.escape(agent['name'])}</code>\n"
                f"Каталог: {'✅ синхронизирован' if ready else '⚠️ требуется синхронизация'}\n"
                f"Доступно для запуска: <b>{len(runnable)}</b> из {len(actions)}\n"
                f"Проверка: {html.escape((status or {}).get('checked') and time.strftime('%d.%m %H:%M:%S', time.gmtime(status['checked'])) or 'не выполнялась')}\n\n"
                "Запуск выполняется от SYSTEM только после проверки всего каталога, SHA-256, прав, версии и PIN."
            )
            rows = [[("▶ Выбрать и запустить", "runlist:" + agent["id"])]] if ready else []
            rows += [[("🔄 Синхронизировать каталог", "catalogsync:" + agent["id"])]]
            if self.s.access.super(user):
                rows += [
                    [("➕ Добавить BAT / EXE / PS1", "remoteupload:" + agent["id"])],
                    [("🛡 Файлы и права на этом ПК", "remoteactions:" + agent["id"])],
                ]
                if "shell" in self.s.store.setting("capabilities:" + agent["id"], []):
                    rows += [[("⌨ CMD.exe", "shellcmd:" + agent["id"]), ("⌨ PowerShell", "shellps:" + agent["id"])]]
            rows += [[("Назад к ПК", "pc:" + agent["id"])]]
            return await self.panel(user, text, rows)
        if op == "remoteactions":
            agent = self.agent(user, parts[1])
            self.s.access.require_super(user)
            rows = []
            for action in self.s.store.rows("SELECT * FROM actions ORDER BY name"):
                allowed = self.s.access.action_enabled(agent, action)
                icon = "✅" if allowed else "○"
                rows.append([(f"{icon} {action['name']} · {action['filename'].rsplit('.', 1)[-1].upper()}", f"agentaction:{agent['id']}:{action['id']}")])
            return await self.panel(
                user,
                f"<b>ФАЙЛЫ И ПРАВА / {html.escape(agent['name'])}</b>\n✅ разрешено · ○ выключено или не назначено",
                rows[:60] + [[("➕ Добавить файл", "remoteupload:" + agent["id"])], [("Назад", "remote:" + agent["id"])]],
            )
        if op == "run":
            agent = self.agent(user, parts[1])
            action = self.s.store.one("SELECT * FROM actions WHERE id=?", (parts[2],))
            if not action or not self.s.access.can_run(user, agent, action):
                raise PermissionError("Запуск запрещён")
            if not self.s.catalog_ready(agent):
                raise ValueError("Требуется ручная синхронизация каталога")
            description = f"<b>ЗАПУСК ОТ SYSTEM</b>\nПК: {html.escape(agent['name'])}\nФайл: {html.escape(action['filename'])}\nВерсия: {action['version']}\nЛимит: {action['timeout']} с\nВведите PIN для подтверждения."
            return await self.prompt(user, "execute", description, agent["id"], action["id"], action["version"])
        if op == "jobs":
            agent = self.agent(user, parts[1])
            if self.s.access.super(user):
                jobs = self.s.store.rows(
                    "SELECT * FROM jobs WHERE agent_id=? ORDER BY created DESC LIMIT 8", (agent["id"],)
                )
            else:
                jobs = self.s.store.rows(
                    "SELECT * FROM jobs WHERE agent_id=? AND admin_id=? ORDER BY created DESC LIMIT 8",
                    (agent["id"], user),
                )
            entries = []
            for job in jobs:
                detail = job["result"] or ""
                if job["action_id"].startswith("@shell_") and detail:
                    try:
                        result = json.loads(detail)
                        detail = (
                            f"exit={result.get('exit_code', '—')} · {result.get('status', '—')}\n"
                            f"stdout:\n{result.get('stdout', '')[:1800]}\n"
                            f"stderr:\n{result.get('stderr', '')[:800]}"
                        )
                    except ValueError:
                        pass
                entries.append(f"{job['action_id']} / {job['state']}\n{detail[:2200]}")
            text = "\n\n".join(entries)
            return await self.panel(
                user,
                "<b>ЗАДАНИЯ</b>\n<pre>" + html.escape(text) + "</pre>",
                [[("Обновить", "jobs:" + agent["id"]), ("Назад", "pc:" + agent["id"])]],
            )
        if op == "groups":
            groups = self.s.store.rows("SELECT * FROM groups ORDER BY name")
            rows = [
                [(g["name"], f"group:{g['id']}")]
                for g in groups
                if self.s.access.super(user)
                or self.s.store.one(
                    "SELECT 1 FROM grants WHERE admin_id=? AND scope='group' AND target=?", (user, str(g["id"]))
                )
            ]
            if self.s.access.super(user):
                rows += [[("Создать группу", "newgroup")], [("Привязать без группы", "pair:0")]]
            return await self.panel(user, "<b>ГРУППЫ</b>", rows[:80] + [[("Главная", "home")]])
        if op == "group":
            group = self.s.store.one("SELECT * FROM groups WHERE id=?", (int(parts[1]),))
            if not group:
                raise ValueError("Группа отсутствует")
            rows = [
                [(a["name"], "pc:" + a["id"])]
                for a in self.s.store.rows("SELECT * FROM agents WHERE group_id=?", (group["id"],))
                if self.s.access.allowed(user, a, "view")
            ]
            if self.s.access.super(user):
                rows += [
                    [("Привязать ПК", f"pair:{group['id']}"), ("Действия", f"policy:group:{group['id']}")],
                    [("Переименовать", f"renamegroup:{group['id']}"), ("Удалить группу", f"deletegroup:{group['id']}")],
                ]
            return await self.panel(user, html.escape(group["name"]), rows[:80] + [[("Группы", "groups")]])
        self.s.access.require_super(user)
        if op in {"shellcmd", "shellps"}:
            agent = self.agent(user, parts[1])
            self.s.access.require_super(user)
            shell = "cmd" if op == "shellcmd" else "powershell"
            if "shell" not in self.s.store.setting("capabilities:" + agent["id"], []):
                raise ValueError("Обновите агент перед использованием прямых команд")
            return await self.prompt(
                user,
                "shellcode",
                f"<b>ПРЯМАЯ КОМАНДА / {shell.upper()}</b>\nОтправьте код одним сообщением. Выполнение от SYSTEM, лимит 300 секунд. Следующим сообщением потребуется PIN.",
                agent["id"],
                shell,
            )
        if op == "remoteupload":
            agent = self.agent(user, parts[1])
            return await self.prompt(
                user,
                "remoteupload",
                "<b>ДОБАВЛЕНИЕ ФАЙЛА</b>\nОтправьте BAT, EXE или PS1 документом до 20 МБ.\n"
                "После загрузки файл останется выключенным. На следующем экране включите его и разрешите для этого ПК, затем синхронизируйте каталог.",
                agent["id"],
            )
        if op == "agentaction":
            agent = self.agent(user, parts[1])
            action = self.s.store.one("SELECT * FROM actions WHERE id=?", (parts[2],))
            if not action:
                raise ValueError("Действие отсутствует")
            policy = self.s.store.one(
                "SELECT allowed FROM policies WHERE scope='agent' AND target=? AND action_id=?", (agent["id"], action["id"])
            )
            policy_text = "наследуется от группы" if not policy else ("разрешено на этом ПК" if policy["allowed"] else "запрещено на этом ПК")
            ready = self.s.catalog_ready(agent)
            text = (
                f"<b>{html.escape(action['name'])}</b>\nФайл: <code>{html.escape(action['filename'])}</code>\n"
                f"ID: <code>{action['id']}</code> · версия: {action['version']}\n"
                f"Состояние файла: {'включён' if action['enabled'] else 'выключен'}\n"
                f"Политика: {html.escape(policy_text)}\n"
                f"Итог для ПК: {'✅ разрешён' if self.s.access.action_enabled(agent, action) else '🔒 не разрешён'}\n"
                f"Каталог: {'готов' if ready else 'требуется синхронизация'}\n"
                f"Аргументы: <code>{html.escape(action['args'])}</code> · таймаут: {action['timeout']} сек.\n\n"
                "Для обычного администратора нужны права «Просмотр ПК» и «Запуск действия»."
            )
            rows = [[("✅ Включить и разрешить на ПК", f"agentauthorize:{agent['id']}:{action['id']}")]]
            rows += [[("🔁 Разрешить → запретить → наследовать", f"agentpolicy:{agent['id']}:{action['id']}")]]
            rows += [[("👤 Выдать права администратору", f"agentgrant:{agent['id']}:{action['id']}")]]
            if self.s.access.can_run(user, agent, action) and ready:
                rows += [[("▶ Запустить от SYSTEM", f"run:{agent['id']}:{action['id']}")]]
            rows += [[("⚙ Параметры файла", "action:" + action["id"]), ("🔄 Синхронизировать", "catalogsync:" + agent["id"])]]
            rows += [[("Назад к файлам", "remoteactions:" + agent["id"])]]
            return await self.panel(user, text, rows)
        if op == "agentauthorize":
            agent = self.agent(user, parts[1])
            action = self.s.store.one("SELECT * FROM actions WHERE id=?", (parts[2],))
            if not action:
                raise ValueError("Действие отсутствует")
            with self.s.store.connect() as db:
                db.execute("UPDATE actions SET enabled=1 WHERE id=?", (action["id"],))
                db.execute("INSERT OR REPLACE INTO policies VALUES('agent',?,?,1)", (agent["id"], action["id"]))
                db.execute("DELETE FROM catalog_status WHERE agent_id=?", (agent["id"],))
            self.s.store.audit(user, "action.authorized", {"action": action["id"], "scope": "agent"}, agent["id"])
            return await self.callback(user, f"agentaction:{agent['id']}:{action['id']}")
        if op == "agentpolicy":
            agent = self.agent(user, parts[1])
            action_id = parts[2]
            row = self.s.store.one(
                "SELECT allowed FROM policies WHERE scope='agent' AND target=? AND action_id=?", (agent["id"], action_id)
            )
            with self.s.store.connect() as db:
                if not row:
                    db.execute("INSERT INTO policies VALUES('agent',?,?,1)", (agent["id"], action_id))
                elif row["allowed"]:
                    db.execute(
                        "UPDATE policies SET allowed=0 WHERE scope='agent' AND target=? AND action_id=?", (agent["id"], action_id)
                    )
                else:
                    db.execute(
                        "DELETE FROM policies WHERE scope='agent' AND target=? AND action_id=?", (agent["id"], action_id)
                    )
                db.execute("DELETE FROM catalog_status WHERE agent_id=?", (agent["id"],))
                db.execute("UPDATE jobs SET state='cancelled' WHERE agent_id=? AND action_id=? AND state='pending'", (agent["id"], action_id))
            self.s.store.audit(user, "policy.cycled", {"action": action_id}, agent["id"])
            return await self.callback(user, f"agentaction:{agent['id']}:{action_id}")
        if op == "agentgrant":
            agent = self.agent(user, parts[1])
            action_id = parts[2]
            rows = []
            for admin in self.s.store.rows("SELECT * FROM admins WHERE enabled=1 AND role='admin' ORDER BY id"):
                exists = self.s.store.one(
                    "SELECT 1 FROM grants WHERE admin_id=? AND scope='agent' AND target=? AND permission=?",
                    (admin["id"], agent["id"], "run:" + action_id),
                )
                rows.append([(("✅ " if exists else "👤 ") + str(admin["id"]), f"agentgrantset:{agent['id']}:{action_id}:{admin['id']}")])
            return await self.panel(
                user,
                "<b>ВЫДАЧА ПРАВ</b>\nАдминистратор получит «Просмотр этого ПК» и «Запуск этого действия».",
                rows + [[("Назад", f"agentaction:{agent['id']}:{action_id}")]],
            )
        if op == "agentgrantset":
            agent = self.agent(user, parts[1])
            action_id, target = parts[2], int(parts[3])
            existing = self.s.store.one(
                "SELECT 1 FROM grants WHERE admin_id=? AND scope='agent' AND target=? AND permission=?",
                (target, agent["id"], "run:" + action_id),
            )
            with self.s.store.connect() as db:
                for permission in ("view", "run:" + action_id):
                    if existing:
                        db.execute(
                            "DELETE FROM grants WHERE admin_id=? AND scope='agent' AND target=? AND permission=?",
                            (target, agent["id"], permission),
                        )
                    else:
                        db.execute("INSERT OR IGNORE INTO grants VALUES(?,'agent',?,?)", (target, agent["id"], permission))
                if existing:
                    db.execute("UPDATE jobs SET state='cancelled' WHERE admin_id=? AND state='pending'", (target,))
            self.s.store.audit(
                user,
                "rights.action_revoked" if existing else "rights.action_granted",
                {"target": target, "action": action_id, "scope": "agent"},
                agent["id"],
            )
            return await self.callback(user, f"agentaction:{agent['id']}:{action_id}")
        if op == "desktopzip":
            agent = self.agent(user, parts[1])
            return await self.prompt(
                user,
                "desktopzip",
                "Отправьте ZIP до 20 МБ. Архив будет сохранён на рабочий стол единственного активного пользователя без распаковки и запуска. Имя файла: латиница, цифры, дефис или подчёркивание.",
                agent["id"],
            )
        if op == "rollouts":
            records = self.s.store.rows("SELECT * FROM rollouts ORDER BY created DESC LIMIT 8")
            text = "\n".join(
                f"{r['version']} / {r['state']} / осталось {len(json.loads(r['targets']))}" for r in records
            )
            rows = [[("Все устройства", "bulkversions:all")]] + [
                [(g["name"], f"bulkversions:{g['id']}")]
                for g in self.s.store.rows("SELECT * FROM groups ORDER BY name")
            ]
            return await self.panel(
                user,
                "<b>ОБНОВЛЕНИЯ</b>\nСначала один ПК, затем партии по пять. Ошибка останавливает распространение.\n"
                + html.escape(text),
                rows[:80] + [[("Загрузить версию", "releaseupload")], [("Главная", "home")]],
            )
        if op == "bulkversions":
            rows = [
                [(r["version"], f"bulkconfirm:{parts[1]}:{r['version']}")]
                for r in self.s.store.rows("SELECT * FROM releases ORDER BY created DESC")
            ]
            return await self.panel(
                user, "Выберите версию для группы устройств.", rows[:80] + [[("Назад", "rollouts")]]
            )
        if op == "bulkconfirm":
            agents = (
                self.s.store.rows("SELECT * FROM agents WHERE enabled=1 ORDER BY name")
                if parts[1] == "all"
                else self.s.store.rows(
                    "SELECT * FROM agents WHERE enabled=1 AND group_id=? ORDER BY name", (int(parts[1]),)
                )
            )
            targets = [a["id"] for a in agents]
            names = ", ".join(a["name"] for a in agents)
            return await self.prompt(
                user,
                "rollout",
                f"Обновление {len(targets)} ПК до {html.escape(parts[2])}.\n{html.escape(names[:2500])}\nВведите PIN.",
                targets,
                parts[2],
            )
        if op == "deletegroup":
            return await self.prompt(
                user,
                "deletegroup",
                "Агенты перейдут в «Без группы», права через группу будут сняты. Введите PIN.",
                int(parts[1]),
            )
        if op == "maint":
            rows = [
                [("Обновить", "versions:" + parts[1]), ("Откатить", "rollback:" + parts[1])],
                [("Удалить агент с ПК", "uninstall:" + parts[1])],
                [("Назад", "pc:" + parts[1])],
            ]
            return await self.panel(user, "<b>ОБСЛУЖИВАНИЕ АГЕНТА</b>", rows)
        if op == "versions":
            rows = [
                [(r["version"], "update:" + parts[1] + ":" + r["version"])]
                for r in self.s.store.rows("SELECT * FROM releases ORDER BY created DESC")
            ]
            return await self.panel(
                user,
                "Выберите версию.",
                rows[:60] + [[("Загрузить версию", "releaseupload")], [("Назад", "maint:" + parts[1])]],
            )
        if op == "releaseupload":
            return await self.prompt(
                user,
                "releaseupload",
                "Отправьте ZIP сборки агента. В подписи укажите уникальную версию (до 20 символов).",
            )
        if op in {"update", "rollback", "uninstall"}:
            agent = self.agent(user, parts[1])
            description = {
                "update": "Установка новой версии с перезапуском агента",
                "rollback": "Возврат предыдущей стабильной версии",
                "uninstall": "Удаление службы, трея и всех файлов агента; связь с ПК будет потеряна",
            }[op]
            return await self.prompt(
                user,
                "maintenance",
                f"{html.escape(description)}\nПК: {html.escape(agent['name'])}\nВведите PIN.",
                parts[1],
                op,
                parts[2] if len(parts) > 2 else None,
            )
        if op == "newgroup":
            return await self.prompt(user, "newgroup", "Введите название группы.")
        if op == "renamegroup":
            return await self.prompt(user, "renamegroup", "Введите новое название группы.", int(parts[1]))
        if op == "pair":
            code = self.s.pair_code(user, int(parts[1]) or None)
            return await self.panel(
                user,
                "Код действует 15 минут, используется один раз:\n<code>" + code + "</code>",
                [[("Группы", "groups")]],
            )
        if op == "move":
            return await self.prompt(
                user, "move", "Введите ID группы или 0 для «Без группы».\n" + self.group_text(), parts[1]
            )
        if op == "enablepc":
            self.s.store.execute("UPDATE agents SET enabled=1-enabled WHERE id=?", (parts[1],))
            self.s.store.audit(user, "agent.access_changed", {}, parts[1])
            return await self.callback(user, "pc:" + parts[1])
        if op == "admins":
            rows = [
                [(f"{a['id']} / {a['role']} / {'ON' if a['enabled'] else 'OFF'}", f"admin:{a['id']}")]
                for a in self.s.store.rows("SELECT * FROM admins ORDER BY id")
            ]
            return await self.panel(
                user, "<b>АДМИНИСТРАТОРЫ</b>", rows + [[("Добавить", "newadmin")], [("Главная", "home")]]
            )
        if op == "newadmin":
            return await self.prompt(user, "newadmin", "Введите Telegram ID и PIN через пробел. PIN: 6–12 цифр.")
        if op == "admin":
            target = int(parts[1])
            admin = self.s.store.one("SELECT * FROM admins WHERE id=?", (target,))
            if not admin:
                raise ValueError("Администратор отсутствует")
            rows = [
                [("Назначить права", f"grant:{target}"), ("Снять все права", f"revoke:{target}")],
                [("Сменить PIN", f"pin:{target}"), ("Вкл/выкл", f"toggleadmin:{target}")],
                [("Сменить роль", f"role:{target}")],
                [("Назад", "admins")],
            ]
            grants = self.s.store.rows("SELECT scope,target,permission FROM grants WHERE admin_id=?", (target,))
            return await self.panel(
                user,
                f"<b>{target} / {admin['role']}</b>\n<pre>"
                + html.escape(json.dumps(grants, ensure_ascii=False, indent=2)[:3000])
                + "</pre>",
                rows,
            )
        if op == "grant":
            target = parts[1]
            rows = [
                [("Группа: " + g["name"], f"grantscope:{target}:group:{g['id']}")]
                for g in self.s.store.rows("SELECT * FROM groups ORDER BY name")
            ]
            rows += [
                [("ПК: " + a["name"], f"grantscope:{target}:agent:{a['id']}")]
                for a in self.s.store.rows("SELECT * FROM agents ORDER BY name")
            ]
            return await self.panel(
                user, "Выберите группу или устройство.", rows[:80] + [[("Назад", "admin:" + target)]]
            )
        if op == "grantscope":
            target, scope, resource = parts[1:]
            permissions = [("Телеметрия и просмотр", "view")] + [
                ("Запуск: " + a["name"], "run:" + a["id"])
                for a in self.s.store.rows("SELECT * FROM actions ORDER BY name")
            ]
            rows = []
            for title, permission in permissions:
                exists = self.s.store.one(
                    "SELECT 1 FROM grants WHERE admin_id=? AND scope=? AND target=? AND permission=?",
                    (int(target), scope, resource, permission),
                )
                rows.append(
                    [(("✓ " if exists else "○ ") + title, f"granttoggle:{target}:{scope}:{resource}:{permission}")]
                )
            return await self.panel(
                user, "Разрешения администратора " + target, rows[:80] + [[("Назад", "grant:" + target)]]
            )
        if op == "granttoggle":
            target, scope, resource = parts[1:4]
            permission = ":".join(parts[4:])
            values = (int(target), scope, resource, permission)
            exists = self.s.store.one(
                "SELECT 1 FROM grants WHERE admin_id=? AND scope=? AND target=? AND permission=?", values
            )
            if exists:
                self.s.store.execute(
                    "DELETE FROM grants WHERE admin_id=? AND scope=? AND target=? AND permission=?", values
                )
                self.s.store.execute(
                    "UPDATE jobs SET state='cancelled' WHERE admin_id=? AND state='pending'", (int(target),)
                )
            else:
                self.s.store.execute("INSERT INTO grants VALUES(?,?,?,?)", values)
            self.s.store.audit(
                user,
                "rights.changed",
                {
                    "target": target,
                    "scope": scope,
                    "resource": resource,
                    "permission": permission,
                    "allowed": not bool(exists),
                },
            )
            return await self.callback(user, f"grantscope:{target}:{scope}:{resource}")
        if op == "pin":
            text = (
                "Введите новый PIN."
                if op == "pin"
                else "Формат: group ID view или agent ID view. Для запуска: group ID run:ID_действия. Для удаления права добавьте - перед типом: -group ID view.\n"
                + self.group_text()
            )
            return await self.prompt(user, op, text, int(parts[1]))
        if op == "revoke":
            self.s.store.execute("DELETE FROM grants WHERE admin_id=?", (int(parts[1]),))
            self.s.store.execute(
                "UPDATE jobs SET state='cancelled' WHERE admin_id=? AND state='pending'", (int(parts[1]),)
            )
            self.s.store.audit(user, "rights.revoked", {"target": parts[1]})
            return await self.callback(user, "admin:" + parts[1])
        if op in {"toggleadmin", "role"}:
            admin = self.s.store.one("SELECT * FROM admins WHERE id=?", (int(parts[1]),))
            role = ("admin" if admin["role"] == "super" else "super") if op == "role" else admin["role"]
            self.s.set_admin(
                user,
                admin["id"],
                role=role,
                enabled=not admin["enabled"] if op == "toggleadmin" else bool(admin["enabled"]),
            )
            return await self.callback(user, "admins")
        if op == "actions":
            rows = [
                [(f"{'●' if a['enabled'] else '○'} {a['name']} v{a['version']}", "action:" + a["id"])]
                for a in self.s.store.rows("SELECT * FROM actions ORDER BY name")
            ]
            return await self.panel(
                user,
                "<b>КАТАЛОГ / BAT · EXE · PowerShell</b>",
                rows[:80] + [[("Загрузить документ", "upload")], [("Главная", "home")]],
            )
        if op == "upload":
            return await self.prompt(
                user,
                "upload",
                "Отправьте BAT, EXE или PS1 документом (до 20 МБ). После загрузки включите действие и разрешите его для нужного ПК или группы.",
                parts[1] if len(parts) > 1 else None,
            )
        if op == "action":
            a = self.s.store.one("SELECT * FROM actions WHERE id=?", (parts[1],))
            if not a:
                raise ValueError("Действие отсутствует")
            text = f"<b>{html.escape(a['name'])}</b>\nID: <code>{a['id']}</code>\nКатегория: {html.escape(a['category'])}\nВерсия: {a['version']}\nSYSTEM / PIN обязателен\nАргументы: <code>{html.escape(a['args'])}</code>\nТаймаут: {a['timeout']} с"
            return await self.panel(
                user,
                text,
                [
                    [("Вкл/выкл", "toggleaction:" + a["id"]), ("Изменить", "editaction:" + a["id"])],
                    [("Новая версия файла", "upload:" + a["id"])],
                    [("🗑 Удалить сценарий", "deleteaction:" + a["id"])],
                    [("Назад", "actions")],
                ],
            )
        if op == "deleteaction":
            action = self.s.store.one("SELECT * FROM actions WHERE id=?", (parts[1],))
            if not action:
                raise ValueError("Действие отсутствует")
            return await self.prompt(
                user, "deleteaction",
                f"<b>УДАЛЕНИЕ СЦЕНАРИЯ</b>\n{html.escape(action['filename'])}\n"
                "Действие и его назначения будут удалены. На агентах файл исчезнет после синхронизации. Введите PIN.",
                action["id"],
            )
        if op == "toggleaction":
            self.s.store.execute("UPDATE actions SET enabled=1-enabled WHERE id=?", (parts[1],))
            self.s.store.execute("UPDATE jobs SET state='cancelled' WHERE action_id=? AND state='pending'", (parts[1],))
            self.s.store.audit(user, "action.toggled", {"action": parts[1]})
            return await self.callback(user, "action:" + parts[1])
        if op == "editaction":
            return await self.prompt(
                user,
                "editaction",
                'Отправьте четыре строки: название, категория, таймаут в секундах (1–3600), аргументы JSON-массивом, например ["/quiet"].',
                parts[1],
            )
        if op == "policy":
            rows = []
            for action in self.s.store.rows("SELECT * FROM actions ORDER BY name"):
                row = self.s.store.one(
                    "SELECT allowed FROM policies WHERE scope=? AND target=? AND action_id=?", (parts[1], parts[2], action["id"])
                )
                state = "○ наследуется" if not row else ("✅ разрешено" if row["allowed"] else "⛔ запрещено")
                rows.append([(f"{state} · {action['name']}", f"policyset:{parts[1]}:{parts[2]}:{action['id']}")])
            back = "remoteactions:" + parts[2] if parts[1] == "agent" else "group:" + parts[2]
            return await self.panel(
                user,
                "<b>ПОЛИТИКИ ВЫПОЛНЕНИЯ</b>\nНажатие переключает: разрешить → запретить → убрать назначение.",
                rows[:80] + [[("Назад", back)]],
            )
        if op == "policyset":
            row = self.s.store.one(
                "SELECT allowed FROM policies WHERE scope=? AND target=? AND action_id=?", tuple(parts[1:])
            )
            with self.s.store.connect() as db:
                if not row:
                    db.execute("INSERT INTO policies VALUES(?,?,?,1)", tuple(parts[1:]))
                    allowed = True
                elif row["allowed"]:
                    db.execute(
                        "UPDATE policies SET allowed=0 WHERE scope=? AND target=? AND action_id=?", tuple(parts[1:])
                    )
                    allowed = False
                else:
                    db.execute("DELETE FROM policies WHERE scope=? AND target=? AND action_id=?", tuple(parts[1:]))
                    allowed = None
            self.s.store.audit(
                user, "policy.changed", {"scope": parts[1], "target": parts[2], "action": parts[3], "allowed": allowed}
            )
            return await self.callback(user, f"policy:{parts[1]}:{parts[2]}")
        if op == "features":
            enabled = self.s.store.setting("execution_enabled", True)
            return await self.panel(
                user,
                "<b>ФУНКЦИИ СЕРВЕРА</b>",
                [[(f"Запуск заданий: {'ON' if enabled else 'OFF'}", "executiontoggle")], [("Главная", "home")]],
            )
        if op == "executiontoggle":
            enabled = not self.s.store.setting("execution_enabled", True)
            self.s.store.set_setting("execution_enabled", enabled)
            if not enabled:
                self.s.store.execute("UPDATE jobs SET state='cancelled' WHERE state='pending'")
            self.s.store.audit(user, "execution.changed", {"enabled": enabled})
            return await self.callback(user, "features")
        if op == "audit":
            page = max(0, int(parts[1]))
            rows = self.s.store.rows("SELECT * FROM audit ORDER BY id DESC LIMIT 8 OFFSET ?", (page * 8,))
            text = "\n\n".join(
                time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(r["ts"]))
                + f" / {r['actor']}\n{r['kind']} / {r['agent_id'] or '-'}\n{r['detail'][:220]}"
                for r in rows
            )
            return await self.panel(
                user,
                "<b>ЖУРНАЛ / 30 ДНЕЙ</b>\n<pre>" + html.escape(text) + "</pre>",
                [[("←", f"audit:{max(0,page-1)}"), ("→", f"audit:{page+1}")], [("Главная", "home")]],
            )
        raise ValueError("Неизвестное действие")

    def group_text(self):
        return "\n".join(
            f"{r['id']}: {html.escape(r['name'])}" for r in self.s.store.rows("SELECT * FROM groups ORDER BY name")
        )

    async def message(self, user, message):
        pending = self.pending.pop(user, None)
        if not pending:
            with contextlib.suppress(TelegramError, httpx.HTTPError, KeyError):
                await self.call("deleteMessage", chat_id=user, message_id=message["message_id"])
            return await self.home(user)
        mode, args, expiry = pending
        if expiry < time.time():
            raise ValueError("Время ввода истекло")
        text = message.get("text", "").strip()
        try:
            await self.call("deleteMessage", chat_id=user, message_id=message["message_id"])
        except TelegramError:
            pass
        if mode == "execute":
            self.s.enqueue(user, args[0], args[1], text, args[2])
            return await self.panel(
                user, "Задание поставлено в очередь. Срок ожидания — 5 минут.", [[("К устройству", "pc:" + args[0])]]
            )
        self.s.access.require_super(user)
        if mode == "shellcode":
            if not text:
                raise ValueError("Код команды не должен быть пустым")
            self.pending[user] = ("shellpin", (args[0], args[1], text), time.time() + 180)
            return await self.panel(
                user,
                "Код получен и сообщение удалено. Введите PIN для подписания задания.",
                [[("Отмена", "remote:" + args[0])]],
            )
        if mode == "shellpin":
            agent_id, shell, code = args
            job = self.s.queue_shell(user, agent_id, shell, code, text)
            return await self.panel(
                user,
                f"Команда {html.escape(shell)} поставлена в очередь.\nЗадание: <code>{job}</code>\nВывод появится в истории заданий.",
                [[("История заданий", "jobs:" + agent_id), ("К устройству", "pc:" + agent_id)]],
            )
        if mode == "rollout":
            self.s.rollout(user, args[0], args[1], text)
            return await self.callback(user, "rollouts")
        if mode == "deletegroup":
            if not self.s.check_pin(user, text):
                raise PermissionError("PIN неверен или заблокирован")
            with self.s.store.connect() as db:
                db.execute("DELETE FROM grants WHERE scope='group' AND target=?", (str(args[0]),))
                db.execute("DELETE FROM policies WHERE scope='group' AND target=?", (str(args[0]),))
                db.execute("DELETE FROM groups WHERE id=?", (args[0],))
            self.s.store.audit(user, "group.deleted", {"group": args[0]})
            return await self.callback(user, "groups")
        if mode == "deleteaction":
            if not self.s.check_pin(user, text):
                raise PermissionError("PIN неверен или заблокирован")
            action = self.s.store.one("SELECT * FROM actions WHERE id=?", (args[0],))
            if not action:
                raise ValueError("Действие уже удалено")
            with self.s.store.connect() as db:
                db.execute("DELETE FROM grants WHERE permission=?", ("run:" + args[0],))
                db.execute("UPDATE jobs SET state='cancelled' WHERE action_id=? AND state='pending'", (args[0],))
                db.execute("DELETE FROM actions WHERE id=?", (args[0],))
                db.execute("UPDATE catalog_status SET ready=0")
            self.s.store.audit(user, "action.deleted", {"action": args[0], "filename": action["filename"]})
            return await self.callback(user, "actions")
        if mode == "maintenance":
            self.s.maintenance(user, args[0], args[1], text, args[2])
            return await self.panel(
                user, "Задание обслуживания поставлено в очередь.", [[("К устройству", "pc:" + args[0])]]
            )
        if mode == "newgroup":
            if not 1 <= len(text) <= 80:
                raise ValueError("Название: от 1 до 80 символов")
            group = self.s.store.execute("INSERT INTO groups(name) VALUES(?)", (text,))
            self.s.store.audit(user, "group.created", {"id": group, "name": text})
            return await self.callback(user, "groups")
        if mode == "renamegroup":
            if not 1 <= len(text) <= 80:
                raise ValueError("Название: от 1 до 80 символов")
            self.s.store.execute("UPDATE groups SET name=? WHERE id=?", (text, args[0]))
            self.s.store.audit(user, "group.renamed", {"id": args[0], "name": text})
            return await self.callback(user, "groups")
        if mode == "move":
            self.s.store.execute("UPDATE agents SET group_id=? WHERE id=?", (int(text) or None, args[0]))
            self.s.store.audit(user, "agent.moved", {"group": int(text)}, args[0])
            return await self.callback(user, "pc:" + args[0])
        if mode == "newadmin":
            target, pin = text.split()
            self.s.set_admin(user, int(target), pin)
            return await self.callback(user, "admins")
        if mode == "pin":
            admin = self.s.store.one("SELECT * FROM admins WHERE id=?", (args[0],))
            self.s.set_admin(user, args[0], text, admin["role"], bool(admin["enabled"]))
            return await self.callback(user, "admin:" + str(args[0]))
        if mode == "grant":
            scope, target, permission = text.split()
            remove = scope.startswith("-")
            scope = scope.lstrip("-")
            if scope not in {"group", "agent"} or (permission != "view" and not permission.startswith("run:")):
                raise ValueError("Неверный формат права")
            table = "groups" if scope == "group" else "agents"
            if not self.s.store.one(f"SELECT id FROM {table} WHERE id=?", (target,)):
                raise ValueError("Группа или агент отсутствует")
            if permission.startswith("run:") and not self.s.store.one(
                "SELECT id FROM actions WHERE id=?", (permission[4:],)
            ):
                raise ValueError("Действие отсутствует")
            values = (args[0], scope, target, permission)
            if remove:
                self.s.store.execute(
                    "DELETE FROM grants WHERE admin_id=? AND scope=? AND target=? AND permission=?", values
                )
            else:
                self.s.store.execute("INSERT OR IGNORE INTO grants VALUES(?,?,?,?)", values)
            self.s.store.audit(
                user,
                "rights.changed",
                {"target": args[0], "scope": scope, "resource": target, "permission": permission, "removed": remove},
            )
            return await self.callback(user, "admin:" + str(args[0]))
        if mode == "editaction":
            name, category, timeout, raw_args = text.splitlines()
            arguments = json.loads(raw_args)
            if (
                not isinstance(arguments, list)
                or len(arguments) > 32
                or any(not isinstance(x, str) or len(x) > 500 for x in arguments)
            ):
                raise ValueError("Неверные аргументы")
            if not 1 <= int(timeout) <= 3600 or not 1 <= len(name) <= 80 or not 1 <= len(category) <= 80:
                raise ValueError("Проверьте название, категорию и таймаут")
            self.s.store.execute(
                "UPDATE actions SET name=?,category=?,timeout=?,args=?,version=version+1 WHERE id=?",
                (name, category, int(timeout), json.dumps(arguments), args[0]),
            )
            self.s.store.execute("UPDATE jobs SET state='cancelled' WHERE action_id=? AND state='pending'", (args[0],))
            self.s.store.audit(user, "action.edited", {"action": args[0]})
            return await self.callback(user, "action:" + args[0])
        if mode in {"upload", "remoteupload", "releaseupload", "desktopzip"}:
            document = message.get("document")
            if not document or document.get("file_size", 0) > 20 * 1024 * 1024:
                raise ValueError("Нужен документ размером до 20 МБ")
            info = await self.call("getFile", file_id=document["file_id"])
            content = bytearray()
            async with self.client.stream(
                "GET", f"https://api.telegram.org/file/bot{self.token}/{info['file_path']}"
            ) as response:
                response.raise_for_status()
                async for chunk in response.aiter_bytes():
                    content.extend(chunk)
                    if len(content) > 20 * 1024 * 1024:
                        raise ValueError("Файл больше 20 МБ")
            if mode == "desktopzip":
                self.s.send_zip(user, args[0], document.get("file_name", ""), bytes(content))
                return await self.panel(
                    user,
                    "Доставка ZIP поставлена в очередь. Результат появится в истории заданий.",
                    [[("История заданий", "jobs:" + args[0]), ("К устройству", "pc:" + args[0])]],
                )
            if mode == "remoteupload":
                action = self.s.upload(user, document.get("file_name", ""), bytes(content))
                return await self.panel(
                    user,
                    "<b>ФАЙЛ ЗАГРУЖЕН</b>\nОн пока выключен и недоступен агенту. Следующий шаг: включить, назначить права и синхронизировать каталог.",
                    [[("Настроить файл и права", f"agentaction:{args[0]}:{action}")], [("К удалённому выполнению", "remote:" + args[0])]],
                )
            if mode == "releaseupload":
                version = message.get("caption", "").strip()
                if len(version) > 20:
                    raise ValueError("Версия: до 20 символов")
                self.s.upload_release(user, version, bytes(content))
                return await self.panel(user, "Версия загружена.", [[("Главная", "home")]])
            action = self.s.upload(user, document.get("file_name", ""), bytes(content), args[0])
            return await self.callback(user, "action:" + action)

    async def handle(self, update):
        callback = update.get("callback_query")
        message = callback.get("message", {}) if callback else update.get("message", {})
        user = (callback or message).get("from", {}).get("id")
        if message.get("chat", {}).get("type") != "private" or message.get("chat", {}).get("id") != user:
            return
        if not self.s.access.admin(user):
            if callback:
                await self.call("answerCallbackQuery", callback_query_id=callback["id"], text="Нет доступа")
            return
        try:
            if callback:
                await self.call("answerCallbackQuery", callback_query_id=callback["id"])
                record = self.s.store.one(
                    "SELECT data FROM callbacks WHERE id=? AND user_id=? AND expires>?",
                    (callback.get("data", ""), user, time.time()),
                )
                if not record:
                    return await self.home(user)
                self.pending.pop(user, None)
                await self.callback(user, record["data"])
            else:
                await self.message(user, message)
        except (ValueError, PermissionError) as exc:
            await self.panel(user, html.escape(str(exc)), [[("Главная", "home")]])
        except Exception as exc:
            logging.error("Bot operation failed: %s", type(exc).__name__)
            self.s.store.audit(user, "bot.error", {"type": type(exc).__name__})
            await self.panel(user, "Ошибка операции. Событие записано в журнал.", [[("Главная", "home")]])

    async def refresh_catalog_watches(self):
        for user, (agent_id, job_id, expiry) in list(self.catalog_watches.items()):
            job = self.s.store.one("SELECT state,result FROM jobs WHERE id=?", (job_id,))
            if time.time() > expiry or not job or job["state"] in {"finished", "cancelled", "expired"}:
                self.catalog_watches.pop(user, None)
                agent = self.s.store.one("SELECT * FROM agents WHERE id=?", (agent_id,))
                if agent and self.s.access.admin(user) and self.s.access.allowed(user, agent, "view"):
                    await self.callback(user, "deactivate:" + agent_id)

    async def send_update_notifications(self):
        await asyncio.to_thread(self.s.updates.collect)
        for _ in range(10):
            notice = self.s.updates.take()
            if not notice:
                break
            if not self.s.updates.permitted(notice):
                self.s.updates.suppress(notice)
                continue
            try:
                result = await self.call(
                    "sendMessage", chat_id=notice["user_id"], text=notice["text"], parse_mode="HTML"
                )
            except TelegramError as exc:
                if exc.code in {400, 403}:
                    self.s.updates.suppress(notice)
                    self.s.store.audit("server", "notification.failed", {"id": notice["id"], "code": exc.code})
                else:
                    self.s.updates.retry(notice, exc.retry_after)
            except (httpx.HTTPError, ValueError):
                self.s.updates.retry(notice)
            else:
                self.s.updates.sent(notice, result["message_id"])

    async def notification_loop(self):
        while True:
            try:
                await self.send_update_notifications()
            except Exception as exc:
                logging.error("Update notification failed: %s", type(exc).__name__)
            await asyncio.sleep(5)

    async def run(self):
        offset = self.s.store.setting("telegram_offset", 0)
        notifications = asyncio.create_task(self.notification_loop())
        try:
            while True:
                try:
                    updates = await self.call(
                        "getUpdates", offset=offset, timeout=25, allowed_updates=["message", "callback_query"]
                    )
                    for update in updates:
                        offset = update["update_id"] + 1
                        self.s.store.set_setting("telegram_offset", offset)
                        await self.handle(update)
                    await self.refresh_catalog_watches()
                except (httpx.HTTPError, TelegramError, ValueError) as exc:
                    logging.error("Telegram connection failed: %s", type(exc).__name__)
                    await asyncio.sleep(5)
        finally:
            notifications.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await notifications
            await self.client.aclose()
