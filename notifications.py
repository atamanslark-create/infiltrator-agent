import html
import json
import time
from datetime import datetime, timezone


class UpdateNotifications:
    def __init__(self, store, access):
        self.store = store
        self.access = access
        self.store.execute(
            "INSERT OR IGNORE INTO settings(key,value) VALUES('update_notifications_since',?)",
            (json.dumps(time.time()),),
        )

    @staticmethod
    def dispatched(db, job_id, now):
        db.execute("INSERT OR IGNORE INTO update_tracking VALUES(?,?)", (job_id, now))

    def collect(self, now=None):
        now = time.time() if now is None else now
        since = self.store.setting("update_notifications_since")
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            jobs = db.execute(
                "SELECT j.*,a.name,a.seen,a.version,t.dispatched FROM jobs j "
                "JOIN agents a ON a.id=j.agent_id LEFT JOIN update_tracking t ON t.job_id=j.id "
                "WHERE j.action_id IN ('@update','@rollback') "
                "AND (j.created>=? OR t.job_id IS NOT NULL OR j.state IN ('pending','dispatched')) "
                "AND NOT EXISTS (SELECT 1 FROM update_notifications n WHERE n.job_id=j.id AND n.stage='final') "
                "ORDER BY j.created",
                (since,),
            ).fetchall()
            for row in jobs:
                job = dict(row)
                payload = json.loads(job["payload"])
                label = "Обновление" if job["action_id"] == "@update" else "Откат"
                version = payload.get("release", {}).get("version", "предыдущая версия")
                prefix = f"ПК: {html.escape(job['name'])}\nВерсия: <code>{html.escape(str(version))}</code>"
                elapsed = max(0, int((job["finished"] or now) - job["created"]))
                footer = f"\nЗадание: <code>{job['id']}</code>\nПрошло: {elapsed // 60} мин {elapsed % 60} с"
                terminal = job["state"] in {"finished", "cancelled", "expired"}
                expired = job["state"] == "pending" and job["expires"] <= now
                if terminal or expired:
                    result = json.loads(job["result"] or "{}")
                    status = result.get("status", job["state"])
                    if status == "ok":
                        title = f"✅ {label} завершено"
                        detail = "Подтверждённая версия: " + str(result.get("version", job["version"]))
                    elif status == "rolled_back":
                        title = "⚠️ Обновление отменено: агент откатился"
                        detail = "Возврат к версии: " + str(result.get("version", job["version"]))
                    elif expired or job["state"] == "expired":
                        title = "⚠️ Агент не получил задание вовремя"
                        detail = "Срок ожидания истёк. Повторный запуск автоматически не выполняется."
                    elif job["state"] == "cancelled":
                        title = "⚠️ Задание отменено сервером"
                        detail = "Проверьте срок действия задания и права администратора."
                    else:
                        title = f"❌ {label}: ошибка"
                        detail = str(result.get("error") or result.get("detail") or status)[:600]
                    text = f"<b>{title}</b>\n{prefix}\n{html.escape(detail)}{footer}"
                    self.add(db, job, "final", text, now)
                    db.execute(
                        "UPDATE update_notifications SET state='superseded' "
                        "WHERE job_id=? AND stage<>'final' AND state='pending'",
                        (job["id"],),
                    )
                    continue
                if job["state"] != "dispatched":
                    continue
                dispatched = job["dispatched"] if job["dispatched"] is not None else job["created"]
                self.dispatched(db, job["id"], dispatched)
                trial = db.execute(
                    "SELECT detail FROM audit WHERE agent_id=? AND actor='agent' AND kind='update.trial' "
                    "AND ts>=? AND (?='@rollback' OR json_extract(detail,'$.version')=?) "
                    "ORDER BY id DESC LIMIT 1",
                    (job["agent_id"], dispatched, job["action_id"], version),
                ).fetchone()
                self.add(db, job, "dispatched", f"<b>📥 {label}: задание выдано агенту</b>\n{prefix}{footer}", now)
                if trial:
                    self.add(
                        db, job, "trial",
                        f"<b>🔄 {label}: пробный запуск</b>\n{prefix}\nАгент проверяет стабильность новой версии.{footer}",
                        now,
                    )
                    db.execute(
                        "UPDATE update_notifications SET state='superseded' WHERE job_id=? "
                        "AND stage='dispatched' AND state='pending'", (job["id"],)
                    )
                if now - dispatched >= 300:
                    seen = datetime.fromtimestamp(job["seen"], timezone.utc).strftime("%d.%m.%Y %H:%M:%S UTC") if job["seen"] else "нет данных"
                    text = (
                        f"<b>⚠️ {label}: нет итогового подтверждения более 5 минут</b>\n{prefix}"
                        f"\nПоследняя связь: {seen}\nПоследняя версия в отчёте: {html.escape(job['version'] or 'неизвестна')}"
                        f"\nЭто предупреждение, а не подтверждение зависания. Повторное обновление не запущено.{footer}"
                    )
                    self.add(db, job, "waiting", text, now)
                    db.execute(
                        "UPDATE update_notifications SET state='superseded' WHERE job_id=? "
                        "AND stage IN ('dispatched','trial') AND state='pending'", (job["id"],)
                    )

    @staticmethod
    def add(db, job, stage, text, now):
        db.execute(
            "INSERT OR IGNORE INTO update_notifications(job_id,stage,user_id,text,created) VALUES(?,?,?,?,?)",
            (job["id"], stage, job["admin_id"], text, now),
        )

    def take(self, now=None):
        now = time.time() if now is None else now
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT * FROM update_notifications WHERE state IN ('pending','sending') "
                "AND next_attempt<=? ORDER BY id LIMIT 1", (now,),
            ).fetchone()
            if not row:
                return None
            db.execute(
                "UPDATE update_notifications SET state='sending',attempts=attempts+1,next_attempt=? WHERE id=?",
                (now + 120, row["id"]),
            )
            return {**dict(row), "attempts": row["attempts"] + 1}

    def permitted(self, notice):
        job = self.store.one("SELECT agent_id FROM jobs WHERE id=?", (notice["job_id"],))
        agent = self.store.one("SELECT * FROM agents WHERE id=?", (job["agent_id"],)) if job else None
        return bool(agent and self.access.admin(notice["user_id"]) and self.access.allowed(notice["user_id"], agent, "view"))

    def sent(self, notice, message_id):
        self.store.execute(
            "UPDATE update_notifications SET state='sent',message_id=? WHERE id=?", (message_id, notice["id"])
        )

    def retry(self, notice, delay=None):
        delay = delay if delay is not None else min(300, 5 * 2 ** min(notice["attempts"], 6))
        self.store.execute(
            "UPDATE update_notifications SET state='pending',next_attempt=? WHERE id=?",
            (time.time() + max(1, delay), notice["id"]),
        )

    def suppress(self, notice):
        self.store.execute("UPDATE update_notifications SET state='suppressed' WHERE id=?", (notice["id"],))
