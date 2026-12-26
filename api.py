import json
import time
from collections import defaultdict, deque

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from infiltrator.security import digest
from infiltrator.catalog import validate_spec


class Registration(BaseModel):
    code: str = Field(min_length=16, max_length=100)
    name: str = Field(min_length=1, max_length=128)
    install_id: str = Field(max_length=36)


class Event(BaseModel):
    id: str = Field(max_length=64)
    kind: str = Field(max_length=64)
    ts: float
    payload: dict


class Sync(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    version: str = Field(max_length=32)
    events: list[Event] = Field(max_length=100)
    ready: bool = False
    capabilities: list[str] = Field(default_factory=list, max_length=10)
    catalog: dict = Field(default_factory=dict)


def create_api(service, lifespan=None):
    app = FastAPI(title="Infiltrator", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    attempts = defaultdict(deque)
    auth_attempts = defaultdict(deque)

    def throttle(cache, key, limit):
        now = time.monotonic()
        if len(cache) > 10000:
            cache.clear()
        queue = cache[key]
        while queue and queue[0] < now - 60:
            queue.popleft()
        if len(queue) >= limit:
            raise HTTPException(429, "Too many requests", headers={"Retry-After": "60"})
        queue.append(now)

    def secure(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.middleware("http")
    async def limit_size(request: Request, call_next):
        from starlette.responses import JSONResponse

        length = request.headers.get("content-length")
        if length and (not length.isdigit() or int(length) > 512 * 1024):
            return secure(JSONResponse({"detail": "Request too large"}, status_code=413))
        if request.method == "POST":
            body = bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > 512 * 1024:
                    return secure(JSONResponse({"detail": "Request too large"}, status_code=413))
            request._body = bytes(body)
        return secure(await call_next(request))

    def authenticate(request: Request, authorization: str = Header(default="")):
        host = request.client.host if request.client else "unknown"
        throttle(auth_attempts, host, 120)
        if not authorization.startswith("Bearer "):
            raise HTTPException(401)
        agent = service.store.one("SELECT * FROM agents WHERE token_hash=? AND enabled=1", (digest(authorization[7:]),))
        if not agent:
            raise HTTPException(401)
        return agent

    @app.get("/health")
    def health():
        from infiltrator.server import __version__

        return {"status": "ok", "version": __version__}

    @app.post("/v1/register")
    def register(data: Registration, request: Request):
        host = request.client.host if request.client else "unknown"
        throttle(attempts, host, 10)
        try:
            return service.register(data.code, data.name, data.install_id)
        except (ValueError, PermissionError):
            raise HTTPException(403, "Registration rejected") from None

    @app.post("/v1/sync")
    def sync(data: Sync, agent=Depends(authenticate)):
        accepted = []
        now = time.time()
        service.store.set_setting("capabilities:" + agent["id"], data.capabilities)
        with service.store.connect() as db:
            report = data.catalog
            checked = report.get("checked", 0)
            valid_time = isinstance(checked, (int, float)) and now - 90 <= checked <= now + 10
            db.execute(
                "INSERT OR REPLACE INTO catalog_status VALUES(?,?,?,?,?)",
                (
                    agent["id"],
                    str(report.get("revision", ""))[:64],
                    int(report.get("ready") is True and valid_time),
                    min(now, checked) if valid_time else 0,
                    str(report.get("detail", ""))[:300],
                ),
            )
            db.execute("DELETE FROM catalog_file_status WHERE agent_id=?", (agent["id"],))
            file_report = report.get("files", []) if valid_time else []
            if isinstance(file_report, list) and len(file_report) <= 100:
                for item in file_report:
                    try:
                        if not isinstance(item, dict) or item.get("state") not in {"match", "mismatch", "missing", "error"}:
                            continue
                        validate_spec({
                            "id": item.get("id"), "filename": item.get("filename"),
                            "sha256": item.get("sha256"), "size": item.get("size"),
                        })
                        db.execute(
                            "INSERT INTO catalog_file_status VALUES(?,?,?,?,?,?)",
                            (agent["id"], item["id"], item["filename"], item["state"], item["sha256"], item["size"]),
                        )
                    except (KeyError, TypeError, ValueError):
                        continue
            for event in data.events:
                encoded = json.dumps(event.payload, ensure_ascii=False)
                if len(encoded) > 32000:
                    continue
                if event.kind == "telemetry":
                    timestamp = min(now, max(now - 21 * 86400, event.ts))
                    db.execute(
                        "INSERT OR IGNORE INTO telemetry(event_id,agent_id,ts,payload) VALUES(?,?,?,?)",
                        (event.id, agent["id"], timestamp, encoded),
                    )
                    previous = json.loads(agent["latest"])
                    if timestamp >= previous.get("sample_time", 0):
                        latest = {**event.payload, "sample_time": timestamp}
                        agent["latest"] = json.dumps(latest)
                        db.execute("UPDATE agents SET latest=? WHERE id=?", (agent["latest"], agent["id"]))
                elif event.kind == "job.result":
                    db.execute(
                        "UPDATE jobs SET state='finished',result=?,finished=? WHERE id=? AND agent_id=? AND state='dispatched'",
                        (encoded, now, event.payload.get("job"), agent["id"]),
                    )
                if event.kind != "telemetry":
                    db.execute(
                        "INSERT OR IGNORE INTO audit(ts,actor,agent_id,kind,detail,event_id) VALUES(?,?,?,?,?,?)",
                        (now, "agent", agent["id"], event.kind, encoded, agent["id"] + ":" + event.id),
                    )
                accepted.append(event.id)
            db.execute(
                "UPDATE agents SET seen=?,name=?,version=? WHERE id=?", (now, data.name, data.version, agent["id"])
            )
        return {"accepted": accepted, "job": service.claim(agent) if data.ready else None, "interval": 15}

    @app.get("/v1/manifest")
    def manifest(agent=Depends(authenticate)):
        if "catalog_sync" not in service.store.setting("capabilities:" + agent["id"], []):
            raise HTTPException(409, "Agent update required for manual catalog synchronization")
        return service.manifest(agent)

    @app.get("/v1/files/{checksum}")
    def download(checksum: str, agent=Depends(authenticate)):
        if len(checksum) != 64 or any(c not in "0123456789abcdef" for c in checksum):
            raise HTTPException(404)
        allowed = any(
            service.access.action_enabled(agent, action)
            for action in service.store.rows("SELECT * FROM actions WHERE sha256=?", (checksum,))
        )
        if not allowed:
            jobs = service.store.rows(
                "SELECT payload FROM jobs WHERE agent_id=? AND state='dispatched' AND expires>?",
                (agent["id"], time.time()),
            )
            allowed = any(
                json.loads(j["payload"]).get(key, {}).get("sha256") == checksum
                for j in jobs
                for key in ("release", "archive")
            )
        if not allowed:
            raise HTTPException(403)
        path = service.files / checksum
        if not path.is_file():
            raise HTTPException(404)
        return FileResponse(path, media_type="application/octet-stream")

    return app
