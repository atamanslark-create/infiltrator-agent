import asyncio
import contextlib
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from dotenv import load_dotenv

from infiltrator.server.api import create_api
from infiltrator.server.bot import Bot
from infiltrator.server.service import Service


def main():
    load_dotenv()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    token = os.environ["INFILTRATOR_BOT_TOKEN"].strip()
    owners = [int(value.strip()) for value in os.environ["INFILTRATOR_OWNER_IDS"].split(",") if value.strip()]
    if not token or not owners:
        raise ValueError("Требуются токен и Telegram ID владельца")
    os.umask(0o077)
    service = Service(Path(os.environ.get("INFILTRATOR_DATA_DIR", "data")), owners)

    @asynccontextmanager
    async def lifespan(app):
        async def housekeeping():
            last_cleanup = 0
            while True:
                await asyncio.to_thread(service.tick_rollouts)
                now = asyncio.get_running_loop().time()
                if now - last_cleanup > 3600:
                    await asyncio.to_thread(service.store.cleanup)
                    last_cleanup = now
                await asyncio.sleep(15)

        tasks = [asyncio.create_task(Bot(service, token).run()), asyncio.create_task(housekeeping())]
        try:
            yield
        finally:
            for task in tasks:
                task.cancel()
            for task in tasks:
                with contextlib.suppress(asyncio.CancelledError):
                    await task

    app = create_api(service, lifespan)
    uvicorn.run(
        app,
        host=os.environ.get("INFILTRATOR_BIND", "127.0.0.1"),
        port=int(os.environ.get("INFILTRATOR_PORT", "8080")),
        access_log=False,
    )


if __name__ == "__main__":
    main()
