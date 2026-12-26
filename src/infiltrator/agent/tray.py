import json
import threading
import time

import pystray
from PIL import Image, ImageDraw

from infiltrator.agent.state import ROOT


def run():
    colors = {"online": "#22cc77", "unstable": "#ff9900", "updating": "#3388ff", "offline": "#888888"}
    labels = {
        "online": "Связь установлена",
        "unstable": "Нестабильная связь",
        "updating": "Обновление",
        "offline": "Нет связи",
    }

    def picture(state):
        image = Image.new("RGBA", (32, 32))
        ImageDraw.Draw(image).ellipse((5, 5, 27, 27), fill=colors[state])
        return image

    icon = pystray.Icon("Infiltrator", picture("offline"), "Infiltrator — нет связи")

    def monitor():
        while icon.visible:
            try:
                data = json.loads((ROOT / "public" / "status.json").read_text(encoding="utf-8"))
                state = data["state"] if time.time() - data["time"] < 90 else "offline"
                if state not in colors:
                    state = "offline"
            except (OSError, ValueError, KeyError):
                state = "offline"
            icon.icon = picture(state)
            icon.title = "Infiltrator — " + labels[state]
            time.sleep(3)

    def setup(current):
        current.visible = True
        threading.Thread(target=monitor, daemon=True).start()

    icon.run(setup)
