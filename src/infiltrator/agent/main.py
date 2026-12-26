import argparse
import os
import sys
import traceback


def self_test():
    import io
    import win32ts
    from win32com.shell import shell
    from PIL import Image, ImageDraw
    from infiltrator.agent.worker import run
    from infiltrator.agent.desktop import deliver_zip

    image = Image.new("RGBA", (32, 32))
    ImageDraw.Draw(image).ellipse((5, 5, 27, 27), fill="#22cc77")
    image.save(io.BytesIO(), format="ICO")
    win32ts.WTSEnumerateSessions()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["install", "worker", "service", "tray", "uninstall-local", "self-test"])
    parser.add_argument("--server")
    parser.add_argument("--code")
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("Агент предназначен для Windows")
    if args.mode == "self-test":
        try:
            self_test()
        except Exception:
            if sys.stderr:
                traceback.print_exc()
            raise SystemExit(1)
    elif args.mode == "install":
        from infiltrator.agent.install import install

        if not args.server or not args.code:
            parser.error("Укажите --server и --code")
        install(args.server, args.code)
    elif args.mode == "worker":
        from infiltrator.agent.state import ROOT
        from infiltrator.agent.worker import run

        run(ROOT)
    elif args.mode == "service":
        from infiltrator.agent.service import dispatch

        dispatch()
    elif args.mode == "tray":
        from infiltrator.agent.tray import run

        run()
    elif args.mode == "uninstall-local":
        from infiltrator.agent.install import uninstall_local

        uninstall_local()


if __name__ == "__main__":
    main()
