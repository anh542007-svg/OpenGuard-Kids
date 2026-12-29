"""Unified CLI/Tray entry point for standalone OGK child-PC package."""
import multiprocessing
import sys


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print("Dùng: OGKAgent.exe <setup-service|tray|demo|core|uninstall|reset>", file=sys.stderr)
        raise SystemExit(2)
    cmd = args[0]
    prev_argv = sys.argv
    try:
        sys.argv = [prev_argv[0], *args]
        if cmd in ("demo", "core", "setup-service", "tray"):
            from agent import lab3
            lab3.main()
        elif cmd in ("reset", "uninstall"):
            from agent import maintenance
            try:
                maintenance.main()
            except (OSError, ValueError) as exc:
                print(f"Không thực hiện được: {exc}", file=sys.stderr)
                raise SystemExit(1) from None
        else:
            print(f"Lệnh không hỗ trợ: {cmd}", file=sys.stderr)
            raise SystemExit(2)
    finally:
        sys.argv = prev_argv


if __name__ == "__main__":
    multiprocessing.freeze_support()
    main()
