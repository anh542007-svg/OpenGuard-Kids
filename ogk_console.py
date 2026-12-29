"""Đọc mật khẩu tại cửa sổ console và hiện dấu * cho từng ký tự đã gõ."""
import getpass
import sys


def password(prompt="Mật khẩu: "):
    if not sys.stdin.isatty():
        return getpass.getpass(prompt)
    try:
        import msvcrt
    except ImportError:
        return getpass.getpass(prompt)
    sys.stdout.write(prompt)
    sys.stdout.flush()
    letters = []
    while True:
        key = msvcrt.getwch()
        if key in ("\r", "\n"):
            sys.stdout.write("\n")
            sys.stdout.flush()
            return "".join(letters)
        if key == "\x03":
            sys.stdout.write("\n")
            sys.stdout.flush()
            raise KeyboardInterrupt
        if key == "\x1a":
            raise EOFError
        if key == "\x08":
            if letters:
                letters.pop()
                sys.stdout.write("\b \b")
                sys.stdout.flush()
            continue
        if key in ("\x00", "\xe0"):
            msvcrt.getwch()
            continue
        if key.isprintable():
            letters.append(key)
            sys.stdout.write("*")
            sys.stdout.flush()
