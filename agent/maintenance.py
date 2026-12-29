"""Explicit local decommission or re-enrollment without retained activity copies for the Windows lab agent."""
import argparse
import http.cookiejar
import os
from pathlib import Path
import re
import socket
from urllib import parse, request
from agent.probe import LabClient
from ogk_console import password as read_password
from agent.runtime import HOME,PORT,unprotect
from agent.erase import finish


def running():
    try:
        with socket.create_connection(("127.0.0.1",PORT),timeout=.5): return True
    except OSError: return False


def reset_demo(directory):
    # Never archive the cache, tokens or activity outside the retention lifecycle.
    if finish(directory):
        return True
    if not (directory/"identity.bin").exists():
        if (directory/"cache.db").exists():
            raise ValueError("Cache không có định danh; cần quy trình dọn cục bộ có xác nhận.")
        return False
    release(directory)
    return True


def release(directory, finish_wipe=True):
    identity=unprotect((directory/"identity.bin").read_bytes())
    client=LabClient(directory/"tls.pem",identity.get("server_port",8443),identity.get("server_host","127.0.0.1"))
    browser=request.build_opener(request.HTTPCookieProcessor(http.cookiejar.CookieJar()),request.HTTPSHandler(context=client.context))
    def web(path,**fields):
        data=parse.urlencode(fields).encode() if fields else None
        with browser.open(client.base_url+path,data=data,timeout=10) as r: return r.read().decode()
    current=client.request("/device/wipe-status",{},identity["refresh_token"])
    if not current["wipe"]:
        page=web("/")
        token=re.search(r'name="csrf" value="([^"]+)"',page)[1]
        account=input("Tài khoản phụ huynh: ").strip()
        panel=web("/auth/login",csrf=token,login=account,password=read_password("Mật khẩu: "),
                  second_factor=read_password("Mã hai bước nếu đã bật (Enter để bỏ qua): "))
        dev=identity["device_id"]
        pattern=r'action="(/reports/\d+/devices/'+re.escape(dev)+r'/revoke)"'
        endpoint=re.search(pattern,panel)
        if not endpoint:
            for report_path in dict.fromkeys(re.findall(r'href="(/reports/\d+)"',panel)):
                panel=web(report_path)
                endpoint=re.search(pattern,panel)
                if endpoint:
                    break
        if not endpoint: raise ValueError("Tài khoản này không sở hữu thiết bị đã ghép.")
        csrf=re.search(r'name="csrf" value="([^"]+)"',panel)[1]
        web(endpoint[1],csrf=csrf,confirm=dev[:8],intent="decommission")
        web("/auth/logout",csrf=csrf)
    if not client.request("/device/wipe-status",{},identity["refresh_token"])["wipe"]:
        raise ValueError("Chưa có xác nhận thu hồi từ máy chủ.")
    marker=directory/"wipe.tmp"
    marker.write_bytes((directory/"identity.bin").read_bytes())
    marker.replace(directory/"wipe.bin")
    if finish_wipe:
        finish(directory)


def main():
    p=argparse.ArgumentParser()
    p.add_argument("mode",choices=["reset","uninstall"])
    p.add_argument("--service",action="store_true")
    p.add_argument("--authorize-only",action="store_true")
    p.add_argument("--finish-only",action="store_true")
    p.add_argument("--yes",action="store_true")
    args=p.parse_args()
    if os.name!="nt": p.exit(2,"Chỉ chạy trên máy Windows lab.\n")
    if args.authorize_only and args.finish_only:
        p.exit(2,"Không dùng đồng thời --authorize-only và --finish-only.\n")
    directory=HOME if args.service else Path(os.environ["LOCALAPPDATA"])/"OGK-Step3"
    if not args.authorize_only and running():
        p.exit(1,"Hãy dừng buổi thử / dịch vụ trước khi thao tác dữ liệu cục bộ.\n")
    if args.mode=="reset":
        if args.service: p.exit(2,"Đặt lại chỉ dùng cho agent demo của tài khoản hiện tại.\n")
        print("Thao tác này thu hồi bản ghép và xóa cache demo, không tạo bản sao dữ liệu.")
        if input("Nhập GHEP LAI để tiếp tục: ").strip()!="GHEP LAI": p.exit(1,"Đã hủy.\n")
        reset = reset_demo(directory)
        print("Đã thu hồi và xóa dữ liệu demo." if reset else "Máy không còn danh tính demo cần xóa.")
        print("Mở 3-agent.cmd để ghép bằng mã mới.")
    elif args.finish_only:
        if (directory/"wipe.bin").exists() and not finish(directory):
            p.exit(1,"Chưa xóa được dữ liệu cục bộ của thiết bị.\n")
        print("Đã hoàn tất xóa dữ liệu cục bộ của agent.")
    else:
        if not args.yes:
            if input("Nhập GO OGK để xác nhận thu hồi và xóa cache thiết bị này: ").strip()!="GO OGK": p.exit(1,"Đã hủy.\n")
        if not (directory/"identity.bin").exists() and not (directory/"wipe.bin").exists():
            p.exit(1,"Không thấy bản ghép để xác thực. Quản trị viên có thể xem quy trình gỡ thủ công trong README.md.\n")
        if args.authorize_only:
            if (directory/"identity.bin").exists():
                release(directory, finish_wipe=False)
            print("Đã xác thực phụ huynh và thu hồi thiết bị trên máy chủ.")
        else:
            if not finish(directory): release(directory)
            print("Đã thu hồi thiết bị và xóa dữ liệu của agent.")
if __name__=="__main__":
    try: main()
    except (OSError,ValueError) as exc: raise SystemExit(f"Không thực hiện được: {exc}")
