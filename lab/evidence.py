"""On-demand evidence collection on the operator's lab computer."""
import argparse
import csv
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from zipfile import ZipFile, ZIP_DEFLATED

import psutil
from agent.probe import ROOT
from agent.runtime import HOME
from lab import measure
from lab.dns_evidence import catalog_probe, wire_exchange

LABELS = {
    ("idle","cpu_percent"):"CPU khi rảnh (\\%)", ("load","cpu_percent"):"CPU khi tải (\\%)",
    ("idle","rss_sum_MiB"):"RSS khi rảnh (MiB)", ("load","rss_sum_MiB"):"RSS khi tải (MiB)",
    ("direct","dns_ms"):"DNS trực tiếp (ms)", ("agent","dns_ms"):"DNS qua OGK (ms)",
    ("policy","latency_ms"):"Áp chính sách (ms)"
}


def record_metrics(target, run):
    groups={}
    with target.open("x",encoding="utf-8-sig",newline="") as out:
        writer=csv.writer(out)
        writer.writerow(["phase","metric","sample","value","status"])
        def emit(phase,metric,i,value,status):
            writer.writerow([phase,metric,i+1,value,status])
            out.flush()
            g=groups.setdefault((phase,metric),{"ok":[],"errors":0})
            if status=="ok":
                g["ok"].append(value)
            else:
                g["errors"]+=1
            if (i+1)%10==0:
                print(f"{phase} · {metric}: {i+1} mẫu",flush=True)
        run(emit)
    return {k:stats(g["ok"],g["errors"]) for k,g in groups.items()}


def stats(values,errors=0):
    result=dict(n=len(values),errors=errors,p50=None,p95=None,maximum=None)
    if values:
        result.update(p50=round(measure.percentile(values,.5),3),
                      p95=round(measure.percentile(values,.95),3),maximum=round(max(values),3))
    return result


def save_json(file,content):
    file.write_text(json.dumps(content,ensure_ascii=False,indent=2,allow_nan=False)+"\n",encoding="utf-8")


def find_wireshark():
    tshark=shutil.which("tshark") or str(Path(os.environ.get("ProgramFiles","C:/Program Files"))/"Wireshark/tshark.exe")
    if not Path(tshark).is_file():
        return None,None
    try:
        listed=subprocess.run([tshark,"-D"],capture_output=True,text=True,errors="replace",timeout=5)
    except (OSError,subprocess.TimeoutExpired):
        return None,None
    for line in listed.stdout.splitlines():
        if "npf_loopback" in line.lower() and "." in line:
            return tshark,line.partition(".")[0].strip()
    return None,None


def main():
    parser=argparse.ArgumentParser(description="Đo OGK và đóng gói kết quả của riêng lượt chạy.")
    parser.add_argument("--service",action="store_true")
    args=parser.parse_args()
    if sys.platform!="win32":
        parser.exit(2,"Công cụ này thu minh chứng trên Windows 10/11.\n")
    location=HOME if args.service else Path(os.environ["LOCALAPPDATA"])/"OGK-Step3"
    try:
        token=(location/"tray.token").read_text()
        info=measure.metrics(token)
    except (OSError,ValueError,RuntimeError) as exc:
        parser.exit(1,f"Mở đúng agent và khay rồi thử lại ({exc}).\n")
    if not info.get("tray_pid"):
        parser.exit(1,"Đợi cửa sổ khay kết nối rồi đo lại.\n")
    folder=ROOT/"evidence"/datetime.now().strftime("Windows-%Y%m%d-%H%M%S-%f")
    folder.mkdir(parents=True)
    metadata=dict(start=datetime.now(timezone.utc).isoformat(),os=platform.platform(),python=platform.python_version(),
                  cpus=psutil.cpu_count(),ram_mib=round(psutil.virtual_memory().total/1048576),
                  mode="service" if args.service else "demo",dns_port=info["port"],initial_version=info["version"])
    save_json(folder/"moi-truong.json",metadata)
    print("Thư mục lượt đo:",folder,flush=True)
    groups={}
    issues=[]
    try:
        with (folder/"tests.txt").open("w",encoding="utf-8") as out:
            metadata["tests_exit"]=subprocess.run([sys.executable,"-m","unittest","discover","-s","tests","-v"],
                                                  stdout=out,stderr=subprocess.STDOUT,cwd=ROOT,
                                                  env=dict(os.environ,PYTHONIOENCODING="utf-8")).returncode
        try:
            snapshot=subprocess.run(["powershell","-NoProfile","-NonInteractive","-File",str(ROOT/"lab/windows-network.ps1")],
                                    capture_output=True,text=True,timeout=20,check=True)
            save_json(folder/"m3-windows-config.json",json.loads(snapshot.stdout))
        except (OSError,ValueError,subprocess.SubprocessError) as exc:
            issues.append("Thiếu ảnh chụp cấu hình mạng: "+type(exc).__name__)
        from lab.windows_app_check import run as check_windows_app
        print("Đang kiểm tra chặn ứng dụng bằng hai cửa sổ thử của OGK.",flush=True)
        try:
            app_result=check_windows_app()
        except (OSError,ValueError,subprocess.SubprocessError) as exc:
            app_result={"status":"unavailable","reason":type(exc).__name__}
        save_json(folder/"f2-windows-app.json",app_result)
        if app_result["status"]!="ok":
            issues.append("Chưa xác nhận được phép thử SHA-256 trên ứng dụng Windows")
        tshark,interface=find_wireshark()
        try:
            trace=wire_exchange(folder,info["port"],tshark,interface)
        except (OSError,subprocess.SubprocessError) as exc:
            issues.append("Npcap: "+type(exc).__name__)
            trace=wire_exchange(folder,info["port"])
        save_json(folder/"m1-giao-dich.json",trace)
        if tshark and (folder/"m1-windows.pcapng").is_file():
            check=subprocess.run([tshark,"-r",str(folder/"m1-windows.pcapng"),"-T","fields","-e","frame.number"],
                                 capture_output=True,text=True,timeout=10)
            metadata["npcap_frames"]=len(check.stdout.splitlines()) if check.returncode==0 else 0
        nslookup=shutil.which("nslookup")
        if nslookup:
            captured=[]
            for host in ("games-01.example.org.","www.google.com."):
                try:
                    ns=subprocess.run([nslookup,"-type=A",f"-port={info['port']}","-timeout=4",host,"127.0.0.1"],
                                  capture_output=True,text=True,errors="replace",timeout=16)
                    captured.extend([host,ns.stdout,ns.stderr])
                except (OSError,subprocess.SubprocessError) as exc:
                    captured.extend([host,type(exc).__name__])
                    issues.append("nslookup "+host)
            (folder/"nslookup-windows.txt").write_text("\n".join(captured),encoding="utf-8")
        metadata["dns70"]=catalog_probe(folder,info["port"],info["upstream"])
        counts=metadata["dns70"]
        print(f"DNS qua máy thử: {counts['block']}/50 có dấu chặn OGK; {counts['allow']}/20 miền giáo dục trả NOERROR; {counts['false_positive']} miền giáo dục bị luật OGK chặn.",flush=True)
        if counts["block"]<48 or counts["false_positive"]:
            issues.append("Chính sách trên máy thử chưa đạt ngưỡng F2 của đề")
        groups.update(record_metrics(folder/"performance.csv",lambda emit:measure.performance(info,emit)))
        print("Phép tiếp theo phát 30 phiên bản giữ nguyên nội dung chính sách trên hồ sơ lab.")
        if input("Đo chính sách ngay? [Enter = có, K = bỏ qua] ").strip().lower() not in ("k","không","n"):
            groups.update(record_metrics(folder/"policy.csv",lambda emit:measure.policy(info,token,emit,location)))
        else:
            issues.append("Chưa đo độ trễ áp chính sách")
    except (OSError,ValueError,RuntimeError,psutil.Error,subprocess.SubprocessError,KeyboardInterrupt) as exc:
        print("Lượt đo dừng ở bước hiện tại:",exc)
        issues.append(type(exc).__name__)
    finally:
        metadata.update(end=datetime.now(timezone.utc).isoformat(),issues=issues)
        save_json(folder/"moi-truong.json",metadata)
        save_json(folder/"tong-hop.json",{f"{k[0]}/{k[1]}":v for k,v in groups.items()})
        archive=folder.with_suffix(".zip")
        with ZipFile(archive,"x",ZIP_DEFLATED) as z:
            for file in sorted(folder.iterdir()):
                if file.is_file(): z.write(file,file.name)
        print("Gửi tệp kết quả này:",archive,flush=True)
    if issues or metadata.get("tests_exit") or any(groups.get(key,{}).get("n",0)<30 for key in LABELS):
        print("Có phần chưa đủ mẫu hoặc chưa hoàn tất. Giữ ZIP này cùng lần đo tiếp theo.")
        raise SystemExit(1)


if __name__=="__main__":
    main()
