"""Local, consented measurements. python -m lab.measure performance|policy|dns-check"""
import argparse
import csv
from datetime import datetime
import getpass
import http.client
import http.cookiejar
import json
import math
import os
from pathlib import Path
import re
import ssl
import threading
import time
from urllib import request,parse

import psutil
from dnslib import DNSRecord,RCODE

from agent.probe import ROOT
from agent.runtime import HOME,PORT


def metrics(token):
    conn=http.client.HTTPConnection("127.0.0.1",PORT,timeout=3)
    try:
        conn.request("POST","/metrics","{}",{"Authorization":"Bearer "+token})
        r=conn.getresponse()
        if r.status!=200:
            raise RuntimeError("Hãy mở agent OGK ở đúng chế độ demo hoặc service")
        return json.loads(r.read())
    finally:
        conn.close()


def query(host,port,name,edns=False):
    q=DNSRecord.question(name)
    if edns:
        from dnslib import EDNS0
        q.add_ar(EDNS0(udp_len=1232))
    t=time.perf_counter()
    resp=DNSRecord.parse(q.send(host,port,timeout=3,ipv6=":" in host))
    ms=(time.perf_counter()-t)*1000
    if resp.header.id!=q.header.id:
        raise ValueError("Sai ID DNS")
    return resp,ms


def percentile(values,fraction):
    return sorted(values)[math.ceil(len(values)*fraction)-1]


def performance(info,emit):
    processes=[psutil.Process(pid) for pid in {info["core_pid"],info["tray_pid"]} if pid]
    stop=threading.Event()
    def load():
        while not stop.is_set():
            try:
                query("127.0.0.1",info["port"],"games-01.example.org")
            except OSError:
                pass
            stop.wait(.05)
    try:
        for phase in ("idle","load"):
            if phase=="load":
                threading.Thread(target=load,daemon=True).start()
            for p in processes:
                p.cpu_percent()
            for i in range(30):
                time.sleep(1)
                cpu=sum(p.cpu_percent() for p in processes)
                ram=sum(p.memory_info().rss for p in processes)/1048576
                emit(phase,"cpu_percent",i,cpu,"ok")
                emit(phase,"rss_sum_MiB",i,ram,"ok")
    finally:
        stop.set()
    successes={"direct":0,"agent":0}
    for i in range(60):
        pair=[("direct",info["upstream"],53),("agent","127.0.0.1",info["port"])]
        for phase,host,port in (pair if i%2==0 else reversed(pair)):
            try:
                resp,ms=query(host,port,"moet.gov.vn")
                ok=resp.header.rcode==RCODE.NOERROR
                emit(phase,"dns_ms",i,ms,"ok" if ok else RCODE[resp.header.rcode])
                successes[phase]+=int(ok)
            except OSError as exc:
                emit(phase,"dns_ms",i,"",type(exc).__name__)
        if min(successes.values())>=30:
            break


def parent_session(info,directory):
    base_url=info.get("server_url","https://127.0.0.1:8443")
    browser=request.build_opener(request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                  request.HTTPSHandler(context=ssl.create_default_context(cafile=str(directory/"tls.pem"))))
    def web(path,**fields):
        body=parse.urlencode(fields).encode() if fields else None
        with browser.open(base_url+path,data=body,timeout=8) as r:
            return r.read().decode()
    def csrf(html):
        return re.search(r'name="csrf" value="([^"]+)"',html)[1]
    login=input("Tài khoản phụ huynh: ")
    password=getpass.getpass("Mật khẩu: ")
    otp=getpass.getpass("Mã xác thực nếu đã bật (Enter để bỏ qua): ")
    panel=web("/auth/login",login=login,password=password,second_factor=otp,csrf=csrf(web("/")))
    return web,csrf(panel)


def policy(info,token,emit,directory):
    web,form=parent_session(info,directory)
    successes=0
    consecutive_errors=0
    for i in range(40):
        t=time.perf_counter()
        target=json.loads(web(f"/reports/{info['child']}/measure-revision",device_id=info["device"],csrf=form))["version"]
        seen=metrics(token)["version"]
        while seen<target and time.perf_counter()-t<75:
            time.sleep(.2)
            seen=metrics(token)["version"]
        elapsed=(time.perf_counter()-t)*1000
        ok=seen>=target and elapsed<=75000
        emit("policy","latency_ms",i,elapsed,"ok" if ok else "timeout")
        successes+=int(ok)
        consecutive_errors=0 if ok else consecutive_errors+1
        if successes>=30 or consecutive_errors>=3:
            break


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",choices=["performance","policy","dns-check"])
    parser.add_argument("--service",action="store_true")
    args=parser.parse_args()
    directory=HOME if args.service else Path(os.environ["LOCALAPPDATA"])/"OGK-Step3"
    token=(directory/"tray.token").read_text()
    info=metrics(token)
    if args.mode=="dns-check":
        for name in ["games-01.example.org","www.google.com"]:
            resp,ms=query("127.0.0.1",info["port"],name)
            ips=[str(rr.rdata) for rr in resp.rr]
            ok=resp.header.rcode==RCODE.NXDOMAIN if name.startswith("games-") else "216.239.38.120" in ips
            print("PASS" if ok else "FAIL",name,RCODE[resp.header.rcode],ips,round(ms,1),"ms")
            if not ok:
                raise SystemExit(1)
        return
    report=ROOT/"evidence"
    report.mkdir(exist_ok=True)
    file=report/f"{args.mode}-{datetime.now():%Y%m%d-%H%M%S}.csv"
    groups={}
    with file.open("x",newline="",encoding="utf-8-sig") as f:
        w=csv.writer(f)
        w.writerow(["phase","metric","sample","value","status"])
        def emit(phase,metric,i,value,status):
            w.writerow([phase,metric,i+1,value,status])
            f.flush()
            if status=="ok":
                groups.setdefault((phase,metric),[]).append(value)
            if (i+1)%10==0:
                print(phase,metric,i+1,status,flush=True)
        if args.mode=="performance":
            performance(info,emit)
        else:
            policy(info,token,emit,directory)
    for key,values in groups.items():
        print(key,"n =",len(values),"p50 =",round(percentile(values,.50),2),"p95 =",round(percentile(values,.95),2))
    print(file)


if __name__=="__main__":
    main()
