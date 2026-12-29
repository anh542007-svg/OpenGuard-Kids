"""Record only the DNS datagrams exchanged by the lab's two explicit test queries."""
import csv
import socket
import subprocess
import time

from dnslib import DNSRecord, RCODE
from agent.catalog import ROOT


def wire_exchange(directory, port, tshark=None, interface=None):
    captures = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind(("127.0.0.1", 0))
        client.connect(("127.0.0.1", port))
        client.settimeout(4)
        native = directory/"m1-windows.pcapng"
        command = [tshark, "-i", interface, "-f",
                   f"udp and port {port} and port {client.getsockname()[1]}",
                   "-c", "4", "-a", "duration:7", "-w", str(native)] if tshark and interface else None
        capture = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) if command else None
        try:
            if capture:
                deadline = time.monotonic()+5
                while time.monotonic()<deadline and capture.poll() is None and not native.exists():
                    time.sleep(.1)
                time.sleep(.25)
            for name in ("games-01.example.org", "www.google.com"):
                query = DNSRecord.question(name)
                start = time.perf_counter()
                client.send(query.pack())
                try:
                    data = client.recv(65535)
                except socket.timeout:
                    captures.append(dict(domain=name, transaction_id=query.header.id,
                                         rcode="TIMEOUT", answers="", milliseconds=None))
                    continue
                ms = round((time.perf_counter() - start) * 1000, 3)
                reply = DNSRecord.parse(data)
                if reply.header.id != query.header.id or not reply.header.qr or reply.q != query.q:
                    raise ValueError("Phản hồi DNS không khớp câu hỏi")
                captures.append(dict(domain=name, transaction_id=reply.header.id,
                                     rcode=RCODE[reply.header.rcode],
                                     answers=" ".join(str(a.rdata) for a in reply.rr), milliseconds=ms))
        finally:
            if capture:
                try:
                    capture.wait(timeout=9)
                except subprocess.TimeoutExpired:
                    capture.terminate()
                    capture.wait(timeout=4)
    return captures


def catalog_probe(directory, port, upstream):
    from lab.measure import query
    counts={"block":0,"allow":0,"false_positive":0,"resolver_disagreement":0,"upstream_error":0,"other_error":0}
    with (ROOT/"agent/data/dns-tests.csv").open(encoding="utf-8") as cases, (directory/"dns-70.csv").open("w",encoding="utf-8-sig",newline="") as out:
        rows=csv.writer(out)
        rows.writerow(["domain","expected","proxy_rcode","upstream_rcode_if_checked","proxy_ms","local_policy_block","assessment"])
        for case in csv.DictReader(cases):
            name,expect=case["domain"],case["expected"]
            baseline=""
            ms=""
            local_block=False
            try:
                reply,elapsed=query("127.0.0.1",port,name,edns=True)
                local_block=any(option.code==15 and option.data==b"\x00\x0fOGK policy"
                                for rr in reply.ar if rr.rtype==41 for option in rr.rdata)
                code=RCODE[reply.header.rcode]
                ms=round(elapsed,3)
            except (OSError,ValueError):
                code="ERROR"
            if expect=="allow" and code!="NOERROR":
                try:
                    baseline=RCODE[query(upstream,53,name)[0].header.rcode]
                except (OSError,ValueError):
                    baseline="ERROR"
            if (expect=="block" and code=="NXDOMAIN" and local_block) or (expect=="allow" and code=="NOERROR"):
                result="ok"; counts[expect]+=1
            elif expect=="allow" and local_block:
                result="false_positive"; counts[result]+=1
            elif expect=="allow" and code=="NXDOMAIN" and baseline=="NOERROR":
                result="resolver_disagreement"; counts[result]+=1
            elif baseline and baseline!="NOERROR":
                result="upstream_error"; counts[result]+=1
            else:
                result="other_error"; counts[result]+=1
            rows.writerow([name,expect,code,baseline,ms,local_block,result])
    return counts
