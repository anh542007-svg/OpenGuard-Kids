"""Exercise DNS over loopback; bounded fixture tests use only the lab proxy."""
import argparse
import csv
from dnslib import DNSRecord, RCODE
from agent.catalog import ROOT


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--port",type=int,default=1053)
    args=p.parse_args()
    failed=0
    with (ROOT/"agent/data/dns-tests.csv").open() as f:
        for row in csv.DictReader(f):
            q=DNSRecord.question(row["domain"])
            try:
                response=DNSRecord.parse(q.send("127.0.0.1",args.port,timeout=4))
                ok=(response.header.rcode==RCODE.NXDOMAIN if row["expected"]=="block" else
                    response.header.rcode==RCODE.NOERROR)
            except OSError:
                ok=False
            failed+=not ok
            print("PASS" if ok else "CHECK",row["domain"])
    raise SystemExit(1 if failed else 0)


if __name__=="__main__":
    main()
