#!/usr/bin/env python3
"""Fast multi-port TCP connect scanner in pure Python stdlib (no nmap required).

Useful in restricted environments where nmap is unavailable or raw sockets
are blocked (connect() scans only). Sequential per-thread, non-blocking
connect with timeout.

Usage:
    port-quickcheck.py <host|CIDR> [-p PORTS] [-t TIMEOUT] [-c CONCURRENCY] [-o out.json]

Examples:
    port-quickcheck.py 10.0.0.5 -p 21,22,80,443,3389
    port-quickcheck.py 10.0.0.0/24 -p 80,443,8080 -c 200
"""

import argparse
import concurrent.futures
import ipaddress
import json
import socket
import sys
from datetime import datetime, timezone

DEFAULT_PORTS = "21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1433,1723,2049,3306,3389,5432,5900,6379,8000,8080,8443,8888,9200,27017"


def _check(args):
    ip, port, timeout = args
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        # Best-effort service banner grab (1 line, small)
        banner = ""
        try:
            sock.settimeout(1.0)
            if port in (21, 22, 23, 25, 110, 143, 3306, 6379, 5900, 638):
                banner = sock.recv(256).decode("utf-8", "replace").strip()[:120]
        except OSError:
            pass
        return (ip, port, banner)
    except OSError:
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _resolve(host):
    return socket.gethostbyname(host)


def scan(targets: list, ports: list, timeout: float, concurrency: int) -> dict:
    open_ports = []
    scanned = 0
    tasks = ((ip, p, timeout) for ip in targets for p in ports)
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        for res in pool.map(_check, tasks):
            scanned += 1
            if res:
                open_ports.append({"ip": res[0], "port": res[1], "banner": res[2]})
    return {"open": open_ports, "scanned": scanned}


def main() -> int:
    ap = argparse.ArgumentParser(description="Pure-stdlib TCP connect port scanner")
    ap.add_argument("target", help="host or CIDR to scan")
    ap.add_argument("-p", "--ports", default=DEFAULT_PORTS, help="comma-separated ports (default: common set)")
    ap.add_argument("-t", "--timeout", type=float, default=1.5, help="per-connect timeout in seconds")
    ap.add_argument("-c", "--concurrency", type=int, default=128, help="max parallel connections")
    ap.add_argument("-o", "--out", help="write JSON result here (also printed)")
    args = ap.parse_args()

    # Resolve targets (single host or CIDR)
    try:
        net = ipaddress.ip_network(args.target, strict=False)
        targets = [str(h) for h in net.hosts()] if net.num_addresses > 1 else [str(net.network_address)]
    except ValueError:
        try:
            targets = [_resolve(args.target)]
        except socket.gaierror:
            print(f"error: cannot resolve {args.target!r}", file=sys.stderr)
            return 2

    try:
        ports = sorted({int(p) for p in args.ports.split(",") if p.strip()})
    except ValueError:
        print("error: --ports must be comma-separated integers", file=sys.stderr)
        return 2
    if not ports:
        print("error: no ports to scan", file=sys.stderr)
        return 2

    total = len(targets) * len(ports)
    print(f"scanning {len(targets)} host(s) x {len(ports)} port(s) = {total} probes ...", file=sys.stderr)
    result = scan(targets, ports, args.timeout, args.concurrency)
    result["meta"] = {
        "target": args.target, "timeout": args.timeout,
        "generated": datetime.now(timezone.utc).isoformat(),
    }
    # Sort: by ip, then port
    result["open"].sort(key=lambda r: (r["ip"], r["port"]))
    out = json.dumps(result, indent=2)
    print(out)
    if args.out:
        with open(args.out, "w") as fh:
            fh.write(out)
        print(f"wrote {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
