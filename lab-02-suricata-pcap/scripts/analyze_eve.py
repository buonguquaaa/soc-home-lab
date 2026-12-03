#!/usr/bin/env python3
"""Tóm tắt eve.json của Suricata: IOC, cảnh báo, kết nối, request HTTP đáng ngờ."""
import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("eve")
    ap.add_argument("--out", default="summary.md")
    args = ap.parse_args()
    ev = defaultdict(list)
    with open(args.eve, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                e = json.loads(line)
            except ValueError:
                continue
            ev[e.get("event_type")].append(e)

    md = ["# Tóm tắt phân tích PCAP bằng Suricata", "",
          "| Loại sự kiện | Số lượng |", "|---|---|"]
    md += [f"| {k} | {len(v)} |" for k, v in sorted(ev.items(), key=lambda kv: -len(kv[1])) if k != "stats"]

    alerts = {}
    for a in ev["alert"]:
        key = (a["alert"]["signature_id"], a["alert"]["signature"], a["src_ip"], a["dest_ip"])
        e = alerts.setdefault(key, {"n": 0, "first": a["timestamp"], "port": a.get("dest_port")})
        e["n"] += 1
    md += ["", "## Cảnh báo theo luật", "", "| Lần đầu | SID | Luật | Nguồn → Đích:cổng | Số lần |", "|---|---|---|---|---|"]
    for (sid, sig, src, dst), e in sorted(alerts.items(), key=lambda kv: kv[1]["first"]):
        md.append(f"| {e['first'][11:19]} | {sid} | {sig} | {src} → {dst}:{e['port']} | {e['n']} |")

    ports = defaultdict(set)
    conns = Counter()
    for f in ev["flow"]:
        if f.get("proto") == "TCP":
            ports[(f["src_ip"], f["dest_ip"])].add(f.get("dest_port"))
            conns[(f["src_ip"], f["dest_ip"], f.get("dest_port"))] += 1
    md += ["", "## Số cổng đích khác nhau theo cặp máy (dấu hiệu quét cổng)", "", "| Nguồn → Đích | Số cổng |", "|---|---|"]
    md += [f"| {s} → {d} | {len(p)} |" for (s, d), p in sorted(ports.items(), key=lambda kv: -len(kv[1]))[:5]]
    md += ["", "## Kết nối nhiều nhất", "", "| Nguồn → Đích:cổng | Số flow |", "|---|---|"]
    md += [f"| {s} → {d}:{p} | {n} |" for (s, d, p), n in conns.most_common(8)]

    uas = Counter(h["http"].get("http_user_agent", "-") for h in ev["http"])
    md += ["", "## User-Agent HTTP", "", "| User-Agent | Số request |", "|---|---|"]
    md += [f"| {u} | {n} |" for u, n in uas.most_common(6)]
    sus = [h for h in ev["http"] if any(x in h["http"].get("url", "").lower()
           for x in ("union", "script", "etc/passwd", "jndi", ".env", ".git"))]
    md += ["", "## Request đáng ngờ", "", "| Thời điểm | Mã trả về | URL |", "|---|---|---|"]
    md += [f"| {h['timestamp'][11:19]} | {h['http'].get('status', '-')} | `{h['http'].get('url', '')[:110].replace('|', '%7C')}` |"
           for h in sus[:25]]
    Path(args.out).write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main()
