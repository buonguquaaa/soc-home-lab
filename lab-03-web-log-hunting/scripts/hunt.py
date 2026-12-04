#!/usr/bin/env python3
"""Săn dấu hiệu tấn công trong access.log (nginx combined) bằng truy vấn đơn giản, dễ giải thích.

    python scripts/hunt.py data/access.log --out results/hunt_report.md
Chỉ dùng thư viện chuẩn của Python.
"""
import argparse
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote_plus

LINE = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<uri>.*?)(?: HTTP/[\d.]+)?" '
                  r'(?P<status>\d{3}) (?P<size>\d+|-) "(?P<ref>[^"]*)" "(?P<ua>[^"]*)"')

# (tên, MITRE, regex trên URI đã giải mã)
PATTERNS = [
    ("SQL Injection", "T1190", r"union\s+(all\s+)?select|'\s*or\s*'?\d+'?\s*=\s*'?\d+|sleep\s*\("),
    ("Cross-Site Scripting", "T1059.007", r"<\s*script|onerror\s*=|javascript:"),
    ("Path Traversal / LFI", "T1083", r"\.\./|/etc/passwd"),
    ("Log4Shell", "T1190", r"\$\{\s*jndi:"),
    ("Dò file nhạy cảm", "T1595.003", r"/\.(env|git|htpasswd)|wp-login|phpmyadmin|actuator|\.sql\b|backup\.zip"),
]
SCANNERS = re.compile(r"nikto|sqlmap|nmap|gobuster|ffuf|nuclei|dirbuster", re.I)


def parse(path):
    for line in open(path, encoding="utf-8", errors="replace"):
        m = LINE.match(line)
        if m:
            r = m.groupdict()
            r["dt"] = datetime.strptime(r["time"], "%d/%b/%Y:%H:%M:%S %z")
            r["decoded"] = unquote_plus(unquote_plus(r["uri"]))
            yield r


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("log")
    ap.add_argument("--out", default="results/hunt_report.md")
    a = ap.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")  # console Windows (cp1258) không in được tiếng Việt
    rows = list(parse(a.log))
    if not rows:
        raise SystemExit("Không đọc được dòng nào từ log")

    md = ["# Báo cáo săn tìm trên access.log", "",
          f"- Số request: **{len(rows)}** · IP khác nhau: **{len({r['ip'] for r in rows})}**",
          f"- Khoảng thời gian: {rows[0]['dt']:%d/%m/%Y %H:%M:%S} → {rows[-1]['dt']:%H:%M:%S} (UTC)", ""]

    by_ip = defaultdict(list)
    for r in rows:
        by_ip[r["ip"]].append(r)
    md += ["## Truy vấn 1 — IP nào gửi nhiều request / nhiều lỗi nhất?", "",
           "| IP | Request | Tỉ lệ 4xx | Số đường dẫn khác nhau | User-Agent phổ biến |", "|---|---|---|---|---|"]
    for ip, rs in sorted(by_ip.items(), key=lambda kv: -len(kv[1]))[:8]:
        e4 = sum(r["status"].startswith("4") for r in rs) / len(rs)
        ua = Counter(r["ua"] for r in rs).most_common(1)[0][0]
        md.append(f"| {ip} | {len(rs)} | {e4:.0%} | {len({r['uri'].split('?')[0] for r in rs})} | {ua[:50]} |")

    md += ["", "## Truy vấn 2 — User-Agent của công cụ quét", ""]
    sc = Counter((r["ip"], r["ua"]) for r in rows if SCANNERS.search(r["ua"]))
    md += [f"- `{ip}` dùng `{ua}`: {n} request" for (ip, ua), n in sc.most_common()] or ["- Không thấy"]

    md += ["", "## Truy vấn 3 — Payload tấn công trong URL", "",
           "| Thời điểm | IP | Loại | MITRE | Mã trả về | URL |", "|---|---|---|---|---|---|"]
    hits = Counter()
    for r in rows:
        for name, tech, rx in PATTERNS:
            if re.search(rx, r["decoded"], re.I):
                hits[name] += 1
                md.append(f"| {r['dt']:%H:%M:%S} | {r['ip']} | {name} | {tech} | {r['status']} | "
                          f"`{r['uri'][:80].replace('|', '%7C')}` |")
                break

    md += ["", "## Truy vấn 4 — Request tấn công nào được trả 200 (cần kiểm tra kỹ)?", ""]
    ok = [r for r in rows if r["status"] == "200" and any(re.search(p[2], r["decoded"], re.I) for p in PATTERNS)]
    md += [f"- {r['dt']:%H:%M:%S} {r['ip']} `{r['uri'][:90]}` → 200, {r['size']} byte" for r in ok] or ["- Không có"]

    md += ["", "## Kết quả theo loại", "", "| Loại | Số request |", "|---|---|"]
    md += [f"| {k} | {v} |" for k, v in hits.most_common()]
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main()
