#!/usr/bin/env python3
"""Thống kê cảnh báo Wazuh của agent web01: theo rule, mức độ, MITRE ATT&CK và dòng thời gian.

    python scripts/analyze_alerts.py evidence/alerts_full.json --out evidence
"""
import argparse
import json
from collections import Counter, OrderedDict
from pathlib import Path


def load(path, agent):
    for line in open(path, encoding="utf-8", errors="replace"):
        try:
            a = json.loads(line)
        except ValueError:
            continue
        # bỏ cảnh báo kiểm tra cấu hình (SCA) của chính hệ điều hành lab
        if a.get("agent", {}).get("name") == agent and "sca" not in a.get("rule", {}).get("groups", []):
            yield a


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("alerts")
    ap.add_argument("--agent", default="web01")
    ap.add_argument("--out", default="evidence")
    ap.add_argument("--min-level", type=int, default=3)
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    alerts = [a for a in load(args.alerts, args.agent) if a["rule"]["level"] >= args.min_level]

    rules, mitre = OrderedDict(), Counter()
    for a in alerts:
        r = a["rule"]
        e = rules.setdefault(r["id"], {"level": r["level"], "desc": r["description"], "count": 0,
                                       "first": a["timestamp"], "mitre": r.get("mitre", {}).get("id", [])})
        e["count"] += 1
        for t in r.get("mitre", {}).get("id", []):
            mitre[t] += 1

    md = [f"# Tổng hợp cảnh báo Wazuh — agent {args.agent}", "",
          f"Tổng số cảnh báo (level ≥ {args.min_level}): **{len(alerts)}** · số rule khác nhau: **{len(rules)}**", "",
          "| Rule | Level | Số lần | Lần đầu (UTC) | MITRE | Mô tả |", "|---|---|---|---|---|---|"]
    for rid, e in sorted(rules.items(), key=lambda kv: kv[1]["first"]):
        md.append(f"| {rid} | {e['level']} | {e['count']} | {e['first'][11:19]} | {', '.join(e['mitre']) or '—'} | "
                  f"{e['desc'].replace('|', '/')[:110]} |")
    md += ["", "## Kỹ thuật MITRE ATT&CK", "", "| Kỹ thuật | Số cảnh báo |", "|---|---|"]
    md += [f"| {t} | {n} |" for t, n in mitre.most_common()]
    (out / "alerts_summary.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    # mẫu cảnh báo quan trọng (mỗi rule level >= 7 giữ 1 bản) để đính kèm lên GitHub
    seen, sample = set(), []
    for a in alerts:
        if a["rule"]["level"] >= 7 and a["rule"]["id"] not in seen:
            seen.add(a["rule"]["id"])
            sample.append(a)
    (out / "alerts_sample.json").write_text("\n".join(json.dumps(a, ensure_ascii=False) for a in sample) + "\n",
                                            encoding="utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main()
