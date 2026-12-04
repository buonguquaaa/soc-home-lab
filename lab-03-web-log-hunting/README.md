# Lab 03 — Săn dấu hiệu tấn công trong access.log và viết luật Sigma

## Mục tiêu
Tìm hành vi tấn công trong log web bằng truy vấn đơn giản, rồi viết lại thành luật Sigma để dùng được
trên nhiều SIEM.

## Dữ liệu
`data/access.log` là log nginx (định dạng `combined`) của máy `web01`, sinh ra khi chạy kịch bản tấn công
của [lab 01](../lab-01-wazuh-siem/). Chỉ có một IP nguồn trong mạng Docker nội bộ.

## Cách chạy
Chỉ cần Python 3.

```bash
cd lab-03-web-log-hunting
python scripts/hunt.py data/access.log --out results/hunt_report.md
```

## Bốn câu hỏi săn tìm
1. IP nào gửi nhiều request và nhiều lỗi nhất?
2. User-Agent nào là công cụ quét?
3. URL nào chứa payload tấn công?
4. Request tấn công nào được trả 200, cần kiểm tra kỹ?

## Kết quả
66 request từ 1 IP, trong đó 56 trả 404 và 10 trả 200. User-Agent lộ rõ Nikto và Nmap.

| Loại payload | Số request |
|---|---|
| Dò file nhạy cảm | 16 |
| SQL Injection | 4 |
| Cross-Site Scripting | 2 |
| Path Traversal / LFI | 2 |
| Log4Shell | 2 |

Chi tiết: [results/hunt_report.md](results/hunt_report.md).

**Log4Shell trả 200 không có nghĩa là bị khai thác.** Máy nạn nhân chạy nginx phục vụ trang tĩnh,
nginx bỏ qua tham số lạ và vẫn trả trang bình thường. Muốn kết luận phải xem ứng dụng phía sau có dùng
Log4j không và máy chủ có kết nối ra ngoài tới địa chỉ trong chuỗi `jndi` không.

## Luật Sigma (`sigma/`)

| File | Phát hiện |
|---|---|
| `web_sqli_union.yml` | SQL Injection kiểu `UNION SELECT` |
| `web_path_traversal.yml` | Path Traversal đọc file hệ thống |
| `web_log4shell.yml` | Dấu hiệu khai thác Log4Shell |
| `web_scanner_useragent.yml` | User-Agent của công cụ quét |

Truy vấn Splunk tương ứng: [results/splunk_queries.md](results/splunk_queries.md)
(sinh bằng `sigma convert`; chưa chạy trên một Splunk thật).

## Hạn chế
- Dữ liệu không có traffic người dùng bình thường, nên chưa đo được tỉ lệ báo nhầm.
- `access.log` không ghi body của request POST, tấn công nằm trong body sẽ bị bỏ sót.
- Luật `union` + `select` dễ báo nhầm với trang tìm kiếm.
