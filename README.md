# SOC Home Lab — 4 bài lab thực hành cho vị trí SOC Analyst / Detection Engineer

Mỗi lab là một bài thực hành độc lập, có code/cấu hình để tự dựng lại, kịch bản tấn công thật
(không phải log giả lập), và kết quả phân tích bằng tiếng Việt. Mục tiêu: chứng minh hiểu quy
trình giám sát — thu log, phát hiện bằng chữ ký lẫn tương quan, viết rule, điều tra, báo cáo.

| Lab | Chủ đề | Công cụ | Trạng thái |
|---|---|---|---|
| [01 — SIEM Wazuh](lab-01-wazuh-siem/) | SIEM đầy đủ, kịch bản tấn công nhiều bước, Active Response | Wazuh 4.9, Docker | ✅ Chạy đầy đủ — 5/5 luật tự viết đã nổ thật trên traffic tấn công thật (brute-force, RCE, persistence, web shell, Log4Shell) — xem [TRANG_THAI_VA_DEBUG.md](lab-01-wazuh-siem/TRANG_THAI_VA_DEBUG.md) |
| [02 — Suricata & PCAP](lab-02-suricata-pcap/) | Viết luật IDS, phân tích file PCAP | Suricata 7, Python | ✅ |
| [03 — Săn log & Sigma](lab-03-web-log-hunting/) | Truy vấn trên access.log, viết luật Sigma | Python thuần, Sigma | ✅ |
| [04 — Phân tích CVE thật (N-day)](lab-04-cve-nday/) | Dựng lại 3 CVE, khai thác thật, viết + kiểm chứng rule | Docker, Suricata, Sigma | ✅ RCE thật, đã kiểm chứng |

## Bắt đầu nhanh

Mỗi thư mục lab có `README.md`/script riêng. Yêu cầu chung: Docker Desktop, Git Bash (Windows)
hoặc bash (Linux/macOS).

```bash
cd lab-04-cve-nday/cve-2021-41773-apache-traversal
docker compose build && docker compose up -d
bash exploit.sh
```

## Lưu ý an toàn

Mọi script tấn công trong repo này **chỉ nhắm vào container nội bộ do chính lab dựng lên**
(mạng Docker riêng, không có đường ra Internet thật từ máy "nạn nhân"). Không dùng lại các
script này để nhắm vào hệ thống bạn không được phép kiểm thử — đó là vi phạm pháp luật.

## Vì sao các lab đáng tin

Tất cả bằng chứng (`evidence/`, `results/`) là **output thật** từ việc chạy container thật,
không phải log mẫu chép từ nơi khác. Lab 04 ghi lại cả những lần thất bại lúc dựng (tên service
có dấu chấm khiến Apache từ chối request, `nc` không đóng kết nối khiến Java treo vô hạn chờ
LDAP...) — vì một phần việc thật của Detection Engineer là gỡ đúng loại lỗi này.
