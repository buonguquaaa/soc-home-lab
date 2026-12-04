# Lab 02 — Viết luật Suricata và phân tích PCAP

## Mục tiêu
Tự viết luật IDS cho Suricata, chạy trên một file PCAP chứa tấn công thật trong lab, rồi đọc kết quả.

## Dữ liệu
`pcap/attack.pcap` được bắt trên máy nạn nhân `web01` khi chạy kịch bản tấn công của
[lab 01](../lab-01-wazuh-siem/) (quét cổng, tấn công web, dò mật khẩu SSH, đăng nhập, hậu xâm nhập).
Mọi địa chỉ IP đều là mạng Docker nội bộ.

## Cách chạy
Cần Docker Desktop và Python 3. Trên Windows dùng Git Bash.

```bash
cd lab-02-suricata-pcap
bash scripts/run_suricata.sh
```

Kết quả: `results/summary.md` (tóm tắt) và `results/fast.log` (từng cảnh báo).
Chạy file khác: `bash scripts/run_suricata.sh <file.pcap> <thư_mục_kết_quả>` (đường dẫn tính từ thư mục lab).

## Bộ luật (`rules/local.rules`)

| SID | Phát hiện | Cách nhận biết | Số cảnh báo |
|---|---|---|---|
| 1000001 | Quét cổng TCP SYN | 20 gói SYN trong 10 giây từ một nguồn | 2 |
| 1000002 | Dò mật khẩu SSH | 5 kết nối mới tới cổng 22 trong 60 giây | 1 |
| 1000003 | Công cụ quét Nikto | User-Agent | 20 |
| 1000004 | SQL Injection `UNION SELECT` | Nội dung URI | 2 |
| 1000005 | XSS thẻ `<script` | Nội dung URI | 1 |
| 1000006 | Path Traversal tới `/etc/passwd` | URI thô | 1 |
| 1000007 | Log4Shell `${jndi:` | Nội dung URI | 1 |
| 1000008 | Dò file `.env`, `.git`, `.htpasswd` | Regex trên URI | 3 |

Tổng 31 cảnh báo, cả 8 luật đều nổ. Bảng số cổng trong `summary.md` cho thấy một nguồn chạm 1000 cổng đích.

## Một lỗi đã gặp
`--set vars.address-groups.HOME_NET=any` làm Suricata không khởi động, vì `EXTERNAL_NET` mặc định là
`!$HOME_NET`, tức "không phải mọi địa chỉ", một dải rỗng. Cách sửa: đặt thêm `EXTERNAL_NET=any`.

## Hạn chế
- PCAP chủ yếu là traffic tấn công, nên chưa đo được tỉ lệ báo nhầm.
- SSH được mã hoá: luật 1000002 chỉ đếm kết nối, không biết mật khẩu đúng hay sai. Muốn biết phải xem log máy chủ (lab 01).
- Các luật web chỉ đọc được HTTP không mã hoá và URI. Payload trong header hoặc body cần luật khác.
- Thứ tự và thời điểm của cảnh báo theo ngưỡng có thể lệch nhẹ giữa các lần chạy.
