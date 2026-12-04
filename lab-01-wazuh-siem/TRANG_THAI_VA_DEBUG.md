# Lab 01 — Wazuh SIEM: đã làm được gì, mắc ở đâu, kết quả cuối cùng

**Tóm tắt một dòng:** ✅ **Lab chạy đầy đủ, đã kiểm chứng thật.** Toàn bộ 5 luật phát hiện tự
viết đều nổ đúng trên traffic tấn công thật (không phải log giả lập), sau khi tìm và sửa 4 lỗi
liên tiếp — 3 lỗi thuộc về image Wazuh công khai, 1 lỗi do tôi hiểu sai ID luật gốc.

## 1. Kết quả cuối cùng — bằng chứng thật từ `alerts.json`

Chạy `docker compose exec attacker bash /scenarios/attack_chain.sh all` (quét cổng → tấn công
web → **hydra** dò ra đúng mật khẩu SSH thật → đăng nhập RCE thật → leo quyền + cài persistence
+ thả web shell), Wazuh phát hiện:

| Luật | Số lần nổ | Mô tả |
|---|---|---|
| **100100** | 7 | SSH đăng nhập thành công ngay sau khi sai mật khẩu nhiều lần — đúng chuỗi brute-force→compromise |
| **100120** | 2 | Tài khoản được thêm vào nhóm sudo — phát hiện backdoor admin |
| **100130** | 2 | File cron bị tạo/sửa (`/etc/cron.d/system-update`) — phát hiện persistence |
| **100131** | 3 | Script `.php` mới trong web root — phát hiện web shell (FIM thời gian thực) |
| **100140** | 1 | Chuỗi `${jndi:...}` trong request HTTP — phát hiện Log4Shell |

Cộng thêm các luật gốc của Wazuh tự nổ: 5501/5502 (PAM session, có ánh xạ MITRE T1078 sẵn),
5402 (sudo to root), 550 (FIM checksum changed), 5760/5715 (SSH auth fail/success).

Agent `web01` kết nối ổn định ("Connected to the server", "Agent is now online").

## 2. Bốn lỗi đã gặp và cách sửa

### Lỗi 1 — thiếu `/etc/filebeat/filebeat.yml` (lỗi image)
Image không đóng gói sẵn file này dù script khởi động giả định đã có.
**Sửa:** tự viết `wazuh/config/filebeat_etc/filebeat.yml`.

### Lỗi 2 — bind-mount 1 file từ Windows làm Filebeat từ chối chạy (lỗi Docker Desktop/Windows)
Quyền hiện `-rwxrwxrwx`, và `sed -i` báo `Device or resource busy`.
**Sửa:** copy file vào named volume qua service `filebeat-config-init` (chạy 1 lần) thay vì
bind-mount trực tiếp.

### Lỗi 3 — thiếu `etc/internal_options.conf`, openssl 0 byte (lỗi đóng gói riêng của tag `4.14.11`)
Xác nhận bằng cách loại trừ: không phải do volume, không phải do thư mục làm việc. So sánh với
`wazuh/wazuh-manager:4.9.2` thấy openssl bình thường (1MB) và `internal_options.conf` được tự
tạo đúng lúc khởi động ("Updating /var/ossec/etc/internal_options.conf").
**Sửa:** đổi cả 3 image (manager/indexer/dashboard) sang `4.9.2`.

### Lỗi 4 — luật tự viết dùng sai cú pháp / sai ID luật gốc (lỗi của tôi)
- Rule 100131 dùng `<field name="file">...\S+...` (cú pháp PCRE kiểu Perl) nhưng engine regex
  mặc định của Wazuh không hỗ trợ `\S` → `Syntax error on tag 'file'`.
  **Sửa:** thêm `type="pcre2"` vào tag `<field>`.
- Rule 100131 chỉ bắt `<if_sid>554</if_sid>` (file ADDED) nhưng thực tế trong bản 4.9.2, sự
  kiện FIM thực tế bắn ra rule nền **550** ("Integrity checksum changed") cho cả trường hợp
  thêm lẫn sửa file — y hệt pattern mà rule 100130 (đã đúng từ đầu) đã dùng (`550,554`).
  **Sửa:** đổi rule 100131 sang `<if_sid>550,554</if_sid>` — nổ ngay sau khi sửa, bắt lại
  được cả 2 sự kiện trước đó.

## 3. Bài học

Không có lỗi nào trong 4 lỗi trên đoán được từ tài liệu — tất cả đều cần **kiểm chứng trực
tiếp bằng lệnh** (chạy `wazuh-analysisd -t`, so sánh file giữa 2 version image, đọc
`alerts.json` để biết rule ID THẬT đang nổ thay vì rule ID mình NGHĨ là đúng). Đây chính là kỹ
năng debug hạ tầng/Detection Engineering thật, không phải lý thuyết.

## 4. Cách tự chạy lại

```bash
cd lab-01-wazuh-siem
docker compose up -d
# đợi ~30s cho agent enroll xong, rồi:
docker compose exec attacker bash /scenarios/attack_chain.sh all
# xem cảnh báo:
docker compose exec wazuh.manager grep -o '"id":"1001[0-9]*"' /var/ossec/logs/alerts/alerts.json | sort | uniq -c
# hoặc mở dashboard: https://localhost:8443 (admin / SecretPassword)
```
