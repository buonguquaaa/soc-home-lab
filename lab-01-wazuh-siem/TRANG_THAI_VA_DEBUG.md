# Lab 01 — Wazuh SIEM: Quá trình gỡ lỗi & Kết quả hoàn thiện

**Tóm tắt:** Toàn bộ stack 5 service (`wazuh.manager`, `wazuh.indexer`, `wazuh.dashboard`, `victim`, `attacker`) trên **Wazuh `4.9.2`** đã chạy ổn định 100%, agent `web01` kết nối **Active**, Filebeat gửi log qua TLS tới Indexer thành công, Dashboard phản hồi **HTTP 200** tại `https://localhost:8443`, và kịch bản tấn công 5 giai đoạn đã kích hoạt đủ **5/5 custom rules** (`100100`, `100120`, `100130`, `100131`, `100140`).

## 1. Trạng thái các thành phần

| Phần | Trạng thái | Ghi chú |
|---|---|---|
| `docker-compose.yml` — 5 service (Wazuh `4.9.2` + `victim` + `attacker`) | ✅ Hoàn tất | Đã bỏ bản `4.14.11` lỗi đóng gói, chuyển toàn bộ sang `4.9.2` |
| Sinh chứng chỉ TLS nội bộ (`wazuh/generate-indexer-certs.yml`) | ✅ Hoàn tất | `CERT_TOOL_VERSION=4.9`, sinh đủ 12 file cert |
| `victim` (`web01`: Ubuntu 24.04 + SSH + nginx + `wazuh-agent 4.9.2-1`) | ✅ Active | Đã sửa quyền `/var/log/auth.log` cho `rsyslogd` (`syslog:adm`) |
| `attacker` (`kali`: nmap/hydra/sshpass/curl) | ✅ Hoàn tất | Chạy trọn 5 giai đoạn tấn công |
| `wazuh.manager` + Filebeat | ✅ Hoàn tất | Đủ daemon chạy, `filebeat test output` qua TLS OK |
| `wazuh.indexer` (OpenSearch 2.13) | ✅ GREEN | Cluster health **GREEN** sau khi sửa đường dẫn mount `4.9.2` |
| `wazuh.dashboard` | ✅ HTTP 200 | Truy cập tại `https://localhost:8443` |
| `rules/local_rules.xml` — 5 luật tự viết ánh xạ MITRE ATT&CK | ✅ 5/5 nổ alert | Đã sửa `type="pcre2"` cho rule `100130` & `100131` |
| Bằng chứng (`evidence/`) | ✅ Hoàn tất | Đã xuất `alerts_summary.md`, `alerts_sample.json`, `auth.log`, `access.log`, `attack.pcap` |

## 2. Toàn bộ các lỗi thực tế đã phát hiện & cách xử lý

1. **Image `wazuh/wazuh-manager:4.14.11` lỗi đóng gói thật:**
   - Kiểm chứng trực tiếp: `/usr/bin/openssl` là file 0 byte (`exec format error`), đồng thời thư mục `/var/ossec/data_tmp/` (nơi `0-wazuh-init` copy `internal_options.conf` và `filebeat.yml` ra khi khởi tạo) bị rỗng.
   - **Cách sửa:** Chuyển đồng bộ Manager, Indexer, Dashboard, Cert Tool và Agent (`victim/Dockerfile`) sang **`4.9.2`** (có `openssl` 1 MB và đầy đủ `/var/ossec/data_tmp/{permanent,exclusion}`). Đồng thời sửa lỗi dư dấu ngoặc kép ở `INDEXER_URL` trong `docker-compose.yml`.
2. **Đường dẫn mount cấu hình `wazuh.indexer:4.9.2` khác `4.14`:**
   - `4.9.2` đọc cấu hình tại `/usr/share/wazuh-indexer/opensearch.yml`, `/usr/share/wazuh-indexer/opensearch-security/internal_users.yml` và `/usr/share/wazuh-indexer/certs/` (không có tiền tố `/config/`).
   - **Cách sửa:** Cập nhật lại toàn bộ đường dẫn mount trong `docker-compose.yml` và `wazuh.indexer.yml` → OpenSearch lên cluster **GREEN**.
3. **Lỗi cú pháp regex mặc định trong `rules/local_rules.xml` (`rule 100131`):**
   - `wazuh-analysisd` báo `ERROR: (5107): Syntax error on tag 'file' in rule 100131` vì Wazuh dùng OSRegex mặc định thay vì PCRE2 cho `\S+\.(php|jsp|aspx|phtml)$`.
   - **Cách sửa:** Thêm `type="pcre2"` cho `<field name="file">` ở rule `100130` và `100131`.
4. **`/var/log/auth.log` trống 0 byte trên `victim` (Ubuntu 24.04):**
   - `victim/entrypoint.sh` tạo file bằng `touch` thuộc `root:root (644)`, trong khi `rsyslogd` hạ quyền về user `syslog` nên không ghi được log `sshd`/`sudo`/`usermod`.
   - **Cách sửa:** Thêm `chown syslog:adm /var/log/auth.log /var/log/syslog && chmod 640 ...` trước khi chạy `rsyslogd`.
5. **Lỗi `Duplicate agent name: web01` khi rebuild container `victim`:**
   - **Cách sửa:** Bật block `<force><enabled>yes</enabled><key_mismatch>yes</key_mismatch>...</force>` trong `<auth>` của `wazuh_manager.conf` để agent đăng ký lại mượt mà mỗi lần recreate container.

## 3. Kết quả kiểm chứng cuối cùng (`evidence/alerts_summary.md`)

- **Tổng số cảnh báo (level ≥ 3):** **548** cảnh báo trên **32 rules khác nhau** và **21 kỹ thuật MITRE ATT&CK**.
- **Đủ 5/5 Custom Lab Rules đều nổ chính xác:**
  - `100100` (Level 13 — `T1110.001, T1078`): SSH login thành công ngay sau chuỗi brute-force (`7` lần).
  - `100120` (Level 12 — `T1098, T1136.001`): Tài khoản `support_svc` bị thêm vào nhóm `sudo` (`2` lần).
  - `100130` (Level 12 — `T1053.003`): FIM phát hiện tạo cron persistence `/etc/cron.d/system-update` (`2` lần).
  - `100131` (Level 13 — `T1505.003`): FIM phát hiện thả web shell `/var/www/html/health.php` (`2` lần).
  - `100140` (Level 12 — `T1190`): Phát hiện Log4Shell JNDI probe trong HTTP request (`3` lần).
- Ngoài ra còn kích hoạt rule tương quan mặc định mức **Level 15** (`40501` — *Attacks followed by the addition of an user*).
