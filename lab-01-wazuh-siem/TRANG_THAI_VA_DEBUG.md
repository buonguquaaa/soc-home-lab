# Lab 01 — Wazuh SIEM: Quá trình gỡ lỗi & Kết quả hoàn thiện

**Tóm tắt:** Toàn bộ stack 5 service (`wazuh.manager`, `wazuh.indexer`, `wazuh.dashboard`, `victim`,
`attacker`) trên **Wazuh `4.9.2`** chạy ổn định 100%: agent `web01` kết nối **Active**, Filebeat gửi
log qua TLS tới Indexer thành công, Dashboard phản hồi **HTTP 200** tại `https://localhost:8443`,
và kịch bản tấn công nhiều giai đoạn (quét cổng → brute-force SSH → đăng nhập RCE thật → leo
quyền → cài persistence + thả web shell → probe Log4Shell) đã kích hoạt đủ **5/5 luật tự viết**
(`100100`, `100120`, `100130`, `100131`, `100140`).

## 1. Trạng thái các thành phần

| Phần | Trạng thái | Ghi chú |
|---|---|---|
| `docker-compose.yml` — 5 service (Wazuh `4.9.2` + `victim` + `attacker`) | ✅ Hoàn tất | Đã bỏ bản `4.14.11` lỗi đóng gói, chuyển toàn bộ sang `4.9.2` |
| Sinh chứng chỉ TLS nội bộ (`wazuh/generate-indexer-certs.yml`) | ✅ Hoàn tất | `CERT_TOOL_VERSION=4.9`, sinh đủ 12 file cert |
| `victim` (`web01`: Ubuntu 24.04 + SSH + nginx + `wazuh-agent 4.9.2-1`) | ✅ Active | Đã sửa quyền `/var/log/auth.log` cho `rsyslogd` (`syslog:adm`) |
| `attacker` (`kali`: nmap/hydra/sshpass/curl) | ✅ Hoàn tất | Chạy trọn các giai đoạn tấn công |
| `wazuh.manager` + Filebeat | ✅ Hoàn tất | Đủ daemon chạy, `filebeat test output` qua TLS OK |
| `wazuh.indexer` (OpenSearch 2.13) | ✅ GREEN | Cluster health **GREEN** sau khi sửa đường dẫn mount `4.9.2` |
| `wazuh.dashboard` | ✅ HTTP 200 | Truy cập tại `https://localhost:8443` |
| `rules/local_rules.xml` — 5 luật tự viết ánh xạ MITRE ATT&CK | ✅ 5/5 nổ alert | Đã sửa `type="pcre2"` và `<if_sid>` cho rule `100130` & `100131` (chi tiết ở mục 2.3) |
| Bằng chứng (`evidence/`) | ✅ Hoàn tất | Đã xuất `alerts_summary.md`, `alerts_sample.json`, `auth.log`, `access.log`, `attack.pcap`, `attack_timeline.txt` |

## 2. Toàn bộ các lỗi thực tế đã phát hiện & cách xử lý

Đây là 2 phiên làm việc độc lập cùng gỡ lỗi lab này — mỗi phiên đi theo một đường khác nhau,
cả hai được giữ lại ở đây vì mỗi bên bắt được những lỗi mà bên kia không gặp phải.

1. **Image `wazuh/wazuh-manager:4.14.11` lỗi đóng gói thật:**
   - Kiểm chứng trực tiếp: `/usr/bin/openssl` là file 0 byte (`exec format error`), đồng thời
     `/var/ossec/etc/internal_options.conf` không tồn tại và không được tự sinh ra ở lúc khởi
     động; thư mục `/var/ossec/data_tmp/` (nơi `0-wazuh-init` copy các file này ra) bị rỗng.
     Loại trừ nguyên nhân do volume/working-dir bằng cách bỏ hết named volume rồi test lại — lỗi
     vẫn còn, xác nhận đây là lỗi nằm sẵn trong chính image.
   - **Cách sửa:** Chuyển đồng bộ Manager, Indexer, Dashboard, Cert Tool và Agent
     (`victim/Dockerfile`) sang **`4.9.2`** (có `openssl` 1 MB và đầy đủ
     `/var/ossec/data_tmp/{permanent,exclusion}`, `internal_options.conf` tự sinh đúng lúc boot).
     Đồng thời sửa lỗi dư dấu ngoặc kép ở `INDEXER_URL` trong `docker-compose.yml`.
2. **Đường dẫn mount cấu hình `wazuh.indexer:4.9.2` khác `4.14`:**
   - `4.9.2` đọc cấu hình tại `/usr/share/wazuh-indexer/opensearch.yml`,
     `/usr/share/wazuh-indexer/opensearch-security/internal_users.yml` và
     `/usr/share/wazuh-indexer/certs/` (không có tiền tố `/config/`).
   - **Cách sửa:** Cập nhật lại toàn bộ đường dẫn mount trong `docker-compose.yml` và
     `wazuh.indexer.yml` → OpenSearch lên cluster **GREEN**.
3. **Lỗi cú pháp regex mặc định trong `rules/local_rules.xml` (`rule 100130`, `100131`):**
   - `wazuh-analysisd` báo `ERROR: (5107): Syntax error on tag 'file' in rule 100131` vì Wazuh
     dùng OSRegex mặc định thay vì PCRE2 cho cú pháp kiểu Perl `\S+\.(php|jsp|aspx|phtml)$`.
     **Sửa:** thêm `type="pcre2"` cho `<field name="file">` ở cả hai rule `100130` và `100131`.
   - Sau khi hết lỗi cú pháp, rule `100131` vẫn không nổ khi tạo file web shell mới, chỉ nghe
     `<if_sid>554</if_sid>` ("file added"). Kiểm chứng trực tiếp bằng cách đọc thẳng
     `alerts.json` bằng Python (`json.loads`, không dùng grep/regex vì thứ tự field thật là
     `"rule":{"level":...,"id":...}`, không như giả định ban đầu) cho thấy sự kiện FIM thực tế
     trên `4.9.2` bắn ra rule nền **550** ("Integrity checksum changed") cho cả hai trường hợp
     thêm lẫn sửa file — đúng pattern mà rule `100130` (cron) đã dùng sẵn (`550,554`).
     **Sửa:** đổi rule `100131` sang `<if_sid>550,554</if_sid>` — nổ ngay sau khi sửa, và quét
     lại còn bắt được cả những file test tạo trước đó.
4. **`/var/log/auth.log` trống 0 byte trên `victim` (Ubuntu 24.04):**
   - `victim/entrypoint.sh` tạo file bằng `touch` thuộc `root:root (644)`, trong khi `rsyslogd`
     hạ quyền về user `syslog` nên không ghi được log `sshd`/`sudo`/`usermod`.
   - **Cách sửa:** Thêm `chown syslog:adm /var/log/auth.log /var/log/syslog && chmod 640 ...`
     trước khi chạy `rsyslogd`.
5. **Lỗi `Duplicate agent name: web01` khi rebuild container `victim`:**
   - **Cách sửa:** Bật block `<force><enabled>yes</enabled><key_mismatch>yes</key_mismatch>...
     </force>` trong `<auth>` của `wazuh_manager.conf` để agent đăng ký lại mượt mà mỗi lần
     recreate container.
6. **FIM baseline-scan "nuốt" file tạo trong lúc quét nền:**
   - Lần chạy kịch bản tấn công đầu tiên tạo file cron/web-shell ngay trong lúc Wazuh đang quét
     baseline FIM lần đầu, nên các file đó bị tính vào baseline thay vì bị báo là thay đổi.
   - **Không phải bug** — chỉ cần đợi baseline scan hoàn tất rồi mới tạo file mới, real-time
     monitoring hoạt động đúng ngay sau đó.

## 3. Kết quả kiểm chứng cuối cùng (`evidence/alerts_summary.md`)

- **Tổng số cảnh báo (level ≥ 3):** **548** cảnh báo trên **32 rules khác nhau** và **21 kỹ
  thuật MITRE ATT&CK**.
- **Đủ 5/5 Custom Lab Rules đều nổ chính xác trên traffic tấn công thật** (không phải log giả
  lập):
  - `100100` (Level 13 — `T1110.001, T1078`): SSH đăng nhập thành công ngay sau chuỗi
    brute-force.
  - `100120` (Level 12 — `T1098, T1136.001`): tài khoản `support_svc` bị thêm vào nhóm `sudo`.
  - `100130` (Level 12 — `T1053.003`): FIM phát hiện tạo cron persistence
    (`/etc/cron.d/system-update`).
  - `100131` (Level 13 — `T1505.003`): FIM phát hiện thả web shell (`/var/www/html/health.php`).
  - `100140` (Level 12 — `T1190`): phát hiện chuỗi `${jndi:...}` trong HTTP request — probe
    Log4Shell.
- Ngoài ra còn kích hoạt rule tương quan mặc định mức **Level 15** (`40501` — *Attacks followed
  by the addition of an user*), cùng các rule gốc của Wazuh: `5501/5502` (PAM session, có sẵn
  ánh xạ MITRE `T1078`), `5402` (sudo to root), `550` (FIM checksum changed), `5760/5715`
  (SSH auth fail/success).
- Agent `web01` kết nối ổn định ("Connected to the server", "Agent is now online").

## 4. Bài học

Không lỗi nào trong các lỗi trên đoán được từ tài liệu — tất cả đều cần **kiểm chứng trực tiếp
bằng lệnh**: chạy `wazuh-analysisd -t`, so sánh file nhị phân giữa 2 tag image, đọc thẳng
`alerts.json` (parse JSON thật, không grep mù) để biết rule ID THẬT đang nổ thay vì rule ID
mình NGHĨ là đúng. Đây chính là kỹ năng debug hạ tầng / Detection Engineering thật, không phải
lý thuyết suông.

## 5. Cách tự chạy lại

```bash
cd lab-01-wazuh-siem
docker compose up -d
# đợi ~30s cho agent enroll xong và FIM baseline scan hoàn tất, rồi:
docker compose exec attacker bash /scenarios/attack_chain.sh all
# xem cảnh báo của riêng các luật tự viết:
docker compose exec wazuh.manager grep -o '"id":"1001[0-9]*"' /var/ossec/logs/alerts/alerts.json | sort | uniq -c
# hoặc mở dashboard: https://localhost:8443 (admin / SecretPassword)
```
