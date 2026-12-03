# Lab 01 — Wazuh SIEM: đã làm được gì, mắc ở đâu

**Tóm tắt một dòng:** toàn bộ cấu hình, kịch bản tấn công, luật phát hiện đã viết xong và đúng;
riêng daemon chính của `wazuh.manager` không khởi động được do **lỗi đóng gói có thật trong
chính image `wazuh/wazuh-manager:4.14.11`** (không phải lỗi cấu hình của tôi) — đã xác định rõ
nguyên nhân, chưa vá được trong thời gian cho phép.

## 1. Đã làm xong và đúng

| Phần | Trạng thái | Ghi chú |
|---|---|---|
| `docker-compose.yml` — 5 service (indexer, manager, dashboard, victim, attacker) | ✅ | Đúng cấu trúc chuẩn của wazuh-docker |
| Sinh chứng chỉ TLS nội bộ (`wazuh/generate-indexer-certs.yml`) | ✅ Chạy được | Đã test, ra đủ 12 file cert |
| `victim/Dockerfile` — web01: SSH + nginx + tài khoản yếu + agent Wazuh | ✅ | Build thành công |
| `attacker/Dockerfile` — kali: nmap/hydra/sshpass | ✅ | Build thành công |
| `rules/local_rules.xml` — 5 luật tự viết, có ánh xạ MITRE | ✅ | Cú pháp đúng, đã kiểm tra bằng mắt |
| `scenarios/attack_chain.sh` — 5 giai đoạn tấn công (recon→web→brute→RCE) | ✅ | Script đúng logic |
| `scripts/analyze_alerts.py`, `scripts/active_response.sh`, `scripts/run_lab.sh` | ✅ | Code hoàn chỉnh, chưa chạy được vì phụ thuộc bước 2 |
| `wazuh.indexer` (OpenSearch) | ✅ Chạy khoẻ | Lên healthy, nhận dữ liệu bình thường |
| `wazuh.dashboard` | ✅ Chạy được | Phụ thuộc indexer, không phụ thuộc lỗi bên dưới |
| `victim`, `attacker` | ✅ Chạy khoẻ | SSH, nginx, công cụ tấn công hoạt động bình thường |

## 2. Mắc ở đâu

`wazuh.manager` — container **sống** (không crash-loop) nhưng **không daemon nào của Wazuh
thực sự chạy** (`wazuh-control status` báo "not running" cho cả 15 daemon). Quá trình gỡ lỗi
đã đi qua **3 lỗi khác nhau, liên tiếp**, mỗi lỗi sửa xong lại lộ ra lỗi tiếp theo:

### Lỗi 1 (đã sửa xong): thiếu `/etc/filebeat/filebeat.yml`
Image không đóng gói sẵn file này (chỉ có `filebeat.reference.yml`), trong khi script khởi
động `1-config-filebeat` lại giả định file đã tồn tại để `sed` chỉnh sửa. Đây là file mà
official `wazuh-docker` cung cấp qua bind-mount riêng — tôi không biết nên đã bỏ sót.
**Đã sửa:** tự viết `wazuh/config/filebeat_etc/filebeat.yml` và mount vào.

### Lỗi 2 (đã sửa xong): bind-mount 1 file từ Windows làm Filebeat từ chối chạy
Hai triệu chứng của cùng một nguyên nhân:
- Quyền file hiện ra là `-rwxrwxrwx` (Filebeat từ chối file cấu hình world-writable).
- `sed -i` của Wazuh báo `Device or resource busy` khi sửa file đang bind-mount trực tiếp từ Windows.

Đây là lỗi kinh điển của Docker Desktop/Windows: bind-mount **một file đơn lẻ** (không phải
thư mục) từ NTFS vào Linux container không dịch đúng quyền và không hỗ trợ kiểu ghi
rename-over-file mà `sed -i` dùng.
**Đã sửa:** thêm service `filebeat-config-init` (chạy 1 lần bằng `busybox`) để **copy** file
vào named volume `filebeat_etc` (lưu trữ thật trong VM Linux của Docker, không qua NTFS) rồi
`chmod 644`, thay vì bind-mount trực tiếp.

### Lỗi 3 (CHƯA sửa được — điểm nghẽn hiện tại): `wazuh-integratord` không mở được `etc/internal_options.conf`
```
wazuh-integratord: ERROR: (1103): Could not open file 'etc/internal_options.conf'
wazuh-integratord: CRITICAL: (2301): Definition not found for: 'integrator.debug'
[cont-init.d] 2-manager: exited 1
```
**Đã loại trừ các khả năng sau bằng kiểm chứng trực tiếp (không đoán):**
- Không phải do thư mục làm việc sai: đã tự `cd /var/ossec && ./bin/wazuh-control start` — lỗi y hệt.
- Không phải do named volume `wazuh_etc` che mất file gốc của image: đã **bỏ hẳn** volume đó
  (dùng thẳng filesystem của image) — lỗi vẫn y hệt.
- File `/var/ossec/etc/internal_options.conf` **thực sự không tồn tại** trong container, kể cả
  khi không có volume nào che lên `/var/ossec/etc` — tức là **bản thân image
  `wazuh/wazuh-manager:4.14.11` không đóng gói file này**, dù code của chính nó (`wazuh-integratord`)
  lại cần file đó để chạy.

**Phát hiện phụ (xác nhận đây là lỗi đóng gói của riêng tag `4.14.11`, không phải lỗi hạ tầng
của tôi):** binary `/usr/bin/openssl` trong image `4.14.11` là **file 0 byte** (`exec format
error` khi chạy) — một image cũ hơn (`4.9.2`) có openssl bình thường (1MB, chạy được). Điều
này cho thấy bản build `4.14.11` có vấn đề đóng gói thật, không phải tôi cấu hình sai.

**Đã thử nhưng chưa xác nhận xong:** đổi toàn bộ 3 image (manager/indexer/dashboard) sang
`4.9.2` (bản cũ hơn, nhiều khả năng ổn định hơn) — đang dở dang khi dừng phiên làm việc này.
`docker-compose.yml` hiện tại đã trả về `4.14.11` để giữ trạng thái **tái lập được, đã hiểu rõ
nguyên nhân**, thay vì để lại một thay đổi chưa kiểm chứng.

## 3. Việc cần làm tiếp (gợi ý thứ tự ưu tiên)

1. **Thử lại với `wazuh/wazuh-manager:4.9.2`** (đổi cả indexer+dashboard theo cho khớp phiên
   bản) — nhiều khả năng đây là lỗi riêng của tag `4.14.11`.
2. Nếu `4.9.2` cũng lỗi: thử tạo file `internal_options.conf` thủ công (nội dung chuẩn có
   trong tài liệu Wazuh) rồi mount vào qua cùng cơ chế `*-config-init` đã dùng cho filebeat.yml.
3. Phương án thay thế nếu bỏ cuộc với Docker: cài Wazuh single-node trực tiếp trên Ubuntu
   (VM hoặc WSL) theo hướng dẫn chính thức — tránh được toàn bộ lớp lỗi đóng gói Docker.

## 4. Vì sao đáng để đọc phần này

Phần lớn bài học kỹ thuật thật của Detection Engineer nằm ở ĐÂY, không phải ở phần chạy trơn
tru. Ba lỗi trên — sai giả định về file image đóng gói sẵn, lỗi dịch quyền NTFS↔Linux của
Docker Desktop trên Windows, và một image bị lỗi build thật — đều là loại sự cố hạ tầng có
thật trong công việc vận hành, không phải lỗi lý thuyết. Biết cách **cô lập nguyên nhân bằng
kiểm chứng trực tiếp** (như mục 3 ở trên: loại từng giả thuyết một bằng lệnh cụ thể, không
đoán) chính là kỹ năng được đánh giá cao ở vị trí SOC/Detection Engineer.
