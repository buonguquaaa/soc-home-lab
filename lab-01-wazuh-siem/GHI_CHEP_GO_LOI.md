# Ghi chép gỡ lỗi khi dựng lab 01

Dựng Wazuh bằng Docker trên Windows mất nhiều thời gian hơn mình nghĩ. Dưới đây là các lỗi đã gặp,
theo đúng thứ tự xuất hiện, kèm cách tìm ra nguyên nhân. Giữ lại để lần sau (hoặc người khác) không
phải mò lại từ đầu.

## 1. Manager khởi động nhưng một nửa tiến trình không chạy

**Triệu chứng:** `wazuh-control status` cho thấy nhiều tiến trình `not running`, log lặp lại
`Could not open file 'etc/internal_options.conf'`.

**Tìm nguyên nhân:** lúc đầu mình nghĩ do volume Docker che mất thư mục `/var/ossec/etc`. Bỏ hết volume
rồi chạy lại vẫn lỗi y hệt, nên loại được khả năng đó. Chạy thử `openssl` bên trong container thì báo
`exec format error`; kiểm tra thì `/usr/bin/openssl` là file **0 byte**. So với image `4.9.2`: openssl
nặng khoảng 1 MB và file `internal_options.conf` được tạo đúng lúc khởi động.

**Kết luận:** image `wazuh/wazuh-manager:4.14.11` mình kéo về bị lỗi đóng gói.

**Sửa:** chuyển cả manager, indexer, dashboard, công cụ sinh chứng chỉ và agent về `4.9.2`. Agent và
manager nên cùng phiên bản.

## 2. Đường dẫn cấu hình của indexer khác giữa các phiên bản

**Triệu chứng:** sau khi đổi sang `4.9.2`, indexer không lên.

**Nguyên nhân:** bản `4.9.2` đọc cấu hình ở `/usr/share/wazuh-indexer/opensearch.yml` và chứng chỉ ở
`/usr/share/wazuh-indexer/certs/`, không có tiền tố `config/` như bản mới.

**Sửa:** sửa lại đường dẫn mount trong `docker-compose.yml` và `wazuh.indexer.yml`. Cụm OpenSearch lên
trạng thái **green**.

## 3. Mount một file từ Windows vào container bị sai quyền

**Triệu chứng:** Filebeat từ chối đọc file cấu hình, báo quyền quá rộng; lệnh `sed -i` trong script khởi
động báo `Device or resource busy`.

**Nguyên nhân:** khi mount một file đơn lẻ từ ổ NTFS, Docker Desktop cho nó quyền `-rwxrwxrwx`, và `sed -i`
không thay được file đang bị mount.

**Sửa:** không mount file đó nữa mà để image tự sinh. Nếu thật sự cần, chép file vào một named volume
bằng một container chạy một lần rồi `chmod 644`.

## 4. `/var/log/auth.log` rỗng trên web01

**Triệu chứng:** dò mật khẩu ầm ầm mà Wazuh không có cảnh báo SSH nào.

**Nguyên nhân:** script khởi động tạo `auth.log` bằng `touch` nên file thuộc `root`, còn `rsyslogd` trên
Ubuntu 24.04 chạy dưới user `syslog` nên không ghi được.

**Sửa:** `chown syslog:adm` và `chmod 640` cho `auth.log`, `syslog` trước khi chạy `rsyslogd`
(xem `victim/entrypoint.sh`).

## 5. Lỗi cú pháp trong luật tự viết

**Triệu chứng:** `wazuh-analysisd -t` báo `Syntax error on tag 'file' in rule 100131`.

**Nguyên nhân:** mình viết regex kiểu Perl (`\S+`) nhưng Wazuh mặc định dùng OS_Regex, không hiểu `\S`.

**Sửa:** thêm `type="pcre2"` vào thẻ `<field>` của luật 100130 và 100131.

## 6. Luật web shell không nổ dù file đã được tạo

**Triệu chứng:** đã sửa cú pháp, thả `health.php` vào web root nhưng luật 100131 vẫn im.

**Tìm nguyên nhân:** mình đọc thẳng `alerts.json` bằng Python để xem cảnh báo FIM thật sự mang rule ID
nào. Mình tưởng file mới sẽ là rule 554 ("file added"), nhưng thực tế trên bản này đa số sự kiện ra
rule **550** ("integrity checksum changed").

**Sửa:** đổi `<if_sid>554</if_sid>` thành `<if_sid>550,554</if_sid>`, giống luật cron 100130. Luật nổ
ngay, bắt được cả các file thử trước đó.

Bài học: đừng đoán rule ID gốc từ tài liệu, hãy xem cảnh báo thật đang mang ID gì.

## 7. File tạo lúc mới khởi động không bị phát hiện

**Triệu chứng:** chạy kịch bản tấn công ngay sau khi dựng lab, cron và web shell không sinh cảnh báo.

**Nguyên nhân:** không phải lỗi. Khi agent mới khởi động, FIM quét toàn bộ thư mục để lấy mốc. File tạo
trong lúc quét được tính vào mốc, không phải thay đổi.

**Cách làm đúng:** đợi khoảng 1 phút sau khi agent Active rồi mới tấn công.

## 8. Agent bị từ chối khi dựng lại container

**Triệu chứng:** sau khi `docker compose up --build` lại web01, manager báo `Duplicate agent name: web01`.

**Sửa:** bật `<force>` trong phần `<auth>` của `wazuh_manager.conf` để manager cho agent cùng tên đăng ký lại.

## Cách tự kiểm tra nhanh khi lab có vấn đề

```bash
docker compose ps                                                     # container nào đang chết
docker compose exec wazuh.manager /var/ossec/bin/wazuh-control status # tiến trình nào không chạy
docker compose exec wazuh.manager /var/ossec/bin/wazuh-analysisd -t   # luật có lỗi cú pháp không
docker compose exec wazuh.manager /var/ossec/bin/agent_control -l     # agent có Active không
docker compose exec wazuh.manager tail -50 /var/ossec/logs/ossec.log  # log lỗi của manager
docker compose exec victim tail -50 /var/ossec/logs/ossec.log         # log lỗi của agent
```
