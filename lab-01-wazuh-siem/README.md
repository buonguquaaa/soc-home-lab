# Lab 01 — Dựng SIEM Wazuh và theo dõi một chuỗi tấn công từ đầu đến cuối

## Lab này để làm gì

Việc hằng ngày của SOC Tier 1 là ngồi trước SIEM: đọc cảnh báo, lần ngược về log gốc, rồi quyết định
đây là tấn công thật hay báo nhầm. Mình muốn hiểu việc đó từ cả hai phía, nên trong lab này mình:

1. tự dựng một SIEM thật (Wazuh 4.9.2: manager, indexer, dashboard) bằng Docker;
2. dựng một máy chủ web `web01` có cài agent Wazuh để bị giám sát;
3. đóng vai kẻ tấn công từ máy `kali`: quét cổng, dò lỗi web, dò mật khẩu SSH, đăng nhập, leo quyền,
   cài cửa hậu;
4. xem Wazuh thấy được bước nào, bỏ sót bước nào, rồi **tự viết 5 luật** để bắt những bước quan trọng
   mà bộ luật mặc định không nói rõ;
5. xuất bằng chứng (cảnh báo, log, PCAP) để viết báo cáo sự cố.

Toàn bộ chạy trong mạng Docker nội bộ trên máy mình, kẻ tấn công chỉ nhắm vào `web01`.

## Mô hình

```
                  mạng Docker nội bộ của lab
 ┌─────────────┐   SSH, HTTP   ┌──────────────────────────┐
 │ kali         │ ────────────▶ │ web01 (victim)            │
 │ nmap, hydra, │               │ Ubuntu 24.04              │
 │ sshpass,curl │               │ sshd, nginx, rsyslog      │
 └─────────────┘               │ wazuh-agent 4.9.2         │
                               └─────────────┬────────────┘
                                             │ log + sự kiện FIM (cổng 1514)
                               ┌─────────────▼────────────┐
                               │ wazuh.manager             │ giải mã log, chạy luật, sinh cảnh báo
                               └─────────────┬────────────┘
                                             │ Filebeat qua TLS
                               ┌─────────────▼────────────┐
                               │ wazuh.indexer (OpenSearch)│ lưu và tìm kiếm cảnh báo
                               └─────────────┬────────────┘
                               ┌─────────────▼────────────┐
                               │ wazuh.dashboard           │ https://localhost:8443
                               └──────────────────────────┘
```

Agent trên `web01` đọc 4 nguồn log và theo dõi thay đổi file:

| Nguồn | Ghi lại gì | Dùng để phát hiện |
|---|---|---|
| `/var/log/auth.log` | SSH, sudo, `useradd`, `usermod` | dò mật khẩu, đăng nhập, leo quyền, tạo tài khoản |
| `/var/log/syslog` | log hệ thống chung | — |
| `/var/log/nginx/access.log` | từng request web | SQLi, XSS, path traversal, Log4Shell, công cụ quét |
| `/var/log/nginx/error.log` | lỗi của nginx | — |
| FIM thời gian thực | file bị tạo/sửa/xoá trong `/etc/cron.d`, `/var/www/html`, `/root/.ssh`, `/home` | cron độc hại, web shell, khoá SSH lạ |

## Trong thư mục có gì

| Đường dẫn | Là gì |
|---|---|
| `docker-compose.yml` | 5 container: `wazuh.manager`, `wazuh.indexer`, `wazuh.dashboard`, `victim` (web01), `attacker` (kali) |
| `victim/` | Dockerfile và script khởi động của web01. Có sẵn tài khoản yếu `deploy` để bị dò mật khẩu |
| `attacker/` | Dockerfile máy tấn công (Ubuntu + nmap, hydra, sshpass, curl) |
| `scenarios/attack_chain.sh` | kịch bản tấn công, chia 4 giai đoạn `recon`, `web`, `brute`, `post` |
| `scenarios/wordlists/` | danh sách user và mật khẩu cho hydra |
| `rules/local_rules.xml` | **5 luật mình tự viết** (ID 100100–100140), có gắn MITRE ATT&CK |
| `wazuh/config/` | cấu hình manager, indexer, dashboard; `certs.yml` để sinh chứng chỉ |
| `wazuh/generate-indexer-certs.yml` | container sinh chứng chỉ TLS cho các thành phần Wazuh |
| `scripts/run_lab.sh` | chạy trọn lab: bắt gói, tấn công, chờ, xuất bằng chứng |
| `scripts/analyze_alerts.py` | tổng hợp cảnh báo theo luật, mức độ, MITRE |
| `scripts/active_response.sh` | bật/tắt tự động chặn IP dò mật khẩu |
| `evidence/` | bằng chứng của lần chạy đã lưu (xem bên dưới) |
| `GHI_CHEP_GO_LOI.md` | các lỗi mình gặp khi dựng lab và cách sửa |

## Cần chuẩn bị

- Docker Desktop (trên Windows chạy bằng WSL2), máy còn trống khoảng **6 GB RAM**.
- Git Bash nếu dùng Windows, vì các script viết cho bash.
- Python 3 để chạy script tổng hợp.
- Lần đầu mất khoảng 20 phút: tải image khoảng 3 GB, riêng bước dò mật khẩu chạy chừng 2 đến 6 phút tuỳ máy.

Mọi lệnh dưới đây chạy trong thư mục `lab-01-wazuh-siem`.

## Các bước làm

### Bước 1. Sinh chứng chỉ TLS

Manager, indexer và dashboard nói chuyện với nhau qua TLS. Chứng chỉ là bí mật nên không đưa lên
GitHub (đã chặn trong `.gitignore`), mỗi người tự sinh một bộ:

```bash
docker compose -f wazuh/generate-indexer-certs.yml run --rm generator
```

Kết quả: thư mục `wazuh/config/wazuh_indexer_ssl_certs/` có các file `.pem` (root CA, admin, indexer,
manager, dashboard).

### Bước 2. Dựng lab

```bash
docker compose up -d --build
```

Đợi 1–2 phút rồi kiểm tra agent đã kết nối:

```bash
docker compose exec wazuh.manager /var/ossec/bin/agent_control -l
```

Phải thấy dòng `Name: web01, ... Active`. Nếu chưa thấy, đợi thêm rồi chạy lại.

### Bước 3. Mở dashboard

Vào `https://localhost:8443`, đăng nhập `admin` / `SecretPassword` (mật khẩu mặc định của bản demo
Wazuh, chỉ dùng trong lab). Trình duyệt sẽ cảnh báo chứng chỉ tự ký, chọn tiếp tục.

Cảnh báo nằm ở mục **Threat Hunting** (hoặc **Discover**, chỉ mục `wazuh-alerts-*`). Lọc nhanh:

- `agent.name: web01` — mọi cảnh báo của máy nạn nhân;
- `rule.id: 1001*` — chỉ các luật mình tự viết;
- `rule.level >= 10` — các cảnh báo nặng cần xem trước.

### Bước 4. Tấn công từng giai đoạn

**Đợi khoảng 1 phút sau khi agent Active.** Lúc mới khởi động, FIM quét toàn bộ thư mục để lấy mốc;
file tạo ra trong lúc quét sẽ bị tính vào mốc và không sinh cảnh báo (mình đã dính lỗi này, xem
`GHI_CHEP_GO_LOI.md`).

**Lần dựng đầu phải đợi lâu hơn.** Agent nhận cấu hình từ manager rồi tự khởi động lại, trong lúc đó
không đọc log (có lần hơn 4 phút) nên tấn công sớm sẽ mất cảnh báo. Chạy lệnh dưới, thấy **hai** dòng
`Started` rồi hãy tấn công:

```bash
docker compose exec victim grep "logcollector: INFO: Started" /var/ossec/logs/ossec.log
```

Chạy lần lượt, sau mỗi giai đoạn vào dashboard xem có cảnh báo gì:

```bash
docker compose exec attacker bash /scenarios/attack_chain.sh recon
docker compose exec attacker bash /scenarios/attack_chain.sh web
docker compose exec attacker bash /scenarios/attack_chain.sh brute
docker compose exec attacker bash /scenarios/attack_chain.sh post
```

| Giai đoạn | Kẻ tấn công làm gì | MITRE | Log sinh ra | Luật nổ (ví dụ) |
|---|---|---|---|---|
| `recon` | `nmap -sS -sV` 1000 cổng đầu của web01 | T1046 | gần như không có trên máy chủ | không có |
| `web` | gọi 20 đường dẫn nhạy cảm với User-Agent Nikto, rồi gửi SQLi, XSS, path traversal, Log4Shell | T1595, T1190 | nginx `access.log` | 31101, 31103, 31105, 31151, **100140** |
| `brute` | hydra đợt 1 với danh sách user phổ biến (sai hết), đợt 2 đoán đúng mật khẩu của `deploy`, rồi SSH vào | T1110.001, T1078 | `auth.log` | 5710, 5760, 5763, **100100** |
| `post` | dùng sudo đọc `/etc/shadow`, tạo user `support_svc`, thêm vào nhóm sudo, ghi cron tải script về chạy, thả web shell `health.php` | T1548.003, T1136.001, T1098, T1053.003, T1505.003 | `auth.log`, FIM | 5402, 5902, 40501, **100120**, **100130**, **100131** |

Giai đoạn `recon` gần như vô hình với Wazuh: nmap chỉ mở rồi đóng kết nối, máy chủ không ghi log gì.
Muốn thấy quét cổng phải nhìn ở tầng mạng, đó là việc của [lab 02](../lab-02-suricata-pcap/).

### Bước 5. Chạy trọn bộ và xuất bằng chứng

Thay vì chạy tay từng bước, script này làm hết:

```bash
bash scripts/run_lab.sh
```

Nó lần lượt: bật `tcpdump` trên web01, chạy cả 4 giai đoạn, đợi 90 giây cho Wazuh xử lý xong, rồi xuất:

| File trong `evidence/` | Nội dung |
|---|---|
| `alerts_full.json` | toàn bộ cảnh báo Wazuh (mỗi dòng một JSON) |
| `alerts_summary.md` | bảng tổng hợp: luật nào, mức nào, bao nhiêu lần, kỹ thuật MITRE |
| `alerts_sample.json` | vài cảnh báo mẫu để đọc nhanh |
| `auth.log`, `access.log` | log gốc trên web01 |
| `pcap/attack.pcap` | gói tin bắt được (dùng lại ở lab 02) |
| `attack_timeline.txt` | mốc thời gian từng giai đoạn tấn công |

### Bước 6. Thử tự động chặn IP (Active Response)

```bash
bash scripts/active_response.sh on
docker compose exec attacker bash /scenarios/attack_chain.sh brute
docker compose exec victim iptables -L -n
bash scripts/active_response.sh off
```

Khi luật dò mật khẩu 5712 hoặc 5763 nổ, Wazuh ra lệnh cho agent chạy `firewall-drop` chặn IP nguồn
trong 10 phút. Rủi ro: nếu luật báo nhầm, chính người dùng thật bị chặn; nếu kẻ tấn công giả mạo IP,
có thể lợi dụng để chặn người khác. Đã thử trên Wazuh 4.9.2 ngày 25/12/2026: luật 5763 nổ và IP tấn công
bị `iptables` chặn sau khoảng 11 giây, manager ghi thêm cảnh báo 651.

### Bước 7. Dọn dẹp

```bash
docker compose down -v
```

`-v` xoá luôn dữ liệu của Wazuh. Bỏ `-v` nếu muốn giữ cảnh báo cho lần sau.

## 5 luật tự viết (`rules/local_rules.xml`)

Bộ luật mặc định của Wazuh đã bắt được nhiều thứ, nhưng ở những bước quan trọng nhất nó chỉ nói
chung chung. Ví dụ nó báo "dò mật khẩu" rất nhiều lần, nhưng không nói rõ **kẻ tấn công đã vào được
chưa**. Mỗi luật dưới đây trả lời một câu hỏi mà analyst cần biết ngay.

| ID | Mức | Câu hỏi nó trả lời | Cách hoạt động | MITRE |
|---|---|---|---|---|
| 100100 | 13 | IP vừa dò mật khẩu có đăng nhập được không? | nổ khi có SSH đăng nhập thành công (5715) mà trong 5 phút trước cùng IP đó đã đăng nhập sai (5760) | T1110.001, T1078 |
| 100120 | 12 | Có ai vừa được thêm quyền quản trị không? | log của `usermod`/`gpasswd` có chữ "to group 'sudo'" | T1098, T1136.001 |
| 100130 | 12 | Có ai vừa cài cron để duy trì truy cập không? | sự kiện FIM (550 sửa, 554 thêm) trên file nằm trong `/etc/cron*` | T1053.003 |
| 100131 | 13 | Có file script lạ trong thư mục web không? | sự kiện FIM trên file `.php`, `.jsp`, `.aspx`, `.phtml` trong `/var/www/` | T1505.003 |
| 100140 | 12 | Có ai thử Log4Shell không? | request web (31100) chứa `${jndi:` hoặc dạng mã hoá URL | T1190 |

Kiểm tra cú pháp luật trước khi khởi động lại manager:

```bash
docker compose exec wazuh.manager /var/ossec/bin/wazuh-analysisd -t
```

Thử luật với một dòng log tự gõ:

```bash
docker compose exec wazuh.manager /var/ossec/bin/wazuh-logtest
```

## Kết quả

Bộ bằng chứng trong `evidence/` (một lần chạy đầy đủ, có cả các lần thử trước đó dồn vào) có
**548 cảnh báo** từ **32 luật khác nhau**, gắn với **21 kỹ thuật MITRE**. Cả 5 luật tự viết đều nổ.

Lần chạy lại gần nhất trên một bản clone mới, làm đúng theo các bước ở trên:

| Luật | Số lần nổ |
|---|---|
| 100100 (đăng nhập sau khi dò mật khẩu) | 7 |
| 100120 (thêm vào nhóm sudo) | 2 |
| 100130 (cron) | 1 |
| 100131 (web shell) | 1 |
| 100140 (Log4Shell) | 1 |

Luật 100100 nổ 7 lần vì có 7 phiên SSH đăng nhập đúng trong 300 giây sau đợt dò: 1 phiên của hydra khi
đoán trúng, 1 phiên đăng nhập kiểm tra, và 5 phiên của 5 lệnh hậu xâm nhập (script mở mỗi lệnh một
phiên). Đối chiếu được bằng cổng nguồn giữa `auth.log` và `alerts_full.json`.

## Đọc chuỗi cảnh báo như một analyst

Nếu chỉ nhìn từng cảnh báo riêng lẻ thì rất dễ bỏ qua. Ghép theo thời gian và cùng IP `172.22.0.2`,
câu chuyện hiện ra:

1. Hàng loạt lỗi 404 và User-Agent Nikto (31101, 31151): ai đó đang quét web.
2. SQLi, XSS, Log4Shell (31103, 31105, 100140): đang thử khai thác, nhưng đều trả 404 hoặc trang tĩnh.
3. Hàng trăm lần SSH sai, nhiều user không tồn tại (5710, 5760, 5763): dò mật khẩu.
4. **100100**: cùng IP đó đăng nhập thành công vào `deploy`. Từ đây là sự cố thật, không còn là "thử".
5. Sudo lên root, tạo `support_svc`, thêm vào sudo (5402, 5902, 100120, và luật tương quan 40501 mức 15).
6. Cron mới và web shell (100130, 100131): kẻ tấn công cài đường quay lại.

Việc cần làm ngay: cô lập web01, khoá `deploy` và `support_svc`, xoá cron và `health.php`, đổi mật khẩu,
tìm xem cron đã tải gì từ `kali:8000`, rồi mới tính chuyện dựng lại máy.

## Hạn chế

- Không có người dùng bình thường trong lab, nên chưa đo được tỉ lệ báo nhầm.
- Luật 100100 có thể báo nhầm khi người thật gõ sai mật khẩu một lần rồi gõ đúng. Nên yêu cầu thêm số
  lần sai tối thiểu trước khi dùng thật.
- Agent chỉ đọc log trên máy chủ. Quét cổng và các tấn công không để lại log cần IDS mạng (lab 02).
- Mật khẩu trong lab (`SecretPassword`, `Summer2024!`) cố tình để yếu và công khai, chỉ dùng trong lab.
