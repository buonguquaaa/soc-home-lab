# Lab 02 — Tự viết luật Suricata và phân tích file PCAP

## Lab này để làm gì

Ở [lab 01](../lab-01-wazuh-siem/), Wazuh chỉ thấy những gì máy chủ ghi vào log. Bước quét cổng gần như
vô hình vì nmap không để lại dòng log nào. Muốn thấy phải nhìn thẳng vào gói tin trên mạng, đó là việc
của IDS mạng (NIDS) như Suricata.

Trong lab này mình:

1. lấy file PCAP bắt được trên web01 trong lúc chạy kịch bản tấn công của lab 01;
2. tự viết 8 luật Suricata cho các hành vi trong đó: quét cổng, dò mật khẩu SSH, công cụ quét web, SQLi,
   XSS, path traversal, Log4Shell, dò file nhạy cảm;
3. cho Suricata đọc lại PCAP với bộ luật đó (chế độ offline, không cần card mạng);
4. viết script tóm tắt `eve.json` để đọc kết quả nhanh như một analyst.

## Trong thư mục có gì

| Đường dẫn | Là gì |
|---|---|
| `pcap/attack.pcap` | gói tin bắt trên web01 khi chạy lab 01 (khoảng 550 KB, chỉ IP nội bộ Docker) |
| `rules/local.rules` | 8 luật mình tự viết, SID 1000001–1000008 |
| `scripts/run_suricata.sh` | chạy Suricata trong Docker lên file PCAP, rồi gọi script tóm tắt |
| `scripts/analyze_eve.py` | đọc `eve.json`, xuất bảng cảnh báo, số cổng bị chạm, User-Agent, request đáng ngờ |
| `results/summary.md` | kết quả tóm tắt của lần chạy đã lưu |
| `results/fast.log` | mỗi cảnh báo một dòng, định dạng gốc của Suricata |

`eve.json`, `stats.log`, `suricata.log` không đưa lên GitHub vì nặng và sinh lại được.

## Cần chuẩn bị

- Docker Desktop (dùng image `jasonish/suricata:7.0`, không cần cài Suricata vào máy).
- Python 3.
- Trên Windows chạy bằng Git Bash.

## Các bước làm

### Bước 1. Xem PCAP bằng Wireshark trước

Trước khi cho máy tự tìm, mình mở `pcap/attack.pcap` bằng Wireshark và lọc thử:

| Bộ lọc | Thấy gì |
|---|---|
| `tcp.flags.syn==1 && tcp.flags.ack==0` | hàng nghìn gói SYN tới đủ loại cổng: quét cổng |
| `http.request` | các request web, có cả `UNION SELECT`, `<script>`, `../../etc/passwd`, `${jndi:` |
| `http.user_agent contains "Nikto"` | request của công cụ quét |
| `tcp.port==22` | rất nhiều phiên SSH ngắn liên tiếp: dò mật khẩu |

Mục đích là biết trước "đáp án" để lát nữa kiểm tra luật có bắt đúng và đủ không.

### Bước 2. Đọc và hiểu từng luật

Ví dụ luật quét cổng:

```
alert tcp any any -> $HOME_NET any (msg:"LAB RECON Quet cong TCP SYN"; flow:stateless; flags:S,12;
  threshold:type both, track by_src, count 20, seconds 10; classtype:attempted-recon; sid:1000001; rev:1;)
```

- `flags:S,12`: chỉ gói có cờ SYN (bỏ qua 2 bit ECN).
- `threshold: type both, track by_src, count 20, seconds 10`: cùng một IP nguồn gửi đủ 20 gói SYN trong
  10 giây thì báo **một lần** cho mỗi khoảng 10 giây. Không có dòng này, quét 1000 cổng sẽ sinh 1000 cảnh
  báo.

| SID | Phát hiện | Dựa vào |
|---|---|---|
| 1000001 | quét cổng TCP SYN | 20 gói SYN trong 10 giây từ một nguồn |
| 1000002 | dò mật khẩu SSH | 5 kết nối mới tới cổng 22 trong 60 giây |
| 1000003 | công cụ quét Nikto | `http.user_agent` |
| 1000004 | SQL Injection `UNION SELECT` | `http.uri`, có `union` rồi tới `select` |
| 1000005 | XSS | `<script` trong `http.uri` |
| 1000006 | path traversal tới `/etc/passwd` | `http.uri.raw` (URI chưa giải mã) |
| 1000007 | Log4Shell | `${jndi:` trong `http.uri` |
| 1000008 | dò file `.env`, `.git`, `.htpasswd` | regex trên `http.uri` |

### Bước 3. Chạy Suricata

```bash
cd lab-02-suricata-pcap
bash scripts/run_suricata.sh
```

Script chạy `suricata -r pcap/attack.pcap -S rules/local.rules` trong container, ghi kết quả vào
`results/`, rồi gọi `analyze_eve.py` để tạo `results/summary.md`. Muốn chạy file khác:

```bash
bash scripts/run_suricata.sh <file.pcap> <thư_mục_kết_quả>
```

### Bước 4. Đọc kết quả

Mở `results/summary.md`. Lần chạy đã lưu có **31 cảnh báo**, đủ cả 8 luật:

| SID | Luật | Số lần |
|---|---|---|
| 1000001 | quét cổng TCP SYN | 2 |
| 1000002 | dò mật khẩu SSH | 1 |
| 1000003 | User-Agent Nikto | 20 |
| 1000004 | SQL Injection | 2 |
| 1000005 | XSS | 1 |
| 1000006 | path traversal | 1 |
| 1000007 | Log4Shell | 1 |
| 1000008 | dò file nhạy cảm | 3 |

Bảng "số cổng đích khác nhau" cho thấy `172.22.0.2` chạm **1000 cổng** của `172.22.0.5`, khớp với lệnh
`nmap -p 1-1000` trong kịch bản. Đây là thứ Wazuh ở lab 01 không thấy được.

Chạy lại có thể ra 31 đến 33 cảnh báo: Suricata chia gói cho nhiều luồng nên bộ đếm của hai luật có
`threshold` (1000001, 1000002) dao động nhẹ, sáu luật soi nội dung thì luôn ra 28. Thêm cờ
`--runmode single` vào lệnh Suricata thì lần nào cũng ra đúng 33.

### Bước 5. Tự viết thêm luật

Thêm một luật mới vào `rules/local.rules` (dùng SID từ 1000050 trở đi để không trùng), chạy lại bước 3
và xem nó có nổ không. Ví dụ bắt request tới trang đăng nhập WordPress (luật phải nằm trên **một dòng**;
tách làm hai dòng thì Suricata bỏ qua luật đó mà vẫn chạy tiếp, chỉ báo lỗi trong `suricata.log`):

```
alert http any any -> $HOME_NET any (msg:"LAB RECON Do trang dang nhap WordPress"; flow:established,to_server; http.uri; content:"/wp-login.php"; nocase; classtype:attempted-recon; sid:1000050; rev:1;)
```

## Một lỗi đã gặp

Ban đầu script đặt `HOME_NET=any` để luật áp dụng cho mọi IP, nhưng Suricata không chịu khởi động:

```
"EXTERNAL_NET" has the complete IP space negated with its value "!$HOME_NET"
```

Lý do: trong cấu hình mặc định, `EXTERNAL_NET` là `!$HOME_NET`. Khi `HOME_NET` là "mọi địa chỉ" thì
`EXTERNAL_NET` thành "không địa chỉ nào", một dải rỗng. Cách sửa là đặt luôn `EXTERNAL_NET=any`.

## Hạn chế

- PCAP gần như chỉ có traffic tấn công, nên chưa đo được luật có báo nhầm nhiều không.
- SSH được mã hoá: luật 1000002 chỉ đếm số kết nối, không biết mật khẩu đúng hay sai. Muốn biết kẻ tấn
  công đã vào được chưa phải xem `auth.log` (lab 01).
- Các luật web chỉ đọc được HTTP thường. Với HTTPS, Suricata không thấy URI nếu không giải mã TLS.
- Luật chỉ xét URI. Payload nằm trong header hay body (ví dụ Log4Shell qua `User-Agent`) cần luật khác,
  xem [lab 04](../lab-04-cve-nday/).
