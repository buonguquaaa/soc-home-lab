# SOC Home Lab — 4 bài lab thực hành cho vị trí SOC Analyst / Detection Engineer

Bốn bài thực hành mình tự làm để học quy trình giám sát an ninh: thu log, phát hiện bằng luật và
tương quan, điều tra và viết báo cáo. Mỗi lab tự dựng lại được bằng Docker, dùng traffic tấn công
thật trong mạng nội bộ (không phải log chép sẵn), và có README riêng giải thích để làm gì, có gì,
làm từng bước ra sao.

Bốn lab nối thành một mạch: cùng một chuỗi tấn công được nhìn từ ba góc khác nhau.

| Lab | Chủ đề | Nhìn từ góc nào | Công cụ |
|---|---|---|---|
| [01 — SIEM Wazuh](lab-01-wazuh-siem/) | dựng SIEM, theo dõi chuỗi tấn công nhiều bước, tự viết 5 luật, Active Response | log trên máy chủ | Wazuh 4.9.2, Docker |
| [02 — Suricata & PCAP](lab-02-suricata-pcap/) | viết 8 luật IDS, phân tích gói tin của chính chuỗi tấn công đó | gói tin trên mạng | Suricata 7 |
| [03 — Săn log & Sigma](lab-03-web-log-hunting/) | săn tấn công trong access.log, viết luật Sigma | log web | Python, Sigma |
| [04 — Phân tích CVE thật (N-day)](lab-04-cve-nday/) | dựng lại 3 CVE, khai thác thật, viết và kiểm chứng ngược rule | khai thác + rule | Docker, Suricata, Sigma |

Lab 02 và 03 dùng lại chính PCAP và access.log mà lab 01 bắt được, nên bạn sẽ thấy một hành vi (ví
dụ quét cổng) hiện ra khác nhau ở mỗi tầng — và vì sao SOC cần nhiều tầng giám sát cùng lúc.

Bài liên quan ngoài repo này: [cve-detection-lab](https://github.com/buonguquaaa/cve-detection-lab)
— viết luật phát hiện CVE theo kiểu "luật là code", kiểm thử tự động bằng CI.

## Bắt đầu nhanh

Mỗi thư mục lab có README và script riêng — đọc README của lab trước khi chạy. Yêu cầu chung: Docker
Desktop, Git Bash (Windows) hoặc bash (Linux/macOS), Python 3.

Ví dụ, chạy lab phân tích CVE Apache:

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
