# Tổng hợp cảnh báo Wazuh — agent web01

Tổng số cảnh báo (level ≥ 3): **548** · số rule khác nhau: **32**

| Rule | Level | Số lần | Lần đầu (UTC) | MITRE | Mô tả |
|---|---|---|---|---|---|
| 501 | 3 | 1 | 20:26:52 | — | New wazuh agent connected. |
| 510 | 7 | 8 | 20:29:05 | — | Host-based anomaly detection event (rootcheck). |
| 506 | 3 | 2 | 20:34:07 | T1562.001 | Wazuh agent stopped. |
| 503 | 3 | 3 | 20:37:27 | — | Wazuh agent started. |
| 31101 | 5 | 63 | 20:47:04 | — | Web server 400 error code. |
| 31516 | 6 | 3 | 20:47:09 | T1055 | Suspicious URL access. |
| 31151 | 10 | 3 | 20:47:09 | T1595.002 | Multiple web server 400 error codes from same source ip. |
| 31103 | 7 | 6 | 20:47:10 | T1190 | SQL injection attempt. |
| 31105 | 6 | 3 | 20:47:10 | T1059.007 | XSS (Cross Site Scripting) attempt. |
| 31104 | 6 | 3 | 20:47:10 | T1055, T1083, T1190 | Common web attack. |
| 100140 | 12 | 3 | 20:47:10 | T1190 | LAB: Log4Shell JNDI injection attempt from 172.22.0.2 |
| 554 | 5 | 7 | 20:50:12 | — | File added to the system. |
| 100130 | 12 | 2 | 20:50:21 | T1053.003 | LAB: cron job created or modified (/etc/cron.d/system-update) - possible persistence |
| 100131 | 13 | 2 | 20:50:21 | T1505.003 | LAB: new server-side script in web root (/var/www/html/health.php) - possible web shell |
| 5503 | 5 | 46 | 21:00:05 | T1110.001 | PAM: User login failed. |
| 5760 | 5 | 82 | 21:00:07 | T1110.001, T1021.004 | sshd: authentication failed. |
| 5763 | 10 | 3 | 21:00:09 | T1110 | sshd: brute force trying to get access to the system. Authentication failed. |
| 2502 | 10 | 44 | 21:00:17 | T1110 | syslog: User missed the password more than one time |
| 5710 | 5 | 208 | 21:00:17 | T1110.001, T1021.004 | sshd: Attempt to login using a non-existent user |
| 5551 | 10 | 6 | 21:00:17 | T1110 | PAM: Multiple failed logins in a small period of time. |
| 5712 | 10 | 3 | 21:00:21 | T1110 | sshd: brute force trying to get access to the system. Non existent user. |
| 553 | 7 | 5 | 21:05:02 | T1070.004, T1485 | File deleted. |
| 5903 | 3 | 1 | 21:05:03 | T1531 | Group (or user) deleted from the system. |
| 40111 | 10 | 1 | 21:07:27 | T1110 | Multiple authentication failures. |
| 5502 | 3 | 12 | 21:07:47 | — | PAM: Login session closed. |
| 100100 | 13 | 7 | 21:07:47 | T1110.001, T1078 | LAB: SSH login succeeded from 172.22.0.2 right after failed passwords - possible account compromise |
| 5501 | 3 | 12 | 21:07:47 | T1078 | PAM: Login session opened. |
| 5403 | 4 | 1 | 21:07:55 | T1548.003 | First time user executed sudo. |
| 5402 | 3 | 4 | 21:07:57 | T1548.003 | Successful sudo to ROOT executed. |
| 40501 | 15 | 1 | 21:07:57 | T1068, T1136, T1203 | Attacks followed by the addition of an user. |
| 5902 | 8 | 1 | 21:07:57 | T1136 | New user added to the system. |
| 100120 | 12 | 2 | 21:07:57 | T1098, T1136.001 | LAB: account added to the sudo group - possible backdoor admin |

## Kỹ thuật MITRE ATT&CK

| Kỹ thuật | Số cảnh báo |
|---|---|
| T1110.001 | 343 |
| T1021.004 | 290 |
| T1110 | 57 |
| T1078 | 19 |
| T1190 | 12 |
| T1055 | 6 |
| T1070.004 | 5 |
| T1485 | 5 |
| T1548.003 | 5 |
| T1595.002 | 3 |
| T1059.007 | 3 |
| T1083 | 3 |
| T1562.001 | 2 |
| T1053.003 | 2 |
| T1505.003 | 2 |
| T1136 | 2 |
| T1098 | 2 |
| T1136.001 | 2 |
| T1531 | 1 |
| T1068 | 1 |
| T1203 | 1 |
