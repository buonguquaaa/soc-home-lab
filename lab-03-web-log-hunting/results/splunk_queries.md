# Truy vấn Splunk sinh tự động từ luật Sigma (sigma convert -t splunk --without-pipeline)

## web_log4shell.yml
```
"${jndi:" OR "%24%7Bjndi" OR "$%7Bjndi"
```

## web_path_traversal.yml
```
("cs-uri-query" IN ("*../*", "*..%2f*", "*%2e%2e%2f*")) ("cs-uri-query" IN ("*etc/passwd*", "*etc%2fpasswd*", "*etc/shadow*"))
```

## web_scanner_useragent.yml
```
"cs-user-agent" IN ("*Nikto*", "*sqlmap*", "*gobuster*", "*Fuzz Faster U Fool*", "*Nuclei*")
```

## web_sqli_union.yml
```
"cs-uri-query"="*union*" "cs-uri-query"="*select*"
```
