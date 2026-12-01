import re
from datetime import datetime
import argparse
import json
from urllib.parse import unquote
LOG_PATTERN = r'^(\S+)\s+-\s+-\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)\s+HTTP/[0-9.]+"\s+(\d{3})\s+\d+\s+"[^"]*"\s+"([^"]*)"'
#FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY 
RULES = {
    "SQL-Injection": [
        "union select", "union all select", "select ", "insert into", "drop table",
        "1=1", "1=2", "' or '1'='1", "\" or \"1\"=\"1", " or 1=1", " and 1=1",
        "waitfor delay", "benchmark(", "sleep(", "pg_sleep(",
        "information_schema", "sys.objects", "load_file(", "into outfile",
        "group_concat(", "extractvalue(", "updatexml(", "xp_cmdshell"
    ],
    "XSS-Injection": [
        "<script", "</script>", "javascript:", "vbscript:",
        "onerror=", "onload=", "onmouseover=", "onfocus=", "onclick=",
        "alert(", "prompt(", "confirm(", "document.cookie",
        "document.location", "window.location", "<img src=x", "<svg/onload",
        "eval(", "fromcharcode"
    ],
    "Command-Injection": [
        "; ls", "; cat", "; id", "; whoami", "; pwd", "; uname",
        "| ls", "| cat", "| id", "| whoami", "&& id", "&& whoami",
        "`id`", "`whoami`", "$(id)", "$(whoami)", "/bin/sh", "/bin/bash",
        "cmd.exe", "powershell", "wget http", "curl http", "nc -e", "ncat "
    ],
    "Path-Traversal-LFI": [
        "../", "..\\", "%2e%2e/", "%2e%2e\\", "....//",
        "/etc/passwd", "/etc/shadow", "/etc/hosts", "/proc/self/environ",
        "c:\\windows\\win.ini", "boot.ini", "php://filter", "php://input",
        "file://", "expect://", "zip://"
    ],
    "Sensitive-Files-Scanner": [
        ".env", ".git/config", ".git/head", ".svn/entries", ".htaccess", ".htpasswd",
        "wp-admin", "wp-login.php", "wp-config.php", "xmlrpc.php",
        "phpmyadmin", "pma/", "adminer.php", "config.php", "configuration.php",
        "backup.zip", "backup.sql", "dump.sql", "db.sql", "database.sql",
        "phpinfo.php", "info.php", "test.php", "shell.php", "c99.php", "r57.php",
        "actuator/env", "actuator/heapdump", "server-status", "swagger-ui"
    ],
    "SSRF-RFI": [
        "169.254.169.254", "metadata.google.internal", "127.0.0.1", "localhost:",
        "http://0.0.0.0", "[::1]", "file:///", "gopher://", "dict://", "ldap://"
    ],
    "SSTI-Log4j": [
        "${jndi:", "${lower:", "${upper:", "${env:",
        "{{7*7}}", "{{7*'7'}}", "${7*7}", "<%= 7*7 %>", "#{7*7}",
        "__class__", "__mro__", "__subclasses__", "__globals__"
    ],
    "Scanner-Toolkit": [
        "nikto", "nmap", "wpscan", "dirbuster", "gobuster", "feroxbuster", "ffuf",
        "nuclei", "sqlmap", "acunetix", "nessus", "openvas", "burpsuite", "zaproxy",
        "masscan", "hydra", "medusa", "whatweb", "joomscan",
        "python-requests", "python-urllib", "aiohttp", "curl/", "wget/",
        "go-http-client", "libwww-perl", "scrapy", "httpclient"
    ]
}
#FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY FSOCIETY 
class log_entry:
    def __init__(self, ip, timestamp, method, url, status, user_agent):
        self.ip = ip
        self.timestamp = timestamp
        self.method = method
        self.url = url
        self.status = int(status)
        self.user_agent = user_agent
    def testurl(self, count=10):
        url = self.url
        for _ in range(count):
            decoder = unquote(url)
            if decoder == url:
                break
            url = decoder
        return url

    def threat_detect(self):
        dec_url = self.testurl(5)
        target = f"{dec_url} {self.user_agent}".lower()
        for threat, signatures in RULES.items():
            if any(sig in target for sig in signatures):
                return threat


class log_ip(log_entry):
    def __init__(self, ip, timestamp, method, url, status, user_agent):
        super().__init__(ip, timestamp, method, url, status, user_agent)

    def threat_detect(self, target_ip):
        threat = super().threat_detect()
        if target_ip == self.ip:
            return threat


class log_datafilter(log_entry):
    def __init__(self, ip, timestamp, method, url, status, user_agent):
        super().__init__(ip, timestamp, method, url, status, user_agent)

    def threat_detect(self, target_date):
        threat = super().threat_detect()
        obj_date = datetime.strptime(self.timestamp, "%d/%b/%Y:%H:%M:%S %z")
        if target_date == obj_date.strftime("%d.%m.%y"):
            return threat


class log_engine:
    def __init__(self, const=None, filter=None, log_path="access.log"):
        self.bf = {}
        self.log_path = log_path
        self.filter = filter
        self.const = const
        self.c_line = 0
        self.found_threats = []

    def run(self):
        with open(self.log_path, "r", encoding="utf-8") as log_file:
            for line in log_file:
                self.c_line += 1
                match = re.match(LOG_PATTERN, line)
                if match:
                    if self.const == "date":
                        entry = log_datafilter(*match.groups())
                        threat = entry.threat_detect(self.filter)
                    elif self.const == "ip":
                        entry = log_ip(*match.groups())
                        threat = entry.threat_detect(self.filter)
                    else:
                        entry = log_entry(*match.groups())
                        threat = entry.threat_detect()

                    if entry.status == 401 and "/login" in entry.url:
                        if self.const is None:
                            self.bf[entry.ip] = self.bf.get(entry.ip, 0) + 1
                        elif self.const == "ip" and entry.ip == self.filter:
                            self.bf[entry.ip] = self.bf.get(entry.ip, 0) + 1
                        elif self.const == "date":
                            obj_date = datetime.strptime(entry.timestamp, "%d/%b/%Y:%H:%M:%S %z")
                            if obj_date.strftime("%d.%m.%y") == self.filter:
                                self.bf[entry.ip] = self.bf.get(entry.ip, 0) + 1

                    if threat:
                        self.found_threats.append({
                            "ip": entry.ip,
                            "time": entry.timestamp,
                            "threat": threat,
                            "method": entry.method,
                            "url": entry.url,
                            "status": entry.status,
                            "user_agent": entry.user_agent
                        })
                        print(f"[!] THREAT DETECTED [{threat}] : {entry.ip} -> {entry.url} | TIME({entry.timestamp})")
        for ip, count in self.bf.items():
            if count >= 5:
                print(f"[!] BRUTEFORCE DETECTED: {ip} ({count} attempts)")
                self.found_threats.append({
                    "ip": ip,
                    "threat": "BruteForce",
                    "attempts": count
                })

    def save_json(self, output_path):
        report = {
            "total_lines": self.c_line,
            "total_threats": len(self.found_threats),
            "threats": self.found_threats
        }
        with open(output_path, "w", encoding="utf-8") as r:
            json.dump(report, r, indent=4, ensure_ascii=False)
        print(f"[+] Report successfully saved to: {output_path}")

        
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Log Threat Checker - Modular HTTP Log Security Analyzer by sendsw")
    parser.add_argument("file", help="Path to access.log file")
    parser.add_argument("--ip", help="Filter threats by IP address")
    parser.add_argument("--date", help="Filter threats by date (DD.MM.YY format, e.g. 26.11.26)")
    parser.add_argument("-o", "--output", help="Save structured report to JSON file (e.g. report.json)")

    args = parser.parse_args()
    if args.date:
        log = log_engine("date", args.date, args.file)
        log.run()
    elif args.ip:
        log = log_engine("ip", args.ip, args.file)
        log.run()
    else:
        log = log_engine(log_path=args.file)
        log.run()

    if args.output:
        log.save_json(args.output)

#Created with ❤️ by Sendsqwe , 1 hour repo
