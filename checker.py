import re
from datetime import datetime
import argparse
import json

LOG_PATTERN = r'^(\S+)\s+-\s+-\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)\s+HTTP/[0-9.]+"\s+(\d{3})\s+\d+\s+"[^"]*"\s+"([^"]*)"'

RULES = {
    "SQL-Injection": [
        "union", "select", "1=1", "waitfor delay",
        "benchmark(", "sleep(", "information_schema"
    ],
    "XSS-Injection": [
        "<script>", "javascript:", "onerror=",
        "onload=", "alert(", "document.cookie"
    ],
    "Path-Scanner": [
        "/etc/passwd", "..", ".env", ".git/config",
        "wp-admin", "phpmyadmin", "config.php", "backup.zip", "phpinfo.php"
    ],
    "Scanner-Toolkit": [
        "nikto", "nmap", "wpscan", "dirbuster",
        "gobuster", "nuclei", "python-requests", "curl", "go-http-client"
    ]
}


class log_entry:
    def __init__(self, ip, timestamp, method, url, status, user_agent):
        self.ip = ip
        self.timestamp = timestamp
        self.method = method
        self.url = url
        self.status = int(status)
        self.user_agent = user_agent

    def threat_detect(self):
        if self.status == 401 and "/login" in self.url:
            return "Bruteforce"
        target = f"{self.url} {self.user_agent}".lower()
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
        self.entries = []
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
                        self.entries.append(entry)
                        threat = entry.threat_detect(self.filter)
                    elif self.const == "ip":
                        entry = log_ip(*match.groups())
                        self.entries.append(entry)
                        threat = entry.threat_detect(self.filter)
                    else:
                        entry = log_entry(*match.groups())
                        self.entries.append(entry)
                        threat = entry.threat_detect()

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
