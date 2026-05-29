import requests
import socket
import nmap
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

REPORTS_DIR = os.path.join(BASE_DIR, "reports")

if not os.path.exists(REPORTS_DIR):
    os.makedirs(REPORTS_DIR)
from bs4 import BeautifulSoup
from colorama import Fore, init
from urllib.parse import urljoin
from datetime import datetime

init(autoreset=True)

# -----------------------------
# Banner
# -----------------------------
print(Fore.CYAN + """
===================================
     CYBER SECURITY SCANNER
===================================
""")

# Create reports folder
if not os.path.exists("reports"):
    os.makedirs("reports")


# -----------------------------
# Website Information
# -----------------------------
def get_website_info(url):
    try:
        response = requests.get(url, timeout=5)

        print(Fore.GREEN + f"\n[+] Website Status: {response.status_code}")

        soup = BeautifulSoup(response.text, "html.parser")

        print(Fore.YELLOW + f"[+] Page Title: {soup.title.string if soup.title else 'No title'}")

        server = response.headers.get("Server", "Unknown")
        print(Fore.YELLOW + f"[+] Server: {server}")

        return response

    except Exception as e:
        print(Fore.RED + f"[-] Error accessing website: {e}")
        return None


# -----------------------------
# Security Headers Check
# -----------------------------
def check_security_headers(response):
    print(Fore.CYAN + "\n[+] Checking Security Headers...")

    headers = [
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "X-XSS-Protection"
    ]

    missing = []

    for header in headers:
        if header in response.headers:
            print(Fore.GREEN + f"[SECURE] {header}")
        else:
            print(Fore.RED + f"[MISSING] {header}")
            missing.append(header)

    return missing


# -----------------------------
# Open Port Scanner
# -----------------------------
def port_scan(target):
    print(Fore.CYAN + f"\n[+] Scanning Ports on {target}...\n")

    nm = nmap.PortScanner()

    try:
        nm.scan(target, '1-1024')

        open_ports = []

        for host in nm.all_hosts():
            for proto in nm[host].all_protocols():
                ports = nm[host][proto].keys()

                for port in ports:
                    state = nm[host][proto][port]['state']

                    if state == "open":
                        service = nm[host][proto][port]['name']

                        print(
                            Fore.GREEN +
                            f"Port {port} is OPEN | Service: {service}"
                        )

                        open_ports.append((port, service))

        return open_ports

    except Exception as e:
        print(Fore.RED + f"[-] Port Scan Error: {e}")
        return []


# -----------------------------
# Simple SQL Injection Test
# -----------------------------
def sql_injection_test(url):
    print(Fore.CYAN + "\n[+] Testing SQL Injection...")

    payloads = ["'", '"', "' OR '1'='1"]

    vulnerable = False

    for payload in payloads:
        test_url = url + payload

        try:
            response = requests.get(test_url)

            errors = [
                "sql syntax",
                "mysql_fetch",
                "ORA-01756",
                "SQL error"
            ]

            for error in errors:
                if error.lower() in response.text.lower():
                    vulnerable = True
                    print(Fore.RED + f"[VULNERABLE] SQL Injection possible with payload: {payload}")
                    return True

        except:
            pass

    if not vulnerable:
        print(Fore.GREEN + "[SAFE] No SQL Injection detected")

    return False


# -----------------------------
# Generate Report
# -----------------------------
def generate_report(url, missing_headers, open_ports, sql_result):
    now = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")

    filename = os.path.join(REPORTS_DIR, f"report_{now}.txt")

    with open(filename, "w") as report:
        report.write("CYBER SECURITY SCAN REPORT\n")
        report.write("=" * 40 + "\n\n")

        report.write(f"Target: {url}\n")
        report.write(f"Date: {now}\n\n")

        report.write("Missing Security Headers:\n")

        if missing_headers:
            for h in missing_headers:
                report.write(f"- {h}\n")
        else:
            report.write("None\n")

        report.write("\nOpen Ports:\n")

        if open_ports:
            for port, service in open_ports:
                report.write(f"- Port {port}: {service}\n")
        else:
            report.write("No open ports found\n")

        report.write("\nSQL Injection Test:\n")

        if sql_result:
            report.write("Potential SQL Injection vulnerability detected\n")
        else:
            report.write("No SQL Injection vulnerability found\n")

    print(Fore.GREEN + f"\n[+] Report saved: {filename}")


# -----------------------------
# Main Function
# -----------------------------
def main():
    url = input("Enter Website URL (https://example.com): ")

    if not url.startswith("http"):
        url = "https://" + url

    response = get_website_info(url)

    if response:
        missing_headers = check_security_headers(response)

        domain = url.replace("https://", "").replace("http://", "").split("/")[0]

        open_ports = port_scan(domain)

        sql_result = sql_injection_test(url)

        generate_report(url, missing_headers, open_ports, sql_result)


if __name__ == "__main__":
    main()