import re
import time
import requests
import csv
import os
from collections import defaultdict

LOG_FILE = "/var/log/auth.log"
REPORT_FILE = "security_alerts.csv"

# ضع رابط الـ Webhook الخاص بك هنا
DISCORD_WEBHOOK_URL = "YOUR_DISCORD_WEBHOOK_URL_HERE"
# أنماط دقيقة للغاية ومجربة أمنياً
BRUTE_FORCE_PATTERN = r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d\.]+)"

ANY_SSH_CONNECTION = r"sshd.*(?:Accepted|Failed|Connection|Closed|Disconnect).*(?:from|by)\s+(?P<ip>[\d\.]+)"

failed_attempts = defaultdict(int)
connection_attempts = defaultdict(int)

BRUTE_FORCE_THRESHOLD = 3
PORT_SCAN_THRESHOLD = 5

def log_to_csv(ip, attack_type, user="N/A"):
    file_exists = os.path.isfile(REPORT_FILE)
    try:
        with open(REPORT_FILE, mode="a", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            if not file_exists:
                writer.writerow(["Timestamp", "Attacker IP", "Attack Type", "Target User", "Action Taken"])
            timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
            writer.writerow([timestamp, ip, attack_type, user, "Blocked via iptables"])
        print(f"[+] Event logged successfully to {REPORT_FILE}")
    except Exception as e:
        print(f"[-] CSV Error: {e}")

def block_attacker_ip(ip):
    try:
        # حظر الـ IP في جدار الحماية
        os.system(f"sudo iptables -A INPUT -s {ip} -j DROP")
        print(f"\033[91m[+] IP {ip} blocked successfully via iptables!\033[0m")
    except Exception as e:
        print(f"[-] Firewall Error: {e}")

def send_discord_alert(ip, attack_type, severity, user="N/A"):
    if not DISCORD_WEBHOOK_URL or "http" not in DISCORD_WEBHOOK_URL:
        print("[-] Discord URL missing or invalid.")
        return
    payload = {
        "embeds": [{
            "title": f"🚨 [SOC ALERT] {attack_type} Detected & Blocked!",
            "color": 15158332,
            "fields": [
                {"name": "Attacker IP", "value": f"`{ip}`", "inline": True},
                {"name": "Target Account", "value": f"`{user}`", "inline": True},
                {"name": "Severity", "value": severity, "inline": True},
                {"name": "Action Taken", "value": "IP Blocked via Firewall", "inline": False}
            ],
            "footer": {"text": "NetShield-IPS Advanced Security"}
        }]
    }
    try:
        response = requests.post(DISCORD_WEBHOOK_URL, json=payload)
        if response.status_code == 204:
            print("[+] Alert sent to Discord successfully.")
    except Exception as e:
        print(f"[-] Failed to send Discord alert: {e}")

def start_monitoring():
    print("\n\033[92m[+] NetShield-IPS Protection Service: ACTIVE\033[0m")
    print("[+] Monitoring Attacks: [1] SSH Brute Force  [2] Port Scanning")
    print("[+] To stop monitoring and return to menu, press: Ctrl + C")
    print("-" * 65)

    try:
        with open(LOG_FILE, "r") as f:
            # الانتقال لآخر الملف لقراءة السجلات الجديدة فقط
            f.seek(0, 2)  
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.1)
                    continue
                
                # طباعة السجلات الحية للتأكد من العمل (Debugging)
                if "sshd" in line:
                    print(f"[*] SSH Event: {line.strip()}")

                # 1. كشف الـ Brute Force (له الأولوية القصوى)
                brute_match = re.search(BRUTE_FORCE_PATTERN, line)
                if brute_match:
                    data = brute_match.groupdict()
                    attacker_ip = data['ip']
                    failed_attempts[attacker_ip] += 1
                    print(f"[*] Brute Force Attempt: {failed_attempts[attacker_ip]}/{BRUTE_FORCE_THRESHOLD} from {attacker_ip}")
                    
                    if failed_attempts[attacker_ip] >= BRUTE_FORCE_THRESHOLD:
                        print("\033[91m[!] ALERT: Brute Force detected!\033[0m")
                        send_discord_alert(attacker_ip, "Brute Force Attack", "Critical", data['user'])
                        block_attacker_ip(attacker_ip)
                        log_to_csv(attacker_ip, "SSH Brute Force", data['user'])
                        print("-" * 65)
                        failed_attempts[attacker_ip] = 0
                        connection_attempts[attacker_ip] = 0 # تصفير العداد الآخر لنفس الـ IP

                # 2. كشف الـ Port Scan (إذا لم ينطبق شرط الـ Brute Force)
                elif re.search(ANY_SSH_CONNECTION, line):
                    scan_match = re.search(ANY_SSH_CONNECTION, line)
                    if scan_match:
                        attacker_ip = scan_match.group("ip")
                        connection_attempts[attacker_ip] += 1
                        print(f"[*] Connection count: {connection_attempts[attacker_ip]}/{PORT_SCAN_THRESHOLD} from {attacker_ip}")
                        
                        if connection_attempts[attacker_ip] >= PORT_SCAN_THRESHOLD:
                            print("\033[91m[!] ALERT: Port Scanning detected!\033[0m")
                            send_discord_alert(attacker_ip, "Port Scanning Attack", "High")
                            block_attacker_ip(attacker_ip)
                            log_to_csv(attacker_ip, "Port Scan Detection")
                            print("-" * 65)
                            connection_attempts[attacker_ip] = 0
                            failed_attempts[attacker_ip] = 0


    except KeyboardInterrupt:
        print("\n\033[93m[-] Monitoring stopped. Returning to main menu...\033[0m")
    except PermissionError:
        print("[-] Error: Please run the tool with sudo privileges.")
    except FileNotFoundError:
        print(f"[-] Error: Log file {LOG_FILE} not found.")
    except Exception as e:
        print(f"[-] Unexpected error: {e}")

def show_blocked_ips():
    print("\n=== Current Firewall Blocked IPs (iptables) ===")
    os.system("sudo iptables -L INPUT -v -n")
    print("================================================")

def flush_firewall():
    print("\n[*] Resetting iptables firewall rules...")
    os.system("sudo iptables -F")
    print("\033[92m[+] All blocked IPs have been unblocked successfully.\033[0m")

def view_report():
    if os.path.exists(REPORT_FILE):
        print(f"\n=== Security Report Summary ({REPORT_FILE}) ===")
        print("-" * 75)
        try:
            with open(REPORT_FILE, "r") as f:
                print(f.read())
        except Exception as e:
            print(f"[-] Failed to read report: {e}")
        print("-" * 75)
    else:
        print("\n[-] No security events logged yet.")

def main_menu():
    while True:
        print("\n" + "="*55)
        print("           NETSHIELD-IPS: CORE DEFENSE TOOL        ")
        print("="*55)
        print(" [1] Start Real-Time Monitoring & Protection")
        print(" [2] View Blocked IPs (Firewall Status)")
        print(" [3] Reset Firewall Rules (Unblock All)")
        print(" [4] View Security CSV Report")
        print(" [5] Exit Tool")
        print("="*55)
        
        try:
            choice = input("Select an option (1-5): ").strip()
            if choice == "1":
                start_monitoring()
            elif choice == "2":
                show_blocked_ips()
            elif choice == "3":
                flush_firewall()
            elif choice == "4":
                view_report()
            elif choice == "5":
                print("\nExiting NetShield-IPS. Stay safe!")
                break
            else:
                print("[-] Invalid choice. Please enter a number between 1 and 5.")
        except KeyboardInterrupt:
            print("\n\nExiting NetShield-IPS. Stay safe!")
            break

if __name__ == "__main__":
    main_menu()
