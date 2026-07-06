# NetShield-IPS: Automated Linux Intrusion Prevention System

NetShield-IPS is a lightweight, host-based Intrusion Prevention System (H-IPS) designed to protect Linux servers from remote cyber threats. By continuously analyzing authentication logs, it detects and mitigates attacks in real time at the kernel level.

## 🚀 Key Features
* **Real-Time Log Parsing:** Monitors `/var/log/auth.log` actively for instant anomaly detection.
* **Dual Threat Detection:** Custom regular expressions designed to catch SSH Brute Force and Port Scanning attempts.
* **Automated Firewall Mitigation:** Instantly drops malicious traffic using network-level `iptables` rules.
* **SOC Alerting System:** Dispatches live event embeds containing severity levels and attacker details via Discord Webhooks.
* **Interactive Management CLI:** Full built-in terminal menu to audit blocked IPs, flush rules, and view security CSV logs.

## 🛠️ Prerequisites
* Linux OS (Kali Linux, Ubuntu, Debian)
* Root / Sudo Privileges
* Python 3.x
* Required Library: `pip install requests`
