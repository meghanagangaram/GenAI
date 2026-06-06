from ..config import get_settings

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

THREAT_INTEL = {
    "brute_force": {
        "mitre_id": "T1110",
        "mitre_name": "Brute Force",
        "tactic": "Credential Access",
        "severity": "high",
        "explanation": "This is a brute-force attack where an attacker systematically tries multiple username and password combinations to gain unauthorized access. The rapid sequence of failed authentication attempts from the same source IP within a short time window is the primary indicator. Modern brute-force tooling can test thousands of credentials per minute against SSH, RDP, web login pages, and other authentication interfaces.",
        "recommendation": "Immediately block the source IP at the firewall or WAF. Implement account lockout after 3-5 failed attempts within 15 minutes. Deploy and configure fail2ban with aggressive jails for SSH and web services. Enforce strong password policies (14+ characters, complexity requirements). Migrate from password-based authentication to SSH key pairs or certificate-based auth. Implement multi-factor authentication (MFA) on all external-facing services. Monitor for follow-up activity from related IP ranges.",
        "cve_examples": ["CVE-2024-3094", "CVE-2023-38408"],
    },
    "suspicious_ip": {
        "mitre_id": "T1595",
        "mitre_name": "Active Scanning",
        "tactic": "Reconnaissance",
        "severity": "medium",
        "explanation": "An external IP address outside the trusted internal network range is attempting to connect to services. This could indicate pre-attack reconnaissance, where attackers probe for open ports, running services, and potential vulnerabilities. While not immediately dangerous, this is often the first phase of the Cyber Kill Chain and should be treated as a warning sign.",
        "recommendation": "Investigate the IP using OSINT platforms (Shodan, Censys, VirusTotal, AbuseIPDB). Add the IP to a threat intelligence watchlist with automated alerting. Consider geo-blocking if the traffic originates from unexpected geographic regions. Implement rate limiting on authentication endpoints. Ensure no unnecessary services are exposed to the internet. Review firewall rules to verify only required ports are open.",
    },
    "scanning": {
        "mitre_id": "T1046",
        "mitre_name": "Network Service Scanning",
        "tactic": "Reconnaissance",
        "severity": "medium",
        "explanation": "Automated scanning tools are systematically probing the server for vulnerable endpoints and misconfigured services. The pattern of requests to admin panels, installer scripts, configuration files, and known-vulnerable plugin paths matches common scanner behavior (WPScan, Nuclei, Acunetix, Burp Suite). This is a precursor activity that often leads to targeted exploitation if vulnerabilities are found.",
        "recommendation": "Disable or remove unnecessary services, CMS components, and plugins. Use a Web Application Firewall (WAF) with virtual patching for known vulnerabilities. Implement a reverse proxy with bot detection (e.g., Cloudflare, ModSecurity). Keep all software updated - prioritize CVEs with public exploits. Restrict access to administrative panels (wp-admin, phpmyadmin, etc.) using IP whitelisting or VPN requirements. Run regular vulnerability scans to identify weaknesses before attackers do.",
        "cve_examples": ["CVE-2024-25600", "CVE-2023-3460"],
    },
    "exploitation": {
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "severity": "critical",
        "explanation": "An attacker is actively exploiting a vulnerability in a public-facing application. The log shows evidence of command injection, path traversal, or remote code execution attempts. This represents active exploitation beyond mere scanning - the attacker has identified a specific vulnerability and is attempting to execute arbitrary commands or access restricted files. If successful, this can lead to full server compromise, data exfiltration, or lateral movement within the network.",
        "recommendation": "IMMEDIATE ACTION REQUIRED: Isolate the affected server from the network. Check for signs of successful compromise (new user accounts, unauthorized SSH keys, modified files in web directories, suspicious outbound connections). Review and patch the exploited vulnerability. Run memory forensics to detect webshells and backdoors. Analyze logs to determine the scope of access. Reset ALL credentials on the affected system. Engage incident response procedures. Restore from known-good backups after thorough investigation.",
        "cve_examples": ["CVE-2024-27198", "CVE-2023-46604", "CVE-2021-44228"],
    },
    "suspicious": {
        "mitre_id": "T1078",
        "mitre_name": "Valid Accounts",
        "tactic": "Defense Evasion",
        "severity": "medium",
        "explanation": "Unusual system activity has been detected that deviates from established baselines. While this particular event may not be definitively malicious, it exhibits characteristics commonly associated with post-exploitation activity, such as unusual service failures, account modifications, or privilege escalation attempts. These signals warrant correlation with other data sources and further investigation.",
        "recommendation": "Correlate this event with other log sources (system logs, auditd, Windows Event Log). Check for related alerts from the same timeframe. Investigate any recent configuration changes or deployments. Review user account activity for the affected period. Increase logging verbosity to capture additional context. Set up a baseline of normal behavior to improve anomaly detection accuracy.",
    },
    "malware": {
        "mitre_id": "T1505.003",
        "mitre_name": "Web Shell",
        "tactic": "Persistence",
        "severity": "critical",
        "explanation": "Indicators of malware or webshell activity have been detected. This could include known malicious file hashes, connections to command-and-control (C2) infrastructure, unauthorized file uploads containing executable code, or processes running from non-standard locations. Webshells are particularly dangerous as they provide persistent remote access to attackers, often going undetected for extended periods.",
        "recommendation": "IMMEDIATE ACTION: Disconnect affected systems from the network. Scan for webshells using specialized tools (e.g., Wordfence CLI, LMD, or custom YARA rules). Check for unexpected files in web-accessible directories. Review ALL outbound network connections from web servers. Block identified C2 domains and IPs at the DNS and firewall level. Run full antivirus and EDR scans. Implement file integrity monitoring on critical directories. Review application logs for unauthorized file uploads. Consider the system compromised and rebuild from clean sources.",
        "cve_examples": ["CVE-2024-1709", "CVE-2023-6553"],
    },
    "dos_ddos": {
        "mitre_id": "T1498",
        "mitre_name": "Network Denial of Service",
        "tactic": "Impact",
        "severity": "high",
        "explanation": "A Denial of Service (DoS) or Distributed Denial of Service (DDoS) attack is in progress. Indicators include an abnormally high volume of requests from one or many IP addresses, resource exhaustion (connection table full, high CPU/network), and service unavailability (503 errors, connection timeouts). DDoS attacks aim to overwhelm server resources and make services unavailable to legitimate users.",
        "recommendation": "Enable DDoS protection (Cloudflare, AWS Shield, Azure DDoS Protection). Implement rate limiting at the load balancer or reverse proxy. Configure SYN flood protection and connection timeouts. Scale infrastructure resources if under sustained attack. Set up alerts for traffic anomalies. Consider geo-blocking if attack originates from specific regions. Have a DDoS response plan with your hosting provider or CDN.",
    },
    "reconnaissance": {
        "mitre_id": "T1040",
        "mitre_name": "Network Sniffing",
        "tactic": "Reconnaissance",
        "severity": "medium",
        "explanation": "Reconnaissance activity has been detected, including port scans, service enumeration, directory brute-forcing, or fingerprinting attempts. Attackers use these techniques to map the attack surface before selecting specific vulnerabilities to exploit. Common tools include Nmap, Masscan, Nuclei, Gobuster, and custom scanners.",
        "recommendation": "Block scanning IPs at the firewall. Use a WAF to detect and block automated scanning tools. Implement rate limiting to slow down enumeration attempts. Consider using a reverse proxy with security modules (ModSecurity, NAXSI). Review and harden your security posture by removing unnecessary exposures. Run regular vulnerability assessments to identify and fix weaknesses before attackers do.",
    },
    "normal": {
        "mitre_id": "",
        "mitre_name": "Benign",
        "tactic": "",
        "severity": "info",
        "explanation": "This event appears to be legitimate traffic or normal system operation. No indicators of compromise or malicious activity are present. Routine monitoring should continue as part of standard security operations.",
        "recommendation": "No immediate action required. Continue monitoring and maintaining baseline activity logs for future comparison.",
    },
}


def generate_explanation(threat_type: str, log_line: str, source_ip: str, details: dict = None) -> tuple[str, str]:
    settings = get_settings()
    explanation = ""
    recommendation = ""

    if settings.OPENAI_API_KEY:
        try:
            from openai import OpenAI
            client = OpenAI(api_key=settings.OPENAI_API_KEY)
            resp = client.chat.completions.create(
                model="gpt-3.5-turbo",
                messages=[
                    {
                        "role": "system",
                        "content": "You are a senior SOC analyst. Analyze this security alert and provide:\n"
                        "1. A detailed explanation of what happened (2-3 sentences)\n"
                        "2. The MITRE ATT&CK technique ID\n"
                        "3. Immediate remediation steps (bullet points)\n"
                        "4. Long-term prevention recommendations",
                    },
                    {
                        "role": "user",
                        "content": f"Threat: {threat_type}\nIP: {source_ip}\nLog: {log_line[:600]}\nDetails: {details or 'N/A'}",
                    },
                ],
                max_tokens=500,
                temperature=0.3,
            )
            full = resp.choices[0].message.content
            parts = full.split("\n", 1)
            explanation = parts[0].strip()
            recommendation = parts[1].strip() if len(parts) > 1 else ""
        except Exception:
            pass

    if not explanation:
        info = THREAT_INTEL.get(threat_type, THREAT_INTEL["normal"])
        explanation = info["explanation"]
        recommendation = info["recommendation"]

    return explanation, recommendation


def get_threat_severity(threat_type: str) -> str:
    return THREAT_INTEL.get(threat_type, THREAT_INTEL["normal"]).get("severity", "medium")
