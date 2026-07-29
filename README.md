Home Lab: Active Directory + Splunk SIEM (Brute Force Detection)
A self-built home lab simulating a small enterprise network with a Windows Server 2019 Domain Controller and a Splunk Enterprise SIEM, built to practice IT support and SOC Tier 1 skills — user/domain administration, log forwarding, and security event detection.
Objective
Build a realistic, isolated lab environment to:

Practice Active Directory administration (user/OU management at scale)
Understand how logs flow from an endpoint to a centralized SIEM
Write and tune detection searches for common attack patterns (brute force)
Build and test an automated security alert
Architecture
Component
Role
OS
Network
server19
Domain Controller (AD DS, DNS)
Windows Server 2019
Internal Network (intnet) + NAT
Kali Linux
Splunk Enterprise (SIEM/indexer)
Kali Linux
Internal Network (intnet) + NAT


Both VMs run in VirtualBox, each with two network adapters:

Adapter 1 (Internal Network — intnet): private network isolating the DC and Splunk so they can communicate directly, with no exposure to the host's real network.
Adapter 2 (NAT): gives each VM independent internet access for downloading software/updates.

Static IP addressing (matching the DC's existing 172.16.0.0/16 range from initial AD setup):

DC: 172.16.0.1
Kali/Splunk: 172.16.0.10
What Was Built
1. Active Directory Domain Services
Installed and configured AD DS + DNS on Windows Server 2019
Bulk-created 100+ user accounts
Verified domain admin access (whoami /all) and DC health (dcdiag)
2. Splunk Enterprise (SIEM)
Installed Splunk Enterprise on Kali Linux
Configured a receiving port (9997) for forwarded log data
3. Splunk Universal Forwarder
Installed on the Domain Controller
Configured to forward Windows Security and System event logs
Verified successful data flow end-to-end (DC → Forwarder → Splunk Indexer)
4. Detection Engineering
Built a layered brute-force detection search in SPL (Search Processing Language):

EventCode=4625 | bucket _time span=5m | stats count by Account_Name, _time | where count > 3

This flags any account with more than 3 failed logon attempts (EventCode=4625) within a 5-minute window — a standard brute-force signature.

Additional investigative queries used:

# Failed logins by account

EventCode=4625 | stats count by Account_Name

# Failures + successes for a given account (compromise indicator)

(EventCode=4625 OR EventCode=4624) Account_Name=<user> | stats count(eval(EventCode=4625)) as failures, count(eval(EventCode=4624)) as successes
5. Automated Alert
Saved the detection search as a scheduled Splunk alert:

Runs every 5 minutes (*/5 * * * *)
Triggers when results > 0
Logs to Splunk's Triggered Alerts dashboard
Key Troubleshooting (Real-World Skills Demonstrated)
VirtualBox internal networking: diagnosed why two VMs on separate NAT networks couldn't communicate; resolved by adding a dedicated Internal Network adapter to both.
Splunk Universal Forwarder permissions: worked through --run-as-root requirement on Kali for a root-owned install.
Windows Server time sync restriction: Domain Controllers restrict manual clock changes when configured as the PDC Emulator (authoritative time source). Diagnosed via w32tm /resync /force (access denied) and resolved using PowerShell's Set-Date cmdlet.
Splunk field case-sensitivity: EventCode vs eventcode — SPL field names are case-sensitive, which initially caused a working search to return zero results.
Skills Demonstrated
Active Directory Domain Services (AD DS) administration
Windows Server 2019 network configuration
SIEM deployment and log source onboarding (Splunk)
SPL (Search Processing Language) query writing
Security alert/detection design
Systematic troubleshooting across networking, OS permissions, and application layers
Next Steps
Add additional log sources (Sysmon, PowerShell logging)
Build a Splunk dashboard visualizing failed-login trends
Simulate additional attack patterns (privilege escalation, lateral movement)
Document a sample incident response write-up



Built as a self-directed home lab project. Screenshots and further documentation available on request.
