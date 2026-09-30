# Security Onion SOC Lab: Investigating a KongTuke ClickFix Infection

I deployed Security Onion on AWS, fed it a real malware infection capture, and worked the case like a SOC analyst: triaging alerts, correlating logs, and writing an incident report. This repo documents the build, the problems I ran into, and the investigation.

**Tools:** Security Onion 3.3, Suricata, Zeek, AWS EC2, tcpdump, strings

## Contents
- [Architecture](#architecture)
- [Setup](#setup)
- [Troubleshooting log](#troubleshooting-log)
- [The investigation](#the-investigation)
- [Incident report](#incident-report)
- [What I learned](#what-i-learned)

## Architecture

| Component | Details |
|---|---|
| Platform | AWS EC2, official Security Onion AMI from AWS Marketplace |
| Instance | t3a.2xlarge (8 vCPU, 32 GB RAM), 256 GB gp3 storage |
| Install type | EVAL (all-in-one) |
| eth0 | Management interface (SSH and web console) |
| eth1 | Monitoring interface, its own security group with no inbound rules |
| Access | SSH and HTTPS allowed only from my home IP, in both the AWS security group and Security Onion's own firewall |
| Public address | Elastic IP, so the console address survives stopping the instance |

```
            My laptop (home IP only)
                      |
             SSH 22 / HTTPS 443
                      |
   +------------------+------------------+
   |  AWS security group (allow my IP)   |
   +------------------+------------------+
                      |
            eth0 (management)
   +-------------------------------------+
   |   Security Onion (EVAL)             |
   |   Suricata | Zeek | Elasticsearch   |
   |   SOC web console                   |
   +-------------------------------------+
            eth1 (monitoring)
```

![Security Onion dashboard](images/dashboard.png)

## Setup

1. Subscribed to the Security Onion AMI on AWS Marketplace and launched from EC2.
2. Created an RSA key pair (.pem) and locked it down with `chmod 400`. The key never goes in this repo.
3. Launched with **one** network interface. AWS won't auto-assign a public IP if you add two at launch.
4. Created a second network interface in the same subnet with its own no-inbound security group, then attached it after launch as eth1.
5. SSH'd in as `onion` and ran setup: `cd /securityonion && sudo ./so-setup-network`
6. Chose EVAL, eth0 for management, eth1 for monitoring, and entered the public address for web access.
7. Allowed my IP through Security Onion's firewall: `sudo so-firewall --apply includehost analyst <my-ip>`
8. Moved to an Elastic IP later so the address stays the same between sessions (see troubleshooting).

## Troubleshooting log

Most of what I learned came from things breaking. Here's what went wrong and how I fixed it.

**Setup**
- **SSH hung.** I was connecting to the private IP (172.31.x.x), which only works inside AWS. The public IP worked.
- **Setup quit at the Elastic license prompt** and dropped me to the shell. Reran it manually.
- **Hostname rejected.** Only letters, numbers, and hyphens are allowed.
- **Setup asked for a "Manager Server hostname."** That meant I'd picked a distributed node type that joins an existing grid. Cancelled and chose EVAL.
- **Web access option.** Picking "IP" would have locked the console to the private address, so I chose OTHER and entered the public one.
- **Install looked frozen at 0% for about 10 minutes.** Confirmed internet access with `curl` and routing with `ip route` before it started moving on its own.
- **"Install had a problem: ca_server did not respond."** `sudo so-status` showed every container running, so nothing was actually broken.

**Access**
- **Wrong IP in the allow list.** I entered my Mac's home Wi-Fi address (192.168.x.x), which AWS never sees. `curl ifconfig.me` returned IPv6, and `curl -4 ifconfig.me` gave me the real public IPv4.
- **`so-allow` is retired in this version.** It points you to `so-firewall`, which needs sudo.
- **Two layers of firewall.** Security Onion's host firewall leaves SSH open to 0.0.0.0/0, but the AWS security group only allows my IP, so AWS drops everyone else first.

**Changing the public IP**
- After stopping the instance overnight, the public IP changed and the console redirected to the old address.
- Attached an Elastic IP, then found where the old address was saved:
  ```
  sudo grep -rlI <old-ip> /opt/so/saltstack/local
  ```
  It was in two files: `pillar/global/soc_global.sls` (url_base) and `pillar/sensoroni/soc_sensoroni.sls` (soc_host).
- The pillar folder is root-only, so I used `sudo -i`, swapped the IP with `sed`, and exited root right after.
- `salt-call state.highstate` said "not available" on this version. `sudo so-checkin` is the right command, and it finished with 1,879 states succeeded and 0 failed.

**PCAP retrieval stuck on "Pending"**
- A `curl` from the server to its own Elastic IP returned `000`, so Sensoroni (the agent that pulls packets) couldn't reach the console.
- Allowed the Elastic IP in the AWS security group and in `so-firewall`.
- I pressed Ctrl + C while `so-firewall apply` looked stuck, which left the rules unapplied. After rerunning it and letting it finish, curl returned `302` and the job completed.

**Importing the capture**
- Tried importing the `.zip` instead of the `.pcap` (Security Onion can't read zips) and had typos in the file name. `ls -lh` and Tab to autocomplete fixed it.

## The investigation

**Source:** [2026-09-11 Traffic Analysis Exercise: KongTuke Rebuke!](https://www.malware-traffic-analysis.net/) from malware-traffic-analysis.net, a real capture from a Windows host infected through KongTuke ClickFix activity in an Active Directory environment.

I only downloaded and unzipped the capture on the Security Onion server, never on my own machine, then imported it:
```
sudo so-import-pcap ~/pcaps/2026-09-11-traffic-analysis-exercise.pcap
```

**Environment (from the exercise):** LAN 10.9.11.0/24, domain overhands[.]org, domain controller 10.9.11.2

### The five questions

| Question | Answer | How I found it |
|---|---|---|
| IP address | 10.9.11.135 | Suricata alert: ET EXPLOIT_KIT LandUpdate808 Domain in DNS Lookup (high) |
| MAC address | 08:d4:0c:7a:29:1e | Ethernet header in the raw packet hex |
| Hostname | DESKTOP-6T17ZFM | Zeek Kerberos log, ticket request for host/desktop-6t17zfm |
| User account | gmcdowell | Zeek Kerberos log, AS request from gmcdowell/OVERHANDS |
| Full name | Gabriel McDowell | UTF-16 strings from SAMR traffic to the domain controller |

All five matched the exercise answer key.

### How each answer came together

**IP address.** The high-severity LandUpdate808 alert showed 10.9.11.135 asking the domain controller's DNS to look up a known malicious domain.

![Alert details](images/alert.png)

**MAC address.** I opened the alert's packets in Security Onion's PCAP view and read the Ethernet header by hand. The first 6 bytes are the destination MAC and the next 6 are the source. The IP header's source bytes `0A 09 0B 87` decode to 10.9.11.135, which confirmed the source MAC belonged to the client.

![Ethernet header in the PCAP view](images/ethernet-header.png)

**Hostname.** There was no DHCP traffic in the capture because the host already had its address before recording started. Instead, a Kerberos ticket request from gmcdowell for `host/desktop-6t17zfm.overhands.org` showed the machine name. That one event tied together the IP, user, and hostname.

**User account.** A Kerberos AS request (the user authenticating to the domain controller) listed `gmcdowell/OVERHANDS` as the client.

![Kerberos AS request](images/kerberos-user.png)

**Full name.** Windows sends display names as UTF-16 text, which a normal search misses. This pulled it out of SAMR traffic, where the machine asked the domain controller for the account's details:
```
strings -el 2026-09-11-traffic-analysis-exercise.pcap | grep -i -B3 -A3 mcdowell
```

### Going past the five questions

I kept digging to figure out what the malware actually did.

- **Capture start:** `tcpdump -tttt -c 1` showed the first packet at 20:05:55 UTC, a DNS lookup for quadcinema[.]com, one second before the malicious lookup. KongTuke is known for injecting script into legitimate websites, so that site was likely compromised, not the attacker.
- **Beaconing:** Zeek's HTTP logs showed the client making plain HTTP POSTs, two per domain about 6 seconds apart, then moving to the next domain. That automated rhythm isn't human browsing.
- **Upload attempts:** For each domain, a 75-byte POST (likely a check-in) got `406 Not Acceptable`, then a ~26.6 KB POST got `400 Bad Request`. The servers never sent data back, and the upload was nearly the same size every time, so it looks like one payload being retried on each server. Even though the servers rejected it, the data still left the network.

## Incident report

**Summary.** On 2026-09-11, a Windows client in the OVERHANDS domain was infected after its user followed ClickFix-style instructions from a fake verification page. Suricata flagged the host looking up a domain tied to the LandUpdate808 exploit kit. The host then checked in with and tried to upload about 26 KB of data to five rotating suspected command and control (C2) domains.

**Affected host**
- IP: 10.9.11.135
- MAC: 08:d4:0c:7a:29:1e
- Hostname: DESKTOP-6T17ZFM
- User: gmcdowell (Gabriel McDowell)

**Timeline (UTC)**
| Time | Event |
|---|---|
| 20:05:55 | Capture begins. DNS lookup for quadcinema[.]com (likely compromised site) |
| 20:05:56 | DNS lookup for aatthews[.]cfd, resolving to 172.67.205.86 and 104.21.22.148. LandUpdate808 alert fires |
| 20:22:07 | Kerberos AS request for gmcdowell (re-authentication; he was logged in before the capture started) |
| 20:25:50 to 20:27:04 | HTTP POSTs to five C2 domains, two per domain, rotating through the list |

**Indicators of compromise (defanged)**
| Indicator | Type | Notes |
|---|---|---|
| aatthews[.]cfd | Domain | Fake verification / ClickFix page |
| 172.67.205.86, 104.21.22.148 | IP | aatthews[.]cfd resolutions |
| gets.bert-hits[.]com | Domain | C2, 172.67.220.220 |
| firt.comonto-rsr[.]com | Domain | C2, 104.21.80.122 |
| start.comonto-rsr[.]com | Domain | C2, 62.3.53.87 |
| know.mom-nower[.]com | Domain | C2, 86.106.87.134 |
| hyko.fif-lost[.]com | Domain | C2, 104.21.45.7 |
| `/<random>/<random>&<64-hex ID>/<random>` | URL pattern | Randomized paths around a fixed 64-character hex string, likely a victim ID |

Several of these IPs belong to shared hosting (Cloudflare ranges), so blocking by domain matters more than blocking by IP.

**Recommended actions**
- Isolate DESKTOP-6T17ZFM from the network
- Reset gmcdowell's password, since credentials may have been stolen
- Block all listed domains at DNS and the web proxy
- Reimage the host before returning it to the user
- Search for other hosts that contacted these domains or IPs
- Train users to recognize fake "verification" pages that ask them to paste commands into the Run window

## What I learned

- **Correlation beats any single alert.** One Suricata alert gave me the IP, but the hostname, user, and C2 story came from combining Zeek logs, raw packets, and command-line tools.
- **Know what's *not* in the data.** No DHCP in the capture meant the hostname had to come from Kerberos. Noticing missing evidence is part of the job.
- **Time zones matter.** Security Onion shows local time and Zeek logs use UTC. I standardized on UTC so the timeline didn't contradict itself.
- **Read the output before reacting.** A `302` versus a `000` from one curl command told me more than any log file, and interrupting a command that looked stuck cost me a round of troubleshooting.
- **Cloud networking has its own gotchas.** Private vs. public IPs, Elastic IPs, and a server reaching itself through its own public address all tripped me up and are all common in real deployments.

## Cleanup
I terminated the instance once the investigation was done, which stops the compute and storage charges. A stopped instance isn't enough on its own: the gp3 volume and the Elastic IP keep billing until the instance is terminated and the address is released.

I kept the Marketplace subscription active so I can relaunch from the AMI later. The software cost is $0, so an idle subscription bills nothing — terminating the instance and keeping the subscription are independent choices.

---
*Screenshots have IP addresses, account IDs, and network IDs removed.*
