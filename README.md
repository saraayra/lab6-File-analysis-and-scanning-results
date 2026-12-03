# Vulnerability Analysis — Lab 6: File Analysis & Scanning Results

Five short exercises in packet forensics, Nmap/Nessus output interpretation and OS fingerprinting.

| | |
|---|---|
| **Author** | Sara Ayra Binti Sh Ahmad Zakie 52215125545|
| **Module** | IKB21004 & IKB21403 Vulnerability Analysis |
| **Task** | File analysis — scanning result |

## Contents

- [Q1: packet1.pcap — flag](#q1-packet1pcap--flag)
- [Q2: packet2.pcap — flag](#q2-packet2pcap--flag)
- [Q3: Interpreting an Nmap output](#q3-interpreting-an-nmap-output)
- [Q4: OS fingerprinting by TTL](#q4-os-fingerprinting-by-ttl)
- [Q5: Analysing a Nessus scan (Ghostcat)](#q5-analysing-a-nessus-scan-ghostcat)

## Q1: packet1.pcap — flag

**Flag:** `SUCTF2023{ai_is_cool}`

1. Wireshark's Protocol Hierarchy Statistics showed that all 41 packets were ICMP.
2. Packet 37 was anomalous: an echo reply with no matching request, with ID `0x0001` and sequence number 0.
3. It was 70 bytes long, while the other packets were 98 bytes.
4. Its 28-byte data field contained the Base64 string `U1VDVEYyMDIze2FpX2lzX2Nvb2x9`.
5. Decoding that string from Base64 gave the flag.

![Protocol hierarchy of packet1.pcap](screenshots/01-protocol-hierarchy.png)
![Data field of packet 37](screenshots/02-packet37-data-field.png)

## Q2: packet2.pcap — flag

**Flag:** `EXMACHINAAVA` (*Ex Machina*, Ava)

1. The capture had 794 packets: 668 ICMP and 126 TCP, including FTP.
2. The FTP session used an anonymous login and downloaded `global_thermonuclear_war.gamerules.txt`.
3. The file contained the link `https://tinyurl.com/yr5zprz4`.
4. The link led to a Google Doc titled "Club Tux" showing 12 cipher symbols.
5. A plaintext chat over other TCP streams asked "Did you ever play tic-tac-toe?", which pointed to the cipher.
6. The symbols were decoded with the **Tic-Tac-Toe Code** (the shape gives the position in a 3×3 grid; blank grid A–I, X grid J–R, O grid S–Z) to give `EXMACHINAAVA`.
7. Filters for SUCTF, its Base64 form, and unmatched ping replies returned no packets.

![FTP session (TCP stream 1)](screenshots/03-ftp-session.png)
![Contents of the downloaded file (TCP stream 2)](screenshots/04-tinyurl-content.png)
![Cipher symbols from the Google Doc](screenshots/05-cipher-symbols.png)

**Plaintext chat, reassembled from TCP streams 0 and 3–10:**

```text
Hello
How are you?
Are you a robot?

Did you ever play tic-tac-toe?
Yeah. Of course.
But you don't play anymore?
No
Why?
Because it's a boring game. It's always a tie.
Exactly. There's no way to win.
The game itself is pointless.
```

## Q3: Interpreting an Nmap output

```text
PORT    STATE SERVICE      VERSION
21/tcp  open  ftp          vsftpd 2.3.4
22/tcp  open  ssh          OpenSSH 5.3p1
80/tcp  open  http         Apache 2.2.8
139/tcp open  netbios-ssn
445/tcp open  microsoft-ds Windows 7 Professional 7601 Service Pack 1
```

### 1–2. Attacker actions and likely vulnerabilities

| Port & service | What an attacker can do | Likely vulnerabilities |
|---|---|---|
| 21, FTP vsftpd 2.3.4 | Try anonymous login or brute force, sniff cleartext passwords | Backdoor opening a root shell on port 6200 (CVE-2011-2523) |
| 22, SSH OpenSSH 5.3p1 | Brute force or reuse stolen credentials | Username enumeration (CVE-2018-15473), weak legacy algorithms |
| 80, HTTP Apache 2.2.8 | Enumerate directories, attack the web application | End-of-life software, denial of service (CVE-2011-3192, Slowloris), cookie disclosure (CVE-2012-0053) |
| 139, NetBIOS | Enumerate hostnames, users and shares | Information disclosure, null sessions if allowed |
| 445, SMB (Windows 7 SP1) | Access shares, move laterally, run code remotely | EternalBlue (MS17-010, CVE-2017-0144) if unpatched |

Version numbers only suggest vulnerabilities, so each one needs to be verified. The output also mixes Windows 7 with services typical of Linux.

### 3. Highest risk

Port 21 is the highest risk. The vsftpd 2.3.4 backdoor needs no login, is easy to exploit and gives root access, provided the tampered 2011 build is installed. Port 445 is a close second if MS17-010 is unpatched.

### 4. Possible attack path

1. Scan and enumerate the services.
2. Exploit FTP or SMB for initial access.
3. Obtain root or SYSTEM privileges.
4. Collect credentials.
5. Reuse them over SSH or SMB to move to other hosts.

### 5. Remediation

- Replace vsftpd with a trusted, current version, or disable FTP and use SFTP.
- Upgrade OpenSSH, use key authentication and restrict who can connect.
- Upgrade Apache to a supported 2.4 release.
- Patch MS17-010, disable SMBv1 and block ports 139 and 445 from untrusted networks.
- Replace Windows 7 with a supported operating system.

## Q4: OS fingerprinting by TTL

| | TTL | OS |
|---|---|---|
| Image 1 | 64 | **Linux/Unix** — the usual default for Linux (macOS also uses 64) |
| Image 2 | 255 | **Network device**, such as a Cisco IOS router — common on routers (some Unix systems also use it) |
| Image 3 | 128 | **Windows** — the usual Windows default |

![ping showing TTL=64 on a Linux host](screenshots/06-ttl-linux.png)
![Wireshark showing TTL=255 on a router](screenshots/07-ttl-router.png)
![ping showing TTL=128 on a Windows host](screenshots/08-ttl-windows.png)

TTL is only an indicator. It can be changed, and it drops by one at each router hop.

## Q5: Analysing a Nessus scan (Ghostcat)

Finding: **Apache Tomcat AJP Connector Request Injection (Ghostcat)**, Nessus plugin `134862`, rated High.

| Item | Answer |
|---|---|
| 1. Affected port | 8009 |
| 2. Affected protocol | AJP (`ajp13`) over TCP |
| 3. CVSS score | v3: 9.8, v2: 7.5 |
| 4. Exploit | Yes — proof-of-concept maturity, and Nessus exploited it during the scan |
| 5. CVE | CVE-2020-1938 (the scan also lists CVE-2020-1745) |

![Ghostcat port, protocol, CVEs and scores](screenshots/09-ghostcat-scores.png)
![Ghostcat exploit details](screenshots/10-ghostcat-exploit.png)

A remote, unauthenticated attacker can read web application files. If the server allows file uploads, malicious JSP code can lead to remote code execution.

CVE-2020-1745 is the related AJP flaw in Undertow, while CVE-2020-1938 is Ghostcat in Apache Tomcat. The v3 score of 9.8 falls in the Critical range, while Nessus labels the finding High, probably based on the v2 score.

**Remediation:** require authorisation for AJP and/or upgrade Tomcat to 7.0.100, 8.5.51, 9.0.31 or later.
