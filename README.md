Project Overview

This project focuses on analyzing normal network traffic using Wireshark before performing any attack simulations.

In cybersecurity, understanding normal network behavior is essential in order to detect anomalies such as reconnaissance scans, brute-force attempts, or denial-of-service attacks.

This project establishes a structured baseline reference for future security analysis.


Objective:

The objective of this project is to:

Capture live network traffic

Analyze TCP connection establishment

Understand DNS query-resolution process

Examine ICMP connectivity behavior

Evaluate protocol distribution using Protocol Hierarchy statistics


Environment Details:

Operating System: Windows 11

Tool Used: Wireshark

Network Interface: Wi-Fi

Capture Duration: ~10 minutes

Activities Performed:

Web browsing (Google, YouTube)

DNS resolution

ICMP ping test (ping 8.8.8.8 -n 5)


Analysis Performed

1️⃣ TCP 3-Way Handshake Analysis

Observed the standard TCP connection establishment process:

SYN

SYN-ACK

ACK

Example Observation:

Source IP: 172.25.254.113

Destination IP: 34.193.216.239

Destination Port: 443 (HTTPS)

This confirms successful secure session initiation for web browsing.


2️⃣ DNS Traffic Analysis

Observed DNS query to Google DNS server (8.8.8.8).

Example:

Domain Queried: c.pki.goog

Query Type: A (IPv4 address request)

Transport Protocol: UDP

Destination Port: 53

DNS traffic was minimal and consistent with normal browsing behavior.


3️⃣ ICMP Analysis (Ping)

Performed manual connectivity test:

ping 8.8.8.8 -n 5

Observations:

5 Echo Requests

5 Echo Replies

0% Packet Loss

Some ICMP Type 3 (Destination Unreachable – Port Unreachable) packets were observed, which are normal when ports are closed or services are not listening.


4️⃣ Protocol Hierarchy Statistics

Total Packets Captured: 12143

Protocol Distribution:

ARP: 81.7% (Local network communication)

IPv4: 18.2%

UDP: 9.7%

QUIC: 8.0% (Modern encrypted web protocol)

TCP: 8.4%

TLS: 3.5% (HTTPS encrypted traffic)

DNS: 0.3%

ICMP: 0.1%


Key Observations:

Majority of internet traffic was encrypted (TLS + QUIC).

DNS activity was minimal and expected.

ICMP activity was limited to manual testing.

High ARP packet count reflects normal local network communication in Wi-Fi environments.

No abnormal protocol dominance or suspicious traffic patterns observed.
