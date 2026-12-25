---
title: 101 - Forensics
description: Extracting PNG files hidden in ICMP packet data with a Scapy script.
icon: Fingerprint
tags: [network-forensics, file-recovery, file-formats]
---

### Challenge Description

Forensics 101

Author: Fedra

***

### Analysis

We are given a packet capture file which contains many ICMP packets. From one of the ICMP packets, we can see that the data transmitted contains the first 16 bytes of a PNG header that is repeated.

![Hex dump of an ICMP packet whose data repeats the PNG signature 89 50 4e 47 and the start of an IHDR chunk](/images/101_forensics/101_forensics_1.png)

### Solution

From the analysis, we need to create a script to get the first 16 bytes of the data from every ICMP packet and parse all the PNG files from that. The resulting PNG files will form a flag.

```python
from scapy.all import *

packets = rdpcap("./101.pcap")

out = b''

for packet in packets:
    if packet.haslayer(ICMP) and packet.haslayer(Raw) and packet.getlayer(IP).src == "192.168.56.1":
        out += packet.getlayer(Raw).load[16:32]

starts = [m.start() for m in re.finditer(b'\x89\x50\x4e\x47\x0d\x0a\x1a\x0a', out)]
ends = [m.end() for m in re.finditer(b'\x49\x45\x4e\x44\xae\x42\x60\x82', out)]

for i in range(len(starts)):
    file = out[starts[i]:ends[i]]
    with open(f"dumps/{i}.png", "wb") as f:
        f.write(file)
```

![File manager showing 34 extracted PNG files, 0.png to 33.png, each containing one character of the flag](/images/101_forensics/101_forensics_2.png)

***

### Flag

`TSA{Forensic_101_0d1b25a70976d70f}`
