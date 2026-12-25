---
title: prepare the tools
description: Using Scapy to rebuild a flag from a packet capture where the client requests it one character at a time by index.
icon: Fingerprint
tags: [network-forensics, file-recovery]
---

### Challenge Description

lets preparing our tools!

***

### Analysis

We are given a packet capture file for us to analyse. From the capture, we can see that the client's payload will have a format of `flag[x]` where `x` is the index requested from the flag. The server's response will simply return the character requested.

![Part of the TCP stream, where requests for flag[1161], flag[2481] and other indexes each return one character](/images/prepare_the_tools/prepare_the_tools_1.png)

### Solution

From this information, we now need to create a script to parse the characters based on the index. Then the flag will be shown somewhere in the output.

### Solver Script

```python
import re
from scapy.all import *

res = [""] * 10000
packets = rdpcap("preparingtools.pcapng")
index_found = False

for p in packets:
    if p.haslayer(TCP) and p.haslayer(Raw):
        if p.getlayer(TCP).flags == 0x18:
            if p.getlayer(Raw).load.startswith(b"flag["):
                index = int(p.getlayer(Raw).load[5:-1].decode("utf-8"))
                index_found = True
            elif index_found:
                  res[index] = p.getlayer(Raw).load.decode("utf-8")
                  index_found = False

print(re.findall(r"CJ{.*}", ''.join(res))[0])
```

***

### Flag

`CJ{warm_up_for_your_scapy/pyshark/tshark}`
