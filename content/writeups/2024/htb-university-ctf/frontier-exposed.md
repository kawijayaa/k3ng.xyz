---
title: Frontier Exposed
description: Finding a Base64-encoded C2 client password in a .bash_history file exposed by a web server's directory listing.
icon: Fingerprint
tags: [log-analysis, command-and-control]
---

### Challenge Description

The chaos within the Frontier Cluster is relentless, with malicious actors exploiting vulnerabilities to establish footholds across the expanse. During routine surveillance, an open directory vulnerability was identified on a web server, suggesting suspicious activities tied to the Frontier Board. Your mission is to thoroughly investigate the server and determine a strategy to dismantle their infrastructure. Any credentials uncovered during the investigation would prove invaluable in achieving this objective. Spawn the docker and start the investigation!

***

### Analysis

We are given a website that contains a directory listing for presumably a home directory.

![Directory listing for / showing .bash_history, .bash_logout, .bashrc, .profile, dirs.txt, exploit.sh, nmap_scan_results.txt and vulmap-linux.py](/images/frontier_exposed/frontier_exposed_1.png)

Let's see the `.bash_history` file to see what commands have been executed.

![Contents of .bash_history, including a c2client command that logs in to notthefrontierboard on port 4444 as admin with a Base64 password](/images/frontier_exposed/frontier_exposed_2.png)

### Solution

There is a suspicious Base64 string when running the C2 client. Let's try to decode that.

![Terminal piping the Base64 password into base64 -d, which prints the flag](/images/frontier_exposed/frontier_exposed_3.png)

And we got the flag!

***

### Flag

`HTB{C2_cr3d3nt14ls_3xp0s3d}`
