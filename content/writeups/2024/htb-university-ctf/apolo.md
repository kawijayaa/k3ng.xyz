---
title: Apolo
description: Bypassing FlowiseAI authentication to find SSH credentials, then abusing sudo access to rclone and a symlink vulnerability to read the root flag.
icon: Server
tags: [auth-bypass, rce, privilege-escalation]
---

### Challenge Description

In the lawless expanse of the Frontier Cluster, Apolo serves as a beacon of security, working to safeguard the Frontier Cluster's assets from bounty hunters.

***

### Enumeration

We are only given an IP address since this is a red-teaming type challenge. The first thing to do is enumeration using `nmap`.

![nmap scan of 10.129.243.215 showing OpenSSH 8.2p1 on port 22 and nginx 1.18.0 on port 80, which redirects to http://apolo.htb/](/images/apolo/apolo_1.png)

After enumeration, we can see that ports 22 and 80 are open. That means we have an SSH server and an HTTP server in this challenge. And we also found the hostname for the IP address (`apolo.htb`). We need to configure our hosts file to redirect the hostname to our given IP.

![Hosts file entry mapping 10.129.243.215 to apolo.htb](/images/apolo/apolo_2.png)

When accessing the HTTP server, we are greeted with a static website. I got stuck here for a while until I saw a hyperlink to `ai.apolo.htb`.

![Browser dev tools showing an anchor tag with the text AI technology that links to http://ai.apolo.htb](/images/apolo/apolo_3.png)

After setting the new hostname to the same IP and accessing it, we are redirected to a FlowiseAI website, but we are stuck on the login dialog.

![FlowiseAI Chatflows page at ai.apolo.htb, blocked by a login dialog asking for a username and password](/images/apolo/apolo_4.png)

### Initial Access

After searching for vulnerabilities, I found out about [this authentication bypass exploit](https://www.exploit-db.com/exploits/52001), where we can bypass the authentication by capitalising the `api/v1` part of the URL. To redirect every request that uses the `api/v1`, I used Burp Suite to replace every `api/v1` to `API/V1`, therefore bypassing the authentication.

![Burp Suite match and replace rules with one enabled rule that changes api/v1 to API/V1 in the first line of each request](/images/apolo/apolo_5.png)

After adding that rule, we can freely access the website. We can find a MongoDB credential on the credentials page.

![FlowiseAI credential dialog showing a MongoDB Atlas connection URL with the username lewis and password C0mpl3xi3Ty!_W1n3](/images/apolo/apolo_6.png)

The username and password on the MongoDB URL can be used to log in to SSH. Then we can get the user flag inside the `user.txt` file.

![SSH session as lewis on apolo.htb, an Ubuntu 20.04.6 machine, where cat user.txt prints the user flag](/images/apolo/apolo_7.png)

### Privilege Escalation

To find ways to escalate privileges, I tried to see what sudo access the current user has with `sudo -l`.

![sudo -l output showing that lewis may run /usr/bin/rclone as any user without a password](/images/apolo/apolo_8.png)

And the result is that this user can use sudo for the `rclone` command. This command is usually used to transfer data from cloud storage providers. I also got stuck in this for quite a while since I assumed that the data must come from cloud storage.

But after some research, there is a [vulnerability when moving symlinks](https://github.com/rclone/rclone/security/advisories/GHSA-hrxh-9w67-g4cv). The `rclone` command will change the permissions of the target of the link instead of the link itself, making it possible to change permissions of files owned by root. I basically just followed the PoC but instead of targeting the `/etc/shadow/` file, I targeted the entire `/root` directory.

![Terminal running sudo rclone copy with --links and --metadata on a symlink to /root, after which /root is owned by lewis with mode drwxrwxrwx](/images/apolo/apolo_9.png)

After doing the steps in the PoC, I can access the root flag in `/root/root.txt` and solve the challenge.

![Terminal as lewis where cat /root/root.txt prints the root flag](/images/apolo/apolo_10.png)

***

### Flags

User flag: `HTB{llm_ex9l01t_4_RC3}`

Root flag: `HTB{cl0n3_rc3_f1l3}`
