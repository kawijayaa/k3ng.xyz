---
title: eavesdropped
description: Recovering a trevorc2 client from a proxy log, decrypting its command traffic and brute-forcing the password of an exfiltrated zip file.
icon: Fingerprint
tags: [network-forensics, command-and-control, git, reverse-engineering, cryptography]
---

### Challenge Description

Recently, I discovered that a malicious actor has been using my proxy to obtain specific information from a particular server. Could you help me figure out what the attacker did?

Author: nagi

***

### Analysis

We are given a file containing some sort of log of network traffic. From the contents, we can see some sort of `git clone` operation happening and also some HTTP requests at the end of the log.

![Proxy log open in a text editor, showing Git progress messages that enumerate and count 1083 objects](/images/eavesdropped/eavesdropped_1.png)

![End of the flows log in Vim, showing a GET request to c2.server for /search with a long encoded string in the q parameter](/images/eavesdropped/eavesdropped_2.png)

Since Git uses Zlib as its compression algorithm, we can use `binwalk` to extract all Git objects.

![Binwalk output for the flows file, listing a PEM certificate followed by many blocks of Zlib compressed data](/images/eavesdropped/eavesdropped_3.png)

After decompressing the extracted Zlib files, there is one file that contains a byte-compiled Python executable. After decompiling the file, we can see a client.py file from a tool called trevorc2.

![Decompiled client.py with the site URL http://c2.server, the /search path, and the CIPHER and author values](/images/eavesdropped/eavesdropped_4.png)

The trevorc2 tool is used to mask command execution using a cloned website. From the decompiled code, the payload itself will be stored on the nonce with the format `nonce="(.+?)"` and will be decrypted using AES with the result of XORing the reversed `CIPHER` variable with the `__author__` variable as the key. The resulting payload will contain the hostname and the command itself with the format `hostname::::command`. After executing the command, the output will be encrypted again using the same algorithm and key and will be hidden on the query parameter.

![Python line creating the AESCipher object, with the reversed CIPHER XORed with the author string as the key](/images/eavesdropped/eavesdropped_5.png)

![Client loop that decrypts a nonce from the page, runs the command in a shell and sends the encrypted output to /search](/images/eavesdropped/eavesdropped_6.png)

We parsed the nonces and decrypted them using the previously analysed decryption flow to get the commands used.

![Decrypted commands for host phionify, including id, whoami, a 7z command that archives flag.png with a password, and base64 flag.zip](/images/eavesdropped/eavesdropped_7.png)

From the output, we can see `flag.png` is being archived using a password with some kind of format. The first part of the password is the hostname, the second part is a random password from the first 64 passwords from the rockyou.txt wordlist. The last part is a number between 1 and 65537. Then, the Base64 representation of the `flag.zip` is outputted.

### Solution

Before getting the zip file, we need to create a custom wordlist from the analysed format. The hostname is retrieved from the first part of the parsed nonces.

```python
from itertools import product

rockyou = open("/usr/share/wordlists/rockyou.txt", "rb").read().splitlines()[:64]
hostname = "phionify"
number = range(1, 65538)

a = [[hostname], [x.decode('utf-8') for x in rockyou], [str(x) for x in number]]

with open("wordlist.txt", "w") as f:
    for x in product(*a):
        f.write(x[0] + "_" + x[1] + "_" + x[2] + "\n")
```

After creating a new wordlist, we can get the `flag.zip` by parsing the last query parameter on the log file.

```python
import base64
import hashlib
from Crypto import Random
from Crypto.Cipher import AES
from collections import Counter
import pwn
import re

class AESCipher(object):
    """
    A classical AES Cipher. Can use any size of data and any size of password thanks to padding.
    Also ensure the coherence and the type of the data with a unicode to byte converter.
    """

    def __init__(self, key):
        self.bs = 16
        self.key = hashlib.sha256(AESCipher.str_to_bytes(key)).digest()

    @staticmethod
    def str_to_bytes(data):
        u_type = type(b''.decode('utf8'))
        if isinstance(data, u_type):
            return data.encode('utf8')
        return data

    def _pad(self, s):
        return s + (self.bs - len(s) % self.bs) * AESCipher.str_to_bytes(chr(self.bs - len(s) % self.bs))

    @staticmethod
    def _unpad(s):
        return s[:-ord(s[len(s) - 1:])]

    def encrypt(self, raw):
        raw = self._pad(AESCipher.str_to_bytes(raw))
        iv = Random.new().read(AES.block_size)
        cipher = AES.new(self.key, AES.MODE_CBC, iv)
        return base64.b64encode(iv + cipher.encrypt(raw)).decode('utf-8')

    def decrypt(self, enc):
        enc = base64.b64decode(enc)
        iv = enc[:AES.block_size]
        cipher = AES.new(self.key, AES.MODE_CBC, iv)
        return self._unpad(cipher.decrypt(enc[AES.block_size:])).decode('utf-8')

ROOT_PATH_QUERY = '/'
SITE_PATH_QUERY = '/search'
QUERY_STRING = 'q='
CIPHER = 'zxtWV82qG1Zj0DhyjSCYsB7iSkJNvRf4zO9sxSAqL6'
__author__ = 'Dave Kennedy (@HackingDave)'
cipher = AESCipher(key=pwn.xor(CIPHER[::-1], __author__))

with open("flows", "rb") as f:
    flows = f.read()
    ctr = Counter(re.findall(rb'search\?q=(.+?)\,', flows)).most_common()[-1]
    data = base64.b64decode(ctr[0])
    data = cipher.decrypt(data)
    data = data.split('::::')[1]
    data = eval(data).decode('utf-8')
    data = data.replace('\n', '')
    with open("flag.zip", "wb") as f:
        f.write(base64.b64decode(data))
```

Then we can brute-force the zip file using `john`.

![John the Ripper cracking the hash of flag.zip with the custom wordlist and finding the password phionify_hello_12441](/images/eavesdropped/eavesdropped_8.png)

After opening the zip file, the flag will be stored as a QR code.

![QR code scanner popup showing the start of the decoded flag, with the QR code behind it](/images/eavesdropped/eavesdropped_9.png)

***

### Flag

`TSA{c0mmand_4nd_control_0ver_mitmprox1es_c1ee2e623a}`
