---
title: doxxed
description: Recovering a commit from a deleted GitHub fork by brute-forcing its short hash, then reverse engineering a binary from a Docker image.
icon: Fingerprint
tags: [git, docker, reverse-engineering]
---

### Challenge Description

I recently forked a public repository on GitHub. After a few days I deleted my repo. However, my friend informed me that he are still able to access one of my commits from that fork which commit 4bxxxxx. Can you figure out how this happened? See the public repo below.

***

### Analysis and Solution

We are given a `.zip` file containing a git repository. From the description, we are supposed to find a commit from a deleted fork. First, we need to find the GitHub URL for this repository. We could find that information from the `.git/config` file.

![Contents of .git/config, where the origin remote URL is git@github.com:notevilcorp/tools.git](/images/doxxed/doxxed_1.png)

From this file, we can conclude that the `origin` is pointing to `git@github.com:notevilcorp/tools.git`. This is equivalent to the GitHub URL of `https://github.com/notevilcorp/tools`.

Based on this [Truffle Security post](https://trufflesecurity.com/blog/anyone-can-access-deleted-and-private-repo-data-github), we can conclude that the commit from the deleted fork is still stored by GitHub. By supplying the commit hash, we could access said commit. But we are only supplied with the first two characters of the commit hash.

Based on this Git documentation, Git could identify a commit with only the first four characters of the commit hash, given that there is only one commit hash that starts with those four characters. This means we could brute-force the hash to get the commit.

```python
# bruteforce.py

from itertools import permutations
import requests

for a in '0123456789abcdef':
    lastsha = permutations('0123456789abcdef', 1)
    for _ in lastsha:
        sha = '4b' + a + _[0]
        res = requests.get('https://github.com/notevilcorp/tools/commit/' + sha)
        if res.status_code != 404:
            print(sha)
            exit()
```

After we used this script, we got a commit hash of `4b15`. Therefore we need to go to `https://github.com/notevilcorp/tools/commit/4b15` to access the commit from the deleted fork.

![Diff of a new three-line Bash script that runs docker run -it 53buahapel/sup3rsecretools:dev](/images/doxxed/doxxed_2.png)

Looking at the diff of this commit, this commit adds a file called `start.sh` containing a command to run a Docker container from the `53buahapel/sup3rsecretools:dev` image. Let's look at this docker image on Docker Hub.

![Docker Hub image layers, where layer 4 copies exec to /usr/bin/exec and layer 5 sets it as the entrypoint](/images/doxxed/doxxed_3.png)

Based on the layers in this image, we can see that there is an `exec` file that is replacing the default `exec` executable. Let's extract that file to look into it further. To do that, we could extract the image by using the `docker save` command and saving the result to a `.tar` file.

![Terminal saving the Docker image to tools.tar and extracting it, listing three layer directories that each contain a layer.tar](/images/doxxed/doxxed_4.png)

After looking around, the `exec` executable that we are looking for is in `3ef0ed19552377195b1dddad9b036de38fc2ff4a86ce921016edaae42e00a8d1/layer.tar`.

![Terminal extracting layer.tar from the 3ef0ed19 directory, which contains usr/bin/exec](/images/doxxed/doxxed_5.png)

Since this is an executable, let's reverse engineer it using Ghidra.

![Ghidra decompilation of main in exec, showing the asciified.thelicato.io URL, a hardcoded Base64 string and a loop of curl requests](/images/doxxed/doxxed_6.png)

From the decompilation, we could see that this executable will do a cURL request to `https://asciified.thelicato.io/api/v2/ascii?text=` and supply a Base64 string as the `text` query parameter. Decoding the Base64 string will get us the flag.

![CyberChef decoding the Base64 string from the executable to reveal the flag](/images/doxxed/doxxed_7.png)

***

### Flag

`TCP1P{83fe034b2cfb09deafbb955b03392a083d8f83b2}`
