---
title: Grayscale
icon: Fingerprint
tags: [file-recovery, file-formats]
description: Repairing a broken GIF by rewriting the first 16 bytes of its overwritten header to reveal a hidden message.
---

### Challenge Description

A threat actor hides a secret message on this intentionally-broken GIF.

Author: farisv

***

### Analysis

We are given a file that, according to the description, is a broken GIF file. When opened with a hex editor, the header part of the GIF is filled with `FF` bytes.

![Hex editor view of grayscale.gif with every visible byte from offset 0 set to FF](/images/grayscale/grayscale_1.png)

### Solution

To recover this file, we need to modify the first 16 bytes of the file based on the [GIF specification](https://en.wikipedia.org/wiki/GIF#Example_GIF_file). The reason why we only need to modify the first 16 bytes and not all of the header is that since we can infer from the challenge name that this image will be grayscale, we only need to change the Logical Screen Descriptor and the first two colours of the Global Color Table so that other colours are interpreted as `FF` or white.

![Hex editor view of grayscale_mod.gif with the first 16 bytes changed to 47 49 46 38 39 61 03 02 03 02 F7 00 00 00 00 00](/images/grayscale/grayscale_2.png)

When opening the file with an image viewer after modification, we will see the flag displayed.

![Repaired GIF with the flag in thin black text across three lines on a white background](/images/grayscale/grayscale_3.png)

***

### Flag

`CJ{_s0_15_it_pr0nounc3d_GiF_or_JiF?_}`
