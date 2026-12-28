#!/bin/bash
# Run in an empty staging directory with a minimal environment.
set -euo pipefail
umask 022
mkdir root root/bin root/review root/home root/tmp root/etc root/proc root/dev root/sys root/run
printf 'review:x:65534:65534:review:/home:/bin/sh\n' > root/etc/passwd
printf 'review:x:65534:\n' > root/etc/group
cp -L /opt/codex/bin/codex root/bin/codex
cp -L /bin/dash root/bin/sh
cp -L /bin/cat /usr/bin/bwrap root/bin/
ldd /bin/dash /bin/cat /usr/bin/bwrap | awk '/=> \//{print $3} /^\s*\/lib/{print $1}' | sort -u | xargs -r cp -L --parents -t root
cp -L --parents /lib64/ld-linux-x86-64.so.2 -t root

gcc -Wall -Werror -static -o root/bin/bridge "$1/bridge.c"
openssl x509 -in "$2" -out root/etc/proxy.crt
chmod -R a+rX root
