#!/bin/bash
set -euo pipefail
umask 077
export PATH=/usr/local/bin:/usr/bin:/bin
base=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [[ $# == 1 && $1 == --native-offline-errors-check ]]; then
    exec -c /usr/bin/python3 -I -B "$base/native/test_errors.py" --integration
fi
if [[ $# == 1 && $1 == --native-offline-check ]]; then
    exec -c /usr/bin/python3 -I -B "$base/native/run.py"
fi
if [[ $# == 1 && $1 == --native-offline-interrupt-check ]]; then
    exec -c /usr/bin/python3 -I -B "$base/native/run.py" --interrupt-check
fi
if [[ $# -gt 0 && $1 == --native-window-rewind ]]; then
    exec /usr/bin/python3 -I -B "$base/native/run.py" "$@"
fi
exec /usr/bin/python3 -I -B "$base/review.py" "$@"
