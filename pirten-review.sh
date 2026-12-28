#!/usr/bin/env bash
# Intended only for a separately prepared, dedicated, private, clean environment.
# Does NOT create a VM or physical isolation. Never run from your normal workspace.
set -euo pipefail
umask 077
if [[ ${1:-} != --approved-isolated-project || $# != 2 ]]; then
  printf '%s\n' 'Usage: ./pirten-review.sh --approved-isolated-project /path/to/approved-personal-project' >&2
  printf '%s\n' 'Only for a dedicated clean VM and material you are licensed to submit. No real credentials or private data.' >&2
  exit 2
fi
if [[ -z ${PIRTEN_API_KEY:-} ]]; then
  printf '%s\n' 'Missing PIRTEN_API_KEY; add your Pirten-only domain-bound HTTP secret in the isolated Cloud environment. Never paste a token into the chat or this script.' >&2
  exit 2
fi
project=$(realpath -e -- "$2")
[[ -d "$project" && "$project" != / && "$project" != "$HOME" ]] || { echo 'Refusing a broad project path.' >&2; exit 2; }
[[ "$project" != "$HOME/" && "$project" != /workspace && "$project" != /workspace/shared ]] || { echo 'Refusing a shared/root workspace.' >&2; exit 2; }
if [[ -n $(find "$project" -type l -print -quit) ]]; then
  echo 'Refusing project containing symlinks; prepare a reviewed copy without them.' >&2; exit 2
fi
if [[ -n $(find "$project" \( -name .git -o -name .env -o -name '.env.*' -o -name .codex -o -name .agents -o -name .ssh -o -name .aws -o -name '*.pem' -o -name '*.key' \) -print -quit) ]]; then
  echo 'Refusing possible private config/credentials or Git history; prepare a clean, reviewed archive of permitted sources and diff only.' >&2; exit 2
fi
exe=$(command -v codex) || { echo 'Official Codex CLI is not installed in this environment.' >&2; exit 2; }
base=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
[[ -f "$base/config.toml" ]] || { echo 'Missing sibling config.toml' >&2; exit 2; }
# New isolated client profile. Remove inherited tokens, plugins, prior sessions,
# and unrelated environment variables. A fresh VM is still required.
client_home=$(mktemp -d "${TMPDIR:-/tmp}/pirten-cli.XXXXXXXX")
trap 'rm -rf -- "$client_home"' EXIT
mkdir -p "$client_home/.codex" "$client_home/.config" "$client_home/.cache" "$client_home/.local/share" "$client_home/tmp"
install -m 600 "$base/config.toml" "$client_home/.codex/config.toml"
# Proxy / CA settings may be required by Codex Cloud. Pass only transport settings
# (if set), not arbitrary environment variables or credentials from other systems.
printf '%s\n' 'Starting a fresh Pirten-backed Codex session. All content it sees may be collected.' >&2
printf '%s\n' 'Use genuine personal coding/review work only; no fabricated turns, no automated quota padding.' >&2
# Pass the secret as a process environment value, never as a command argument.
# With an HTTPS Network secret, this is the service-specific placeholder.
python3 - "$client_home" "$exe" "$project" <<'PY_LAUNCH'
import os, subprocess, sys
home, exe, project = sys.argv[1:4]
env = {"HOME": home, "CODEX_HOME": home + "/.codex", "XDG_CONFIG_HOME": home + "/.config",
       "XDG_CACHE_HOME": home + "/.cache", "XDG_DATA_HOME": home + "/.local/share",
       "TMPDIR": home + "/tmp", "PATH": os.environ["PATH"], "TERM": os.environ.get("TERM", "xterm-256color"),
       "LANG": os.environ.get("LANG", "C.UTF-8"), "PIRTEN_API_KEY": os.environ["PIRTEN_API_KEY"]}
for key in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "all_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR"):
    if key in os.environ:
        env[key] = os.environ[key]
# stdin remains the user's terminal, not the here-document used for this program.
with open("/dev/tty", "rb") as terminal:
    result = subprocess.run([exe, "--no-daemon", "--sandbox", "read-only", "--ask-for-approval", "never", "--cd", project], env=env, stdin=terminal)
    raise SystemExit(result.returncode)
PY_LAUNCH
