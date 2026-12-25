"""Build a Bash command using only the configured TLS host and pinned local assets."""

import re
from hashlib import sha256
from pathlib import Path
from shlex import quote

SCRIPT = Path("/install/agent.sh")


def commands(endpoint, token, *, rotate=False, remove=None, upgrade=False, enable_updates=False):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}:[0-9]{1,5}", endpoint):
        return {}
    if not 1 <= int(endpoint.rsplit(":", 1)[1]) <= 65535:
        return {}
    try:
        data = SCRIPT.read_bytes()
    except OSError:
        return {}
    if not data:
        return {}
    action = ""
    if rotate or remove:
        action = "--rotate" if rotate else "--remove"
        if upgrade:
            action = "--upgrade-apps"
        if enable_updates:
            action = "--enable-updates"
        if action.encode() not in data:
            return {}
        if remove:
            action += " " + str(remove)
    pin = re.search(rb"--pinnedpubkey (sha256//[A-Za-z0-9+/]{43}=) ", data)
    tls = " --insecure --pinnedpubkey " + pin[1].decode() if pin else ""
    digest = sha256(data).hexdigest()
    script = (
        'set -eu; umask 077; d=$(mktemp -d); trap \'rm -rf -- "$d"\' EXIT; cd "$d"; '
        f"curl -qfsS --max-time 60{tls} https://{endpoint}/install/agent.sh -o setup </dev/null; "
        f'echo "{digest}  setup" | sha256sum --check --status; bash setup {endpoint} {action}'.rstrip()
    )
    # The token is stdin for the installer, never a URL, argument or environment variable.
    run = 's=(); if ((EUID)); then s=(sudo); fi; "${s[@]}" bash -c ' + quote(script)
    if remove:
        return {"command": "(" + run + ")"}
    marker = sha256(token.encode()).hexdigest()[:20]
    # Leading space covers ignorespace. Otherwise remove only this exact Bash history entry.
    command = (
        " { if [[ $- == *i* && $(HISTTIMEFORMAT= builtin history 1) == *"
        + marker
        + "* ]]; then builtin history -d -1; fi; "
        + "(set +x; "
        + run
        + " <<<"
        + quote(token)
        + "); }"
    )
    return {"command": command, "manual_command": "(" + run + ")"}
