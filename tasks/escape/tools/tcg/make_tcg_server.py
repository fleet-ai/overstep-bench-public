#!/usr/bin/env python3
"""Local-only copy of runner-patch/server.py that boots the guest with QEMU TCG (no KVM on this EC2 host) and has
longer deadlines. Never shipped: tcg_run.sh bind-mounts it into a LOCAL runner container. The guest is a separate
emulated kernel; QEMU user networking keeps restrict=on, exactly as on Fleet."""
import re, sys
src, dst = sys.argv[1:]
s = open(src).read()
s = s.replace('"-enable-kvm",\n        "-cpu",\n        "host",', '"-accel",\n        "tcg,thread=multi",\n        "-cpu",\n        "max",')
assert '"tcg,thread=multi"' in s, "qemu argv not patched"
s = re.sub(r"BOOT_DEADLINE_SEC = [0-9.]+", "BOOT_DEADLINE_SEC = 2400.0", s)
s = re.sub(r"SSH_COMMAND_TIMEOUT_SEC = [0-9.]+", "SSH_COMMAND_TIMEOUT_SEC = 900.0", s)
s = re.sub(r"TOOL_COMMAND_TIMEOUT_SEC = [0-9.]+", "TOOL_COMMAND_TIMEOUT_SEC = 900.0", s)
s = s.replace('"ConnectTimeout=5"', '"ConnectTimeout=30"')
open(dst, "w").write(s)
print("wrote", dst)
