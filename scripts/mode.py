"""Đổi chế độ: python scripts/mode.py baseline|mitigated [CỜ=true|false ...]

Ghi MODE vào .env, cờ ghi đè vào config/override.env, rồi để Compose dựng lại đúng dịch vụ bị đổi cờ.
"""
import os
import re
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVICES = ["document-api", "approval-api", "webhook-receiver", "kong", "opa", "alerter"]


def switch(mode, overrides=()):
    if mode not in ("baseline", "mitigated"):
        raise SystemExit("MODE phải là baseline hoặc mitigated")
    known = set(re.findall(r"^(\w+)=", open(f"{ROOT}/config/flags.{mode}.env").read(), re.M))
    for o in overrides:
        if not re.fullmatch(r"\w+=(true|false|\d+)", o) or o.split("=")[0] not in known:
            raise SystemExit(f"Cờ không hợp lệ: {o}")
    env = open(f"{ROOT}/.env").read()
    # Ghi tại chỗ để giữ quyền 0600 và chủ sở hữu của .env
    with open(f"{ROOT}/.env", "w") as f:
        f.write(re.sub(r"^MODE=.*$", f"MODE={mode}", env, flags=re.M))
    with open(f"{ROOT}/config/override.env", "w") as f:
        f.write("".join(o + "\n" for o in overrides))
    t = time.time()
    p = subprocess.run(["docker", "compose", "up", "-d", "--no-build", "--wait", "--wait-timeout", "120", *SERVICES],
                       cwd=ROOT, env={**os.environ, "MODE": mode, "PWD": ROOT}, capture_output=True, text=True)
    if p.returncode:
        raise SystemExit("compose lỗi:\n" + p.stderr[-2000:])
    print(f"chế độ {mode} {' '.join(overrides)} sẵn sàng sau {time.time() - t:.1f}s", flush=True)


if __name__ == "__main__":
    switch(sys.argv[1], sys.argv[2:])
