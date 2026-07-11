#!/usr/bin/env python3
"""
grind.py — autonomous ELO grind loop for minions-in-16k.

Runs until a STOP_GRIND file exists in the script's directory.
Logs to grind.log in the same directory.

Launch detached:
    nohup python3 grind.py >/dev/null 2>&1 &
"""

import json
import logging
import os
import re
import subprocess
import sys
import time
from pathlib import Path

# ── Paths & constants ─────────────────────────────────────────────────────────

SCRIPT_DIR    = Path(__file__).parent.resolve()
STOP_FILE     = SCRIPT_DIR / "STOP_GRIND"
LOG_FILE      = SCRIPT_DIR / "grind.log"
BOT_BIN       = SCRIPT_DIR / "bot/target/debug/minions-bot"
AUTH_TOKEN_F  = Path(os.environ.get("MINIONS_TOKEN_DIR","./.secrets")) / "authToken.txt"
TEAM_TOKEN_F  = Path(os.environ.get("MINIONS_TOKEN_DIR","./.secrets")) / "teamToken.txt"
INSTANCE_JSON = Path(os.environ.get("MINIONS_TOKEN_DIR","./.secrets")) / "minions_instance.json"

API_BASE      = "https://ctf.sekai.team"
INSTANCE_URL  = f"{API_BASE}/api/v2/integrations/challs/game_minions-in-16k/instance"
LOGIN_URL     = f"{API_BASE}/api/v1/auth/login"

BOT_NAMES     = ["minion0", "minion1", "minion2", "minion3"]
REMOTE        = "m.instancer.sekai.team:1337"

# ── Logging setup ─────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE),
    ],
)
log = logging.getLogger("grind")

# ── Auth helpers ──────────────────────────────────────────────────────────────

def read_token(path: Path) -> str:
    return path.read_text().strip()

def curl_api(method: str, url: str, token: str, body: dict | None = None) -> tuple[int, dict]:
    """Execute a curl API call. Returns (http_status_code, parsed_json)."""
    cmd = [
        "curl", "-s", "-w", "\n__STATUS__%{http_code}",
        "-X", method,
        "-H", f"Authorization: Bearer {token}",
        "-H", "Content-Type: application/json",
        "-H", "Accept: application/json",
    ]
    if body is not None:
        cmd += ["-d", json.dumps(body)]
    cmd.append(url)
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    output = result.stdout
    # Extract status code from sentinel
    status_code = 200
    if "\n__STATUS__" in output:
        parts = output.rsplit("\n__STATUS__", 1)
        output = parts[0]
        try:
            status_code = int(parts[1].strip())
        except ValueError:
            pass
    try:
        data = json.loads(output.strip()) if output.strip() else {}
    except json.JSONDecodeError:
        data = {"_raw": output.strip()}
    return status_code, data

def refresh_auth() -> str:
    """Re-login and save new auth token. Returns new bearer token."""
    team_token = read_token(TEAM_TOKEN_F)
    body = {"teamToken": team_token}
    cmd = [
        "curl", "-s",
        "-X", "POST",
        "-H", "Content-Type: application/json",
        "-d", json.dumps(body),
        LOGIN_URL,
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    data = json.loads(result.stdout)
    token = (data.get("data") or {}).get("token") or (data.get("data") or {}).get("authToken") or data.get("token")
    if not token:
        raise RuntimeError(f"login response missing token: {data}")
    AUTH_TOKEN_F.write_text(token)
    log.info("auth refreshed")
    return token

def api_request(method: str, url: str, body: dict | None = None, *, retries: int = 3) -> dict:
    """Make an authenticated API request via curl, re-authing on 401."""
    for attempt in range(retries):
        token = read_token(AUTH_TOKEN_F)
        status, data = curl_api(method, url, token, body)
        if status == 401 and attempt < retries - 1:
            log.warning("401 from API — refreshing auth")
            refresh_auth()
            continue
        if status not in (200, 201, 202):
            raise RuntimeError(f"HTTP {status} from {url}: {json.dumps(data)[:200]}")
        return data
    raise RuntimeError(f"api_request exhausted retries for {url}")

# ── Instance management ───────────────────────────────────────────────────────

def launch_instance() -> dict:
    """PUT /instance to create a new instance. Returns the response data."""
    log.info("launching new instance")
    resp = api_request("PUT", INSTANCE_URL, {})
    # Save for reference
    INSTANCE_JSON.write_text(json.dumps(resp, indent=2))
    return resp

def get_instance() -> dict:
    """GET /instance to check current status."""
    return api_request("GET", INSTANCE_URL)

def parse_slots(resp: dict) -> list[dict]:
    """Extract up to 4 unique slots from instance response.

    Each slot = {remote, instance_id, key}.
    The server returns 8 endpoints (2 variants per slot); we deduplicate by instance_id.
    """
    endpoints = (resp.get("data") or {}).get("endpoints") or []
    seen_ids: set[str] = set()
    slots = []
    for ep in endpoints:
        text = ep.get("text", "")
        m_id  = re.search(r"--instance-id\s+(\S+)", text)
        m_key = re.search(r"--key\s+(\S+)", text)
        m_rem = re.search(r"--remote\s+(\S+)", text)
        if not (m_id and m_key):
            continue
        iid = m_id.group(1)
        if iid in seen_ids:
            continue
        seen_ids.add(iid)
        slots.append({
            "remote": m_rem.group(1) if m_rem else REMOTE,
            "instance_id": iid,
            "key": m_key.group(1),
        })
        if len(slots) >= 4:
            break
    return slots

def wait_for_running(max_wait: int = 60) -> dict:
    """Poll until instance status = running. Returns the response."""
    deadline = time.time() + max_wait
    while time.time() < deadline:
        try:
            resp = get_instance()
            status = (resp.get("data") or {}).get("status", "")
            log.info(f"instance status={status}")
            if status == "running":
                return resp
        except Exception as e:
            log.warning(f"poll error: {e}")
        time.sleep(5)
    raise RuntimeError("instance did not become running in time")

# ── Bot process management ────────────────────────────────────────────────────

def start_bot(slot: dict, name: str) -> subprocess.Popen:
    cmd = [
        str(BOT_BIN),
        "--remote",      slot["remote"],
        "--instance-id", slot["instance_id"],
        "--key",         slot["key"],
        "--name",        name,
    ]
    log.info(f"starting bot: name={name} instance_id={slot['instance_id'][:8]}...")
    # Redirect bot output to a per-bot log file
    bot_log = SCRIPT_DIR / f"bot_{name}.log"
    fh = open(bot_log, "a")
    proc = subprocess.Popen(
        cmd,
        stdout=fh,
        stderr=fh,
        close_fds=True,
    )
    log.info(f"  bot pid={proc.pid}")
    return proc

def stop_bots(procs: list[subprocess.Popen]) -> None:
    for p in procs:
        if p.poll() is None:
            try:
                p.terminate()
            except Exception:
                pass
    for p in procs:
        try:
            p.wait(timeout=5)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass
    log.info(f"stopped {len(procs)} bots")

def all_dead(procs: list[subprocess.Popen]) -> bool:
    return all(p.poll() is not None for p in procs)

# ── Main grind loop ───────────────────────────────────────────────────────────

def should_stop() -> bool:
    return STOP_FILE.exists()

def grind() -> None:
    log.info("=== grind.py starting ===")
    if not BOT_BIN.exists():
        log.error(f"bot binary not found at {BOT_BIN}; run `cargo build` in bot/")
        sys.exit(1)

    cycle = 0
    while not should_stop():
        cycle += 1
        log.info(f"--- cycle {cycle} ---")

        # Launch instance
        try:
            launch_instance()
        except Exception as e:
            log.error(f"launch_instance failed: {e}")
            time.sleep(30)
            continue

        # Wait for it to be running
        try:
            resp = wait_for_running(max_wait=90)
        except Exception as e:
            log.error(f"wait_for_running failed: {e}")
            time.sleep(15)
            continue

        # Parse slots
        slots = parse_slots(resp)
        if not slots:
            log.error("no slots parsed from instance response!")
            log.error(f"response: {json.dumps(resp)[:500]}")
            time.sleep(30)
            continue
        log.info(f"got {len(slots)} slots")

        # Estimate time left
        time_left_ms = (resp.get("data") or {}).get("timeLeftMilliseconds", 300_000)
        expire_at = time.time() + time_left_ms / 1000.0
        log.info(f"instance expires in {time_left_ms/1000:.0f}s")

        # Start bots
        procs = []
        for i, slot in enumerate(slots):
            name = BOT_NAMES[i] if i < len(BOT_NAMES) else f"minion{i}"
            try:
                p = start_bot(slot, name)
                procs.append(p)
            except Exception as e:
                log.error(f"failed to start bot {i}: {e}")

        if not procs:
            log.error("no bots started; skipping cycle")
            time.sleep(15)
            continue

        # Monitor until instance expires or all bots die or stop file appears
        check_interval = 10
        while time.time() < expire_at - 15:
            if should_stop():
                log.info("STOP_GRIND detected — shutting down")
                stop_bots(procs)
                return
            if all_dead(procs):
                log.warning("all bots died early; ending cycle")
                break
            time.sleep(check_interval)

        # Cycle end: kill bots, wait a moment, then relaunch
        stop_bots(procs)
        if should_stop():
            return
        # Brief pause before next instance (avoid hammering the API)
        log.info("cycle complete — waiting 5s before next instance")
        time.sleep(5)

    log.info("=== grind.py stopped (STOP_GRIND found) ===")

if __name__ == "__main__":
    grind()
