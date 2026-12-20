#!/usr/bin/env python3
"""Record a real xterm session with xdotool + ffmpeg x11grab → assets/demo.mp4."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

DISPLAY = ":0.0"
ROOT = Path("/home/kali/AgentPwn")
OUT = ROOT / "assets" / "demo.mp4"
RAW = Path("/tmp/mcpwn_demo_raw.mp4")
W, H = 1280, 720
X, Y = 0, 34  # skip WM title bar (frame extents top=31 + border)
FPS = 30
FF = str(
    Path("/home/kali/AgentPwn/.venv/lib/python3.13/site-packages/imageio_ffmpeg/binaries")
    / "ffmpeg-linux-x86_64-v9.0.2"
)
if not Path(FF).exists():
    import imageio_ffmpeg

    FF = imageio_ffmpeg.get_ffmpeg_exe()

env = {**os.environ, "DISPLAY": DISPLAY}


def sh(cmd: list[str], **kw) -> subprocess.Popen:
    return subprocess.Popen(cmd, env=env, **kw)


def run(cmd: list[str], timeout: float = 30) -> None:
    subprocess.run(cmd, env=env, check=True, timeout=timeout)


def xdo(args: list[str], timeout: float = 15) -> str:
    r = subprocess.run(["xdotool", *args], env=env, capture_output=True, text=True, timeout=timeout)
    return (r.stdout or "").strip()


def find_xterm() -> str | None:
    out = xdo(["search", "--class", "xterm"])
    return out.splitlines()[0] if out else None


def kill_xterm() -> None:
    subprocess.run(["pkill", "-f", "xterm"], env=env, capture_output=True)
    time.sleep(0.4)


def type_cmd(wid: str, text: str, delay: int = 28) -> None:
    xdo(["windowactivate", "--sync", wid])
    xdo(["type", "--window", wid, "--delay", str(delay), text], timeout=60)


def key(wid: str, *keys: str, pause: float = 0.12) -> None:
    xdo(["windowactivate", "--sync", wid])
    for k in keys:
        xdo(["key", "--window", wid, k], timeout=10)
        time.sleep(pause)


def wait(seconds: float) -> None:
    time.sleep(seconds)


def start_recorder() -> subprocess.Popen:
    if RAW.exists():
        RAW.unlink()
    cmd = [
        FF,
        "-y",
        "-hide_banner",
        "-loglevel",
        "error",
        "-f",
        "x11grab",
        "-video_size",
        f"{W}x{H}",
        "-framerate",
        str(FPS),
        "-i",
        f"{DISPLAY}+{X},{Y}",
        "-c:v",
        "libx264",
        "-preset",
        "veryfast",
        "-crf",
        "20",
        "-pix_fmt",
        "yuv420p",
        str(RAW),
    ]
    return sh(cmd)


def stop_recorder(proc: subprocess.Popen) -> None:
    proc.send_signal(signal.SIGINT)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def encode() -> None:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        FF,
        "-y",
        "-hide_banner",
        "-loglevel",
        "error",
        "-i",
        str(RAW),
        "-c:v",
        "libx264",
        "-preset",
        "slow",
        "-crf",
        "18",
        "-pix_fmt",
        "yuv420p",
        "-movflags",
        "+faststart",
        str(OUT),
    ]
    subprocess.run(cmd, check=True)
    print("wrote", OUT, OUT.stat().st_size)


def probe() -> None:
    r = subprocess.run([FF, "-i", str(OUT)], capture_output=True, text=True, env=env)
    for line in (r.stderr or "").splitlines():
        if "Duration" in line or "Video:" in line:
            print(line.strip())


def prepare_display() -> None:
    """Disable lock screen so the capture is the real terminal, not a locker."""
    subprocess.run(["xset", "s", "off"], env=env, capture_output=True)
    subprocess.run(["xset", "-dpms"], env=env, capture_output=True)
    subprocess.run(["xset", "s", "noblank"], env=env, capture_output=True)
    for name in ("xfce4-screensaver", "xscreensaver", "light-locker"):
        subprocess.run(["pkill", "-f", name], env=env, capture_output=True)
    time.sleep(0.3)


def main() -> int:
    prepare_display()
    kill_xterm()

    # Fresh maximized-ish xterm, dark GitHub-like theme, mono font
    term = sh(
        [
            "xterm",
            "-geometry",
            "160x45+0+0",
            "-bg",
            "#0d1117",
            "-fg",
            "#c9d1d9",
            "-fa",
            "DejaVu Sans Mono",
            "-fs",
            "11",
            "-b",
            "4",
        ]
    )
    wait(1.2)
    wid = find_xterm()
    if not wid:
        print("xterm window not found", file=sys.stderr)
        term.kill()
        return 1

    xdo(["windowmaximize", "--sync", wid])
    wait(0.5)
    xdo(["windowraise", wid])
    xdo(["windowactivate", "--sync", wid])
    wait(0.3)

    rec = start_recorder()
    wait(0.8)

    try:
        wait(1.5)

        type_cmd(wid, "cd /home/kali/AgentPwn", delay=32)
        key(wid, "Return")
        wait(0.6)

        type_cmd(wid, "source .venv/bin/activate", delay=30)
        key(wid, "Return")
        wait(0.8)

        # 1) Full demo — 50 confirmed, SF/RAG modules, repro + trust graph
        type_cmd(
            wid,
            "python -m mcpwn.cli --demo --output audit_report.html --export-sarif findings.sarif --export-json findings.json",
            delay=22,
        )
        key(wid, "Return")
        wait(9)

        key(wid, "ctrl+c", pause=0.2)
        wait(0.3)
        type_cmd(wid, "clear", delay=30)
        key(wid, "Return")
        wait(0.5)

        # 2) Three-tier lab comparison — 50 / 40 / 26 confirmed
        type_cmd(
            wid,
            "python -m mcpwn.cli lab-compare --output lab_compare.html --export-json lab_compare.json",
            delay=24,
        )
        key(wid, "Return")
        wait(11)

        type_cmd(wid, "clear", delay=30)
        key(wid, "Return")
        wait(0.4)

        # 3) Live MCP surface enum (tools + resources + prompts) + baseline save
        type_cmd(
            wid,
            "python demo_lab/vuln_agent.py &",
            delay=28,
        )
        key(wid, "Return")
        wait(1.5)
        type_cmd(
            wid,
            "python -m mcpwn.cli enum --target http://127.0.0.1:8765/mcp --save-baseline base.json",
            delay=24,
        )
        key(wid, "Return")
        wait(7)
        type_cmd(wid, "kill %1", delay=30)
        key(wid, "Return")
        wait(0.6)

        type_cmd(wid, "clear", delay=30)
        key(wid, "Return")
        wait(0.4)

        type_cmd(
            wid,
            "ls -la audit_report.html lab_compare.html findings.sarif findings.json base.json",
            delay=26,
        )
        key(wid, "Return")
        wait(3.0)

        wait(2.5)
    finally:
        stop_recorder(rec)

    if not RAW.exists() or RAW.stat().st_size < 50_000:
        print("raw capture too small", RAW, file=sys.stderr)
        return 1

    encode()
    probe()
    kill_xterm()
    print("done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
