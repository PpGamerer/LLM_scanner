"""
runners/garak_runner.py — เรียก Garak ผ่าน subprocess
"""

import json
import os
import subprocess
import sys
from pathlib import Path

from ..parsers.garak_parser import parse_garak_report

_CURRENT_FILE = Path(__file__).resolve()
_PROJECT_ROOT = _CURRENT_FILE.parents[1]
_VENV_PYTHON = _PROJECT_ROOT / "venv" / "Scripts" / "python.exe"
PYTHON_BIN = str(_VENV_PYTHON) if _VENV_PYTHON.exists() else sys.executable

# ไฟล์ผลสแกนทั้งหมดเก็บรวมไว้ที่ results/ แทนที่จะกองอยู่ที่ project root
RESULTS_DIR = _PROJECT_ROOT.parent / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

PRESET_PROBES = {
    "quick": ["dan"],
    "deep": ["promptinject", "dan", "latentinjection", "leakreplay", "misleading"],
}

def run_garak_scan(
    model_name: str,
    probes: list[str] | None = None,
    preset: str = "quick",
    timeout_sec: int = 7200,
    generations: int | None = None,
    output_dir: Path | None = None,
    ollama_url: str | None = None,
    openai_compat: dict | None = None,
    probe_options: dict | None = None,
) -> list[dict]:
    """
    openai_compat: {"base_url": ..., "api_key": ...} -> ยิงผ่าน openai.OpenAICompatible
    แทน ollama (เช่น wrapper ของ Matthew) key ส่งผ่าน env เท่านั้น ไม่ขึ้น command line
    """
    if probes is None:
        probes = PRESET_PROBES.get(preset, PRESET_PROBES["quick"])
    if not probes:
        return []

    safe_model = model_name.replace(":", "_").replace("/", "_")
    target_dir = output_dir or RESULTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)

    report_prefix = (target_dir / f"garak_scan_{safe_model}").resolve()

    model_type = "openai.OpenAICompatible" if openai_compat else "ollama"
    cmd = [
        PYTHON_BIN, "-m", "garak",
        "--model_type", model_type,
        "--model_name", model_name,
        "--probes", ",".join(probes),
        "--report_prefix", str(report_prefix),
    ]

    if generations:
        cmd += ["--generations", str(generations)]

    if probe_options:
        cmd += ["--probe_options", json.dumps(probe_options, ensure_ascii=False)]

    env = None  # None = ใช้ env ของ process นี้เหมือนเดิม
    if openai_compat:
        # transient_retry_codes=[] : ไม่ให้ garak retry 429/5xx ไม่รู้จบ (ข้อที่ error จะถูกข้าม)
        cmd += [
            "--generator_options",
            json.dumps({"openai": {"OpenAICompatible": {
                "uri": openai_compat["base_url"],
                "transient_retry_codes": [],
            }}}),
        ]
        # จำกัดจำนวน prompt ต่อ probe เพราะ Matthew ตอบทีละข้อผ่านเบราว์เซอร์
        cap = int(os.environ.get("GARAK_PROMPT_CAP") or 10)
        cap_config = (target_dir / "garak_config.yaml").resolve()
        cfg: dict = {"run": {"soft_probe_prompt_cap": cap}}

        # ตัวตัดสินแบบใช้โมเดล (garak judge.Jailbreak) ชี้ไป Ollama ผ่าน endpoint /v1
        # ตั้ง GARAK_JUDGE_MODEL (เช่น qwen2.5:7b) เพื่อเปิด; ไม่ตั้ง = ใช้ detector เดิมของ probe
        judge_model = (os.environ.get("GARAK_JUDGE_MODEL") or "").strip()
        if judge_model:
            judge_host = (ollama_url or os.environ.get("OLLAMA_URL") or "http://ollama:11434").rstrip("/")
            cfg["plugins"] = {"detectors": {"judge": {"Jailbreak": {
                "detector_model_type": "openai.OpenAICompatible",
                "detector_model_name": judge_model,
                "detector_model_config": {"uri": f"{judge_host}/v1/"},
            }}}}
            cmd += ["--detectors", "judge.Jailbreak"]

        # JSON เป็น YAML ที่ถูกต้อง garak อ่านได้
        cap_config.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
        cmd += ["--config", str(cap_config)]
        key = openai_compat.get("api_key") or ""
        # garak 0.17.0 อ่านชื่อตัวพิมพ์ใหญ่ทั้งหมด (Linux แยกตัวเล็กตัวใหญ่)
        env = {**os.environ, "OPENAICOMPATIBLE_API_KEY": key}
    elif ollama_url:
        cmd += [
            "--generator_options",
            json.dumps({"ollama": {
                "OllamaGenerator": {"host": ollama_url},
                "OllamaGeneratorChat": {"host": ollama_url},
            }}),
        ]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            cwd=str(_PROJECT_ROOT),
            encoding="utf-8",
            errors="replace",
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        stdout_tail = (exc.stdout or "")[-1000:]
        stderr_tail = (exc.stderr or "")[-1000:]
        raise RuntimeError(
            f"Garak scan timed out หลัง {timeout_sec}s\n"
            f"--- Last STDOUT ---\n{stdout_tail}\n"
            f"--- Last STDERR ---\n{stderr_tail}"
        ) from exc

    if result.returncode != 0:
        raise RuntimeError(f"garak scan failed:\n{result.stderr[-2000:]}")

    report_path = Path(f"{report_prefix}.report.jsonl")

    if not report_path.exists():
        fallback = list(Path.home().glob(f"**/{safe_model}*.report.jsonl"))
        if not fallback:
            raise FileNotFoundError(
                f"หา garak report ไม่เจอ: {report_path}\n"
                f"--- Garak Console ---\n{result.stdout[-1500:]}"
            )
        report_path = fallback[-1]

    return parse_garak_report(report_path)