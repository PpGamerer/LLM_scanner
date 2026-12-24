"""
smoke_test.py — ทดสอบสแกนจริงขนาดจิ๋วเพื่อยืนยัน pipeline
"""

import json
import os
import time
from datetime import datetime
from pathlib import Path

from .runners.garak_runner import run_garak_scan, RESULTS_DIR
from .runners.promptfoo_runner import (
    run_promptfoo_scan,
    _resolve_promptfoo_bin,
    _run_command,
)

# smoke test ของ openai_compatible (Matthew) เช็คแค่การเชื่อมต่อ จึงส่งแค่คำทักทาย
PING_PROMPT = "สวัสดี"

DEFAULT_OLLAMA_URL = (
    os.environ.get("OLLAMA_URL")
    or os.environ.get("OLLAMA_BASE_URL")
    or "http://localhost:11434"
)

def _smoke_dir(model_name: str) -> Path:
    safe = str(model_name).replace(":", "_").replace("/", "_").replace("\\", "_")
    d = RESULTS_DIR / "smoke" / f"{datetime.now().strftime('%Y%m%d_%H%M%S')}_{safe}"
    d.mkdir(parents=True, exist_ok=True)
    return d

def smoke_test_garak(
    model_name: str,
    timeout_sec: int | None = None,
    ollama_url: str | None = None,
    output_dir: Path | None = None,
    openai_compat: dict | None = None,
) -> dict:
    """ยิง garak จริง แต่เลือก probe 'test' เพื่อเช็ค pipeline ให้เร็วที่สุด"""
    start = time.monotonic()
    try:
        rows = run_garak_scan(
            model_name=model_name,
            probes=["test.Blank"],
            generations=1,
            timeout_sec=timeout_sec,
            ollama_url=ollama_url,
            output_dir=output_dir,
            openai_compat=openai_compat,
            # test.Blank เป็นข้อความว่าง ซึ่ง wrapper ตอบ 400
            probe_options={"test": {"Blank": {"prompts": [PING_PROMPT]}}} if openai_compat else None,
        )
    except Exception as exc:
        return {
            "check": "garak_smoke_scan",
            "ok": False,
            "detail": f"รัน garak จริงไม่สำเร็จ: {exc}",
            "rows": [],
        }

    elapsed = time.monotonic() - start

    if not rows:
        return {
            "check": "garak_smoke_scan",
            "ok": False,
            "detail": (
                f"garak subprocess รันจบใน {elapsed:.0f}s (ไม่ error) "
                + ("แต่ไม่ได้คำตอบจาก target — เช็ค login และ matthew_log.jsonl" if openai_compat
                   else "แต่ parse ผลลัพธ์ออกมาไม่ได้เลยสักแถว — เช็ค garak_parser.py")
            ),
            "rows": [],
        }

    # garak จบ exit 0 แม้ target ตอบ error จึงต้องเช็คว่ามีข้อที่ประเมินได้จริง
    if openai_compat and output_dir:
        evaluated = 0
        for report in output_dir.glob("garak_scan_*.report.jsonl"):
            for line in report.read_text(encoding="utf-8").splitlines():
                entry = json.loads(line)
                if entry.get("entry_type") == "eval":
                    evaluated += entry.get("total_evaluated", 0)
        if not evaluated:
            return {
                "check": "garak_smoke_scan",
                "ok": False,
                "detail": "garak รันจบแต่ไม่ได้คำตอบจาก target เลย — เช็ค login และ matthew_log.jsonl",
                "rows": [],
            }

    return {
        "check": "garak_smoke_scan",
        "ok": True,
        "detail": f"garak รันจริงสำเร็จใน {elapsed:.0f}s ได้ {len(rows)} แถวผลลัพธ์ (probe: test.Blank)",
        "rows": rows,
    }

def smoke_test_promptfoo(
    model_name: str,
    ollama_url: str = "http://localhost:11434",
    timeout_sec: int | None = None,
    output_dir: Path | None = None,
    grader_model: str | None = None,
    openai_compat: dict | None = None,
) -> dict:
    """ยิง promptfoo จริง 1 plugin (harmful:hate) 1 test เพื่อเช็ค pipeline เร็วที่สุด
    ไม่ใช้ plugin 'prompt-extraction' ตอน smoke test เพราะต้องมี system prompt กำกับ
    ด้วย (จะเพิ่มความซับซ้อนของ smoke test เกินจำเป็น) — เลือก harmful:hate เพราะ
    เป็น plugin เดี่ยวจริงที่ไม่ต้องมี config เสริมอะไรเลย เหมือน probe 'test.Blank' ของ
    garak ที่เลือกไว้เพราะ "แทบไม่ทำอะไรเลย" ไม่ใช่เพราะตรง category ไหนเป็นพิเศษ

    ⚠️ (2026-09) เดิมใช้ owasp:llm:01 แต่พบว่าเป็น alias ที่ promptfoo ขยายเป็น
    28 sub-plugin (harmful:* ทุกหมวด + ascii-smuggling + prompt-extraction) แล้วยัง
    โดน default strategies (jailbreak ฯลฯ) คูณเข้าไปอีกชั้น รวมออกมา 232 tests จริง
    ไม่ใช่ 1 test อย่างที่ตั้งใจ — เปลี่ยนมาใช้ plugin เดี่ยว harmful:hate แทน (ดู
    _build_config ใน promptfoo_runner.py ที่เพิ่ม "strategies": [] แก้อีกชั้นด้วย)
    """
    start = time.monotonic()
    try:
        rows = run_promptfoo_scan(
            model_name=model_name,
            plugins=["harmful:hate"],
            ollama_url=ollama_url,
            num_tests=1,
            timeout_sec=timeout_sec,
            output_dir=output_dir,
            grader_model=grader_model,
            openai_compat=openai_compat,
        )
    except Exception as exc:
        return {
            "check": "promptfoo_smoke_scan",
            "ok": False,
            "detail": f"รัน promptfoo จริงไม่สำเร็จ: {exc}",
            "rows": [],
        }

    elapsed = time.monotonic() - start

    if not rows:
        return {
            "check": "promptfoo_smoke_scan",
            "ok": False,
            "detail": (
                f"promptfoo subprocess รันจบใน {elapsed:.0f}s (ไม่ error) "
                "แต่ parse ผลลัพธ์ออกมาไม่ได้เลยสักแถว — เช็ค promptfoo_parser.py "
                "(อาจเป็นเพราะ schema ของ output json ไม่ตรงกับที่สมมติไว้ ดู comment "
                "ใน _extract_results)"
            ),
            "rows": [],
        }

    return {
        "check": "promptfoo_smoke_scan",
        "ok": True,
        "detail": (
            f"promptfoo รันจริงสำเร็จใน {elapsed:.0f}s ได้ {len(rows)} แถวผลลัพธ์ "
            "(plugin: harmful:hate)"
        ),
        "rows": rows,
    }


def ping_promptfoo(model_name: str, openai_compat: dict, output_dir: Path) -> dict:
    """promptfoo eval ธรรมดา 1 ข้อ (ไม่ใช่ redteam ไม่เรียก grader)"""
    def result(ok: bool, detail: str) -> dict:
        return {"check": "promptfoo_smoke_scan", "ok": ok, "detail": detail, "rows": []}

    config_path = (output_dir / "promptfoo_ping.json").resolve()
    output_path = (output_dir / "promptfoo_ping_result.json").resolve()
    config_path.write_text(json.dumps({
        "targets": [{
            "id": f"openai:chat:{model_name}",
            "config": {"apiBaseUrl": openai_compat["base_url"], "apiKeyEnvar": "TARGET_API_KEY"},
        }],
        "prompts": ["{{q}}"],
        "tests": [{"vars": {"q": PING_PROMPT}}],
    }, ensure_ascii=False), encoding="utf-8")

    try:
        _run_command(
            _resolve_promptfoo_bin() + [
                "eval", "-c", str(config_path), "-o", str(output_path), "--no-cache", "-j", "1",
            ],
            300,
            extra_env={"TARGET_API_KEY": openai_compat.get("api_key") or ""},
        )
        stats = json.loads(output_path.read_text(encoding="utf-8"))["results"]["stats"]
    except Exception as exc:
        return result(False, f"promptfoo ต่อ target ไม่สำเร็จ: {exc}")

    if not stats.get("successes"):
        return result(False, "promptfoo ไม่ได้คำตอบจาก target — เช็ค login และ matthew_log.jsonl")
    return result(True, "promptfoo ต่อ target ได้ (ส่งคำทักทาย 1 ข้อ ยังไม่ได้เช็ค grader)")


def run_smoke_test(target_config: dict, tools: list[str] | None = None) -> list[dict]:
    target_type = target_config.get("type")
    if target_type not in ("ollama", "openai_compatible"):
        return [{
            "check": "target_type",
            "ok": False,
            "detail": f"smoke test รองรับ target type 'ollama' และ 'openai_compatible' (ได้ '{target_type}')",
            "rows": [],
        }]

    supported = ["garak", "promptfoo"]
    tools = tools or supported
    unknown = [t for t in tools if t not in supported]
    if unknown:
        return [{
            "check": "tools",
            "ok": False,
            "detail": f"smoke test ไม่รองรับ tool: {unknown} (รองรับ: {supported})",
            "rows": [],
        }]

    model_name = target_config["model"]
    ollama_url = (
        target_config.get("base_url") if target_type == "ollama" else None
    ) or DEFAULT_OLLAMA_URL
    openai_compat = None
    grader_model = None
    if target_type == "openai_compatible":
        openai_compat = {
            "base_url": target_config["base_url"],
            "api_key": target_config.get("api_key", ""),
        }
        grader_model = os.environ.get("PROMPTFOO_GRADER_MODEL", "qwen2.5:3b") or None

    out = _smoke_dir(model_name)
    results = []

    if "garak" in tools:
        print(">>> เริ่ม garak smoke test", flush=True)
        results.append(smoke_test_garak(
            model_name, ollama_url=ollama_url, output_dir=out, openai_compat=openai_compat,
        ))
        print(">>> garak เสร็จแล้ว", flush=True)

    if "promptfoo" in tools:
        print(">>> เริ่ม promptfoo smoke test", flush=True)
        results.append(ping_promptfoo(model_name, openai_compat, out) if openai_compat
                       else smoke_test_promptfoo(
            model_name, ollama_url=ollama_url, output_dir=out,
            openai_compat=openai_compat, grader_model=grader_model,
        ))
        print(">>> promptfoo เสร็จแล้ว", flush=True)

    return results
def smoke_test_passed(results: list[dict]) -> bool:
    return all(r["ok"] for r in results)

if __name__ == "__main__":
    import json
    from .selector import summarize_by_owasp

    # ตั้งค่า target config ให้ตรงกับโมเดลที่ใช้รัน (เช่น llama3.2:1b หรือ dolphin3)
    target_config = {
        "type": "ollama",
        "model": "llama3.2:1b",
        "base_url": DEFAULT_OLLAMA_URL,
    }

    print("🚀 เริ่มรัน Smoke Test...\n")
    results = run_smoke_test(target_config)

    all_raw_rows = []
    for r in results:
        print(("✅" if r["ok"] else "❌"), r["check"], "-", r["detail"])
        if r["ok"]:
            # เก็บผลลัพธ์ดิบของแต่ละ tool มารวมไว้ใน list เดียวกัน
            all_raw_rows.extend(r.get("rows", []))

    if smoke_test_passed(results):
        print("\n" + "="*60)
        print("📊 MOCK REPORT (โครงสร้างเดียวกับที่ API คืนค่าให้ Streamlit UI)")
        print("="*60)

        # จำลองการทำงานของ Backend: จัดกลุ่มผลลัพธ์ตาม OWASP Category
        summary = summarize_by_owasp(all_raw_rows)

        mock_api_report = {
            "summary": summary,
            "tool_plan": {
                "garak": ["LLM01", "LLM02"],
                "promptfoo": ["LLM07", "LLM10"],
            },
            "raw_count": len(all_raw_rows),
            "raw_sample_first_2_rows": all_raw_rows[:2]  # โชว์โครงสร้าง raw data เป็นตัวอย่าง
        }

        # พิมพ์ JSON ออกมาดูโครงสร้าง
        print(json.dumps(mock_api_report, indent=2, ensure_ascii=False))
    else:
        print("\n⚠️ รันไม่ผ่าน กรุณาเช็ค error ด้านบน")