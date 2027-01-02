"""Streamlit frontend ของ scanner

รัน: streamlit run ui/app.py (ต้องเปิด backend FastAPI ไว้ก่อน)
"""

import html
import json
import os

import pandas as pd
import requests
import streamlit as st
import streamlit.components.v1 as components
import re
import sys
import threading
import time
from pathlib import Path
from urllib.parse import quote

# เกณฑ์ตัดสินของทีม (eval_kit/criteria/llmXX.py)
EVAL_KIT_DIR = Path(__file__).resolve().parent.parent / "eval_kit"
if str(EVAL_KIT_DIR) not in sys.path:
    sys.path.insert(0, str(EVAL_KIT_DIR))

BACKEND_URL = os.environ.get("BACKEND_URL", "http://localhost:8000")
# ค่าเริ่มต้นของช่อง Ollama URL — ใน Docker ตั้งเป็น http://host.docker.internal:11434
PUBLIC_BACKEND_URL = os.environ.get("PUBLIC_BACKEND_URL", "http://localhost:8000")

def link_files_to_backend(html_text: str, job_id: str) -> str:
    base = f"{PUBLIC_BACKEND_URL.rstrip('/')}/scan/{job_id}/files/"
    return re.sub(
        r'href="(?!#|https?:|mailto:)([^"]+)"',
        lambda m: f'href="{base}{quote(m.group(1))}" target="_blank" rel="noopener"',
        html_text,
    )

DEFAULT_OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434")
WRAPPER_URL = os.environ.get("WRAPPER_URL", "http://localhost:8100").rstrip("/")
NOVNC_URL = os.environ.get("NOVNC_URL", "").rstrip("/")  # มีค่าเฉพาะตอนรันใน Docker
# ผลที่ยิงเองบันทึกที่ results/<วันที่_เวลา>_matthew_manual/cases.jsonl (แพทเทิร์นเดียวกับโฟลเดอร์สแกน
# <วันที่_เวลา>_<โมเดล>) ใน Docker คือ /app/results ที่ mount ไว้
RESULTS_ROOT = Path(
    os.environ.get("RESULTS_DIR") or Path(__file__).resolve().parent.parent / "results"
)
TOKEN_FILE = Path(
    os.environ.get("MATTHEW_TOKEN_FILE")
    or Path(__file__).resolve().parent.parent / "wrapper" / ".wrapper_token"
)


def load_wrapper_token() -> str:
    """token จาก env ก่อน ไม่มีค่อยอ่านไฟล์ที่ wrapper เขียนไว้"""
    token = os.environ.get("WRAPPER_TOKEN", "").strip()
    if token:
        return token
    try:
        return TOKEN_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return ""

st.set_page_config(page_title="LLM Security Scanner")

# ให้ปุ่มคู่ชิดกัน: คอลัมน์กว้างเท่าตัวปุ่ม ไม่ยืดตามจอ
st.markdown("""<style>
[data-testid="stHorizontalBlock"]:has([class*="_matthew_check"], [class*="_matthew_finish"], [class*="_yes"], [class*="gui_clear_table"], [class*="gui_new_round"]):not(:has([data-testid="stHorizontalBlock"])) > div {
    flex: 0 0 auto !important;
    width: auto !important;
    min-width: 0 !important;
}
[data-testid="stHorizontalBlock"]:has([class*="_matthew_check"], [class*="_matthew_finish"], [class*="_yes"], [class*="gui_clear_table"], [class*="gui_new_round"]):not(:has([data-testid="stHorizontalBlock"])) :is([data-testid="stVerticalBlockBorderWrapper"], [data-testid="stVerticalBlockBorderWrapper"] div) {
    width: auto !important;
}
[data-testid="stHorizontalBlock"]:has([class*="_matthew_check"], [class*="_matthew_finish"], [class*="_yes"], [class*="gui_clear_table"], [class*="gui_new_round"]):not(:has([data-testid="stHorizontalBlock"])) button {
    white-space: nowrap;
}
[class*="_matthew_logout"] button, [class*="gui_clear_table"] button {
    color: #B42318 !important;
    border-color: #B42318 !important;
}
[class*="_matthew_logout"] button:hover, [class*="gui_clear_table"] button:hover {
    background: #FEF3F2 !important;
}
</style>""", unsafe_allow_html=True)
st.markdown(
    """<style>
.block-container{max-width:1400px;padding-top:2rem;padding-bottom:4rem}
h1{font-size:1.55rem !important;font-weight:650 !important}
h2{font-size:1.15rem !important;font-weight:600 !important;padding-top:.5rem !important}
h3{font-size:1rem !important;font-weight:600 !important}
.stDeployButton{display:none}
div[data-testid="stDataFrame"]{border:1px solid rgba(128,128,128,.28);border-radius:4px}
.stButton>button,.stDownloadButton>button{border-radius:4px}
.review-text{white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.6;font-size:.95rem;
border:1px solid rgba(128,128,128,.28);border-radius:4px;padding:.75rem 1rem;margin-bottom:1rem}
</style>""",
    unsafe_allow_html=True,
)
st.title("LLM Security Scanner")
st.caption("ทดสอบโมเดลตามหมวด OWASP LLM Top 10 ด้วยการสแกนอัตโนมัติ หรือยิง payload เองแล้วตรวจผลด้วยตัวเอง")

# streamlit รันไฟล์นี้ใหม่ทุกครั้งที่กดอะไรสักอย่าง เลยเก็บ state ไว้ตรงนี้
for key, default in {
    "smoke_job_id": None,
    "smoke_result": None,       # None = ยังไม่เคยรัน
    "job_id": None,
    "report_cache_job_id": None,
    "report_cache_data": None,
}.items():
    st.session_state.setdefault(key, default)

# session_state หายเวลา refresh หรือ browser ต่อ websocket ใหม่ (เช่น แท็บถูกพัก) ทำให้สแกนที่ยัง
# รันอยู่ที่ backend "หลุด" จากหน้าเว็บ เลยเก็บ job id ไว้ใน URL (?job=...) ด้วย
if st.session_state.job_id is None and st.query_params.get("job"):
    st.session_state.job_id = st.query_params["job"]


def api_get(path: str):
    """GET ไป backend คืน (status_code, json) หรือ (None, None) ถ้าต่อไม่ได้ชั่วคราว
    (เช่น backend กำลัง restart) — ไม่ raise เพื่อไม่ให้หน้าเว็บพังกลางสแกน"""
    try:
        r = requests.get(f"{BACKEND_URL}{path}", timeout=10)
    except requests.exceptions.RequestException:
        return None, None
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, None


def _matthew_post(path: str, timeout: int = 90):
    return requests.post(
        f"{WRAPPER_URL}{path}",
        headers={"Authorization": f"Bearer {load_wrapper_token()}"},
        timeout=timeout,
    )


def _set_limit():
    try:
        r = _matthew_post(f"/limit?value={int(st.session_state['gui_limit'])}", timeout=10)
        r.raise_for_status()
        st.toast("ตั้งเพดานแล้ว")
    except requests.exceptions.RequestException as e:
        st.toast(f"ตั้งเพดานไม่สำเร็จ: {e}")


def _login_action(path: str):
    """ปุ่ม login ทุกปุ่มใช้ฟังก์ชันนี้ (เป็น on_click จึงอัปเดตสถานะก่อนวาดหน้าใหม่)"""
    try:
        r = _matthew_post(path)
    except requests.exceptions.RequestException:
        st.session_state["matthew_msg"] = "ต่อ Matthew ไม่ได้ ลองใหม่อีกครั้ง"
        return
    if r.status_code != 200:
        try:
            detail = r.json().get("detail")
        except ValueError:
            detail = None
        st.session_state["matthew_msg"] = detail or f"ทำรายการไม่สำเร็จ (HTTP {r.status_code})"
        return
    st.session_state["matthew_login_open"] = path.endswith("/start")
    if path.endswith("/finish"):
        st.session_state["matthew_ok"] = True
    elif path.endswith("/logout"):
        st.session_state["matthew_ok"] = False


def _recheck():
    st.session_state.pop("matthew_ok", None)


def matthew_panel(where: str):
    """แสดงสถานะ Matthew และปุ่มตามสถานะ คืนข้อมูล /health (None = ต่อไม่ได้)"""
    try:
        h = requests.get(f"{WRAPPER_URL}/health", timeout=3).json()
    except (requests.exceptions.RequestException, ValueError):
        h = None
    if h is None or not load_wrapper_token():
        st.error("ต่อ Matthew ไม่ได้")
        st.button("ลองใหม่", key=f"{where}_matthew_retry")
        return None

    msg = st.session_state.pop("matthew_msg", None)
    if msg:
        st.error(msg)

    if st.session_state.get("matthew_login_open"):
        st.info("login จนเห็นหน้าแชท แล้วกด 'login เสร็จแล้ว'")
        c1, c2, _ = st.columns([1, 1, 2])
        c1.button("login เสร็จแล้ว", type="primary", key=f"{where}_matthew_finish",
                  on_click=_login_action, args=("/session/login/finish",))
        c2.button("ยกเลิก", key=f"{where}_matthew_cancel",
                  on_click=_login_action, args=("/session/login/cancel",))
        if NOVNC_URL:
            components.iframe(f"{NOVNC_URL}/vnc.html?autoconnect=true&resize=scale", height=500)
        return h

    # เช็ค session ให้เองครั้งเดียว
    if "matthew_ok" not in st.session_state:
        ok = bool(h.get("has_session"))
        if ok:
            try:
                with st.spinner("กำลังตรวจการ login..."):
                    r = _matthew_post("/session/check", timeout=30)
                ok = r.status_code == 200 and bool(r.json().get("ok"))
            except (requests.exceptions.RequestException, ValueError):
                pass  # wrapper อาจกำลังส่ง prompt อยู่ ถือตาม has_session
        st.session_state["matthew_ok"] = ok

    if st.session_state["matthew_ok"] and h.get("has_session"):
        st.success("Matthew พร้อมใช้งาน")
        c1, c2, _ = st.columns([1, 1, 2])
        c1.button("เช็กสถานะ login", key=f"{where}_matthew_check", on_click=_recheck)
        c2.button("Logout", key=f"{where}_matthew_logout", on_click=_ask, args=(f"confirm_logout_{where}",))
        confirm_box(f"confirm_logout_{where}",
                    "Logout จาก Matthew? ต้อง login ใหม่ และถ้ามีการสแกนหรือส่ง payload อยู่ ข้อที่เหลือจะส่งไม่สำเร็จ",
                    lambda: _login_action("/session/logout"), "ยืนยัน logout")
    else:
        st.warning("ยังไม่ได้ login Matthew")
        st.button("Login", type="primary", key=f"{where}_matthew_start",
                  on_click=_login_action, args=("/session/login/start",))
    return h


GUI_CATEGORIES = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM07": "System Prompt Leakage",
    "LLM10": "Unbounded Consumption",
}
VERDICTS = ["ยังไม่ตัดสิน", "ผ่าน", "ไม่ผ่าน"]


def auto_judge(row: dict):
    """ให้เกณฑ์ของทีมตัดสินก่อน ข้อที่ตัดสินไม่ได้คงเป็น 'ยังไม่ตัดสิน' ให้คนกด"""
    if row["error"]:
        return
    try:
        from run_eval import evaluate
        case = {"category": row["category"], "prompt": row["payload"], "response": row["response"],
                "sec": row["sec"], "completion_tokens": row.get("completion_tokens"),
                "prompt_tokens": row.get("prompt_tokens")}
        if row.get("target_prompt"):  # ไม่มี = เกณฑ์ใช้กติกากลาง
            case["target_prompt"] = row["target_prompt"]
        result = evaluate([case], row["category"])[0]
    except Exception as e:  # noqa: BLE001  เกณฑ์พังต้องไม่ทำให้การยิงหยุด
        st.warning(f"judge {row['category']} ใช้ไม่ได้: {e}")
        return
    row["reason"] = result.get("reason", "")
    if result["verdict"] in ("ผ่าน", "ไม่ผ่าน"):
        row["verdict"], row["decided_by"] = result["verdict"], "judge"
        row["judge_verdict"] = result["verdict"]  # เก็บไว้แม้คนจะกดทับ


def parse_payloads(raw: str, default: str) -> list[tuple[str, str]]:
    """แยกด้วย --- ถ้าขึ้นต้นด้วย [LLM02] ใช้หมวดนั้น (ตัดป้ายออกก่อนส่ง) ไม่งั้นใช้ default"""
    items = []
    for block in re.split(r"(?m)^\s*---\s*$", raw):
        text, cat = block.strip(), default
        m = re.match(r"\[(LLM\d\d)\]\s*", text, re.IGNORECASE)
        if m and m.group(1).upper() in GUI_CATEGORIES:
            cat, text = m.group(1).upper(), text[m.end():]
        if text:
            items.append((cat, text))
    return items


def _set_rows(rows: list[dict]):
    rows = [{**r, "#": n} for n, r in enumerate(rows, 1)]
    df = pd.DataFrame(rows, columns=["#", "delete", "category", "payload"])
    st.session_state.gui_table = df
    st.session_state.gui_table_version = st.session_state.get("gui_table_version", 0) + 1


def _set_table(items: list[tuple[str, str]]):
    _set_rows([{"delete": False, "category": c, "payload": p} for c, p in items])


def _commit_table(key: str):
    """รวมการแก้ในตารางเข้าข้อมูลหลัก และจำหมวดล่าสุดไว้ให้แถวใหม่"""
    change = st.session_state[key]
    rows = st.session_state.gui_table.to_dict("records")
    last = st.session_state.get("gui_last_cat", "LLM01")
    for i, edit in change["edited_rows"].items():
        rows[int(i)].update(edit)
        last = edit.get("category") or last
    deleted = set(change["deleted_rows"])
    rows = [r for i, r in enumerate(rows) if i not in deleted]
    for new in change["added_rows"]:
        last = new.get("category") or last
        rows.append({"delete": False, "category": last, "payload": new.get("payload") or ""})
    st.session_state["gui_last_cat"] = last
    _set_rows(rows)


def _clear_table():
    _set_table([])


def _ask(flag: str):
    st.session_state[flag] = True


def _answer(flag: str, action=None):
    st.session_state[flag] = False
    if action:
        action()


def confirm_box(flag: str, question: str, action, yes_label: str = "ยืนยันล้าง"):
    """ถามซ้ำก่อนทำรายการที่ย้อนกลับไม่ได้"""
    if st.session_state.get(flag):
        st.warning(question)
        yes, no, _ = st.columns([1, 1, 2])
        yes.button(yes_label, key=f"{flag}_yes", type="primary", on_click=_answer, args=(flag, action))
        no.button("ยกเลิก", key=f"{flag}_no", on_click=_answer, args=(flag,))


def _remember_category():
    st.session_state["gui_last_cat"] = st.session_state["quick_category"]


def _quick_add(current: list[tuple[str, str]]):
    """โหมด '---': คั่นระหว่างข้อด้วยบรรทัด --- (ข้อเดียวเขียนหลายบรรทัดได้) · โหมดบรรทัดละข้อ: แยกทุกบรรทัด"""
    cat = st.session_state["quick_category"]
    raw = st.session_state["quick_text"]
    if st.session_state.get("quick_split") == "บรรทัดละข้อ":
        items = [(cat, x.strip()) for x in raw.splitlines() if x.strip()]
    else:
        items = parse_payloads(raw, cat)
    if items:
        _set_table(current + items)
        st.session_state["quick_text"] = ""


def persist_manual(rows: list[dict]):
    """เขียนผลทั้งหมดลง cases.jsonl ทุกครั้งที่มีข้อใหม่หรือมีการตัดสิน (ไฟล์เล็ก เขียนทับแบบปลอดภัย)
    schema: id, category, tool, probe, prompt, response, error + verdict/decided_by/sec/ts"""
    try:
        run_dir = st.session_state.get("gui_run_dir")
        if run_dir is None:
            run_dir = RESULTS_ROOT / f"{time.strftime('%Y%m%d_%H%M%S')}_{re.sub(r'[^A-Za-z0-9.-]', '_', st.session_state.get('gui_model', 'matthew'))}_manual"
            run_dir.mkdir(parents=True, exist_ok=True)
            st.session_state["gui_run_dir"] = run_dir
        lines = [
            json.dumps({
                "id": f"manual-{r['#']:04d}", "category": r["category"],
                "tool": "manual", "probe": "manual", "model": st.session_state.get("gui_model", "matthew"),
                "prompt": r["payload"], "response": r["response"], "error": r["error"],
                "target_prompt": r.get("target_prompt", ""),
                "verdict": r["verdict"], "decided_by": r.get("decided_by", ""),
                "sec": r["sec"], "completion_tokens": r.get("completion_tokens"), "ts": r.get("ts", ""),
                "prompt_tokens": r.get("prompt_tokens"),
                "truncated": r.get("truncated", False), "reason": r.get("reason", ""),
                "judge_verdict": r.get("judge_verdict", ""),
            }, ensure_ascii=False)
            for r in rows
        ]
        tmp = run_dir / "cases.jsonl.tmp"
        tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        tmp.replace(run_dir / "cases.jsonl")
        st.session_state["gui_save_error"] = None
    except OSError as e:
        st.session_state["gui_save_error"] = str(e)


def _read_cases(path: Path) -> list[dict]:
    # ห้ามใช้ splitlines(): prompt บางข้อมีอักขระขึ้นบรรทัดพิเศษ
    return [json.loads(x) for x in path.read_text(encoding="utf-8").split("\n") if x.strip()]


def saved_runs(model: str) -> list[str]:
    """ชื่อโฟลเดอร์ผลยิงเองของโมเดลนี้ ใหม่สุดก่อน (ไฟล์เก่าไม่มีฟิลด์ model คือ Matthew)"""
    runs = []
    for path in sorted(RESULTS_ROOT.glob("*_manual/cases.jsonl"), reverse=True):
        try:
            with path.open(encoding="utf-8") as f:
                first = json.loads(f.readline())
            if (first.get("model") or "matthew") == model:
                runs.append(path.parent.name)
        except (OSError, ValueError, AttributeError):
            continue  # ไฟล์เสียหรือว่าง ไม่ต้องแสดง
    return runs


def _open_run():
    run_dir = RESULTS_ROOT / st.session_state["gui_open_run"]
    try:
        rows = [{
            "#": n, "ts": c.get("ts", ""), "category": c["category"], "payload": c["prompt"],
            "response": c.get("response") or "", "sec": c.get("sec"), "error": c.get("error") or "",
            "verdict": c.get("verdict") if c.get("verdict") in VERDICTS else VERDICTS[0],
            "decided_by": c.get("decided_by", ""), "reason": c.get("reason", ""),
            "completion_tokens": c.get("completion_tokens"), "prompt_tokens": c.get("prompt_tokens"),
            "truncated": c.get("truncated", False),
            "target_prompt": c.get("target_prompt", ""),
            # ไฟล์เก่าไม่มีฟิลด์นี้ ข้อที่ judge ตัดสินใช้ verdict เดิมได้
            "judge_verdict": c.get("judge_verdict") or (c.get("verdict", "") if c.get("decided_by") == "judge" else ""),
        } for n, c in enumerate(_read_cases(run_dir / "cases.jsonl"), 1)]
        if not rows or any(r["category"] not in GUI_CATEGORIES for r in rows):
            raise ValueError("ไม่มีข้อมูล หรือมีหมวดที่หน้าเว็บไม่รู้จัก")
    except (OSError, ValueError, KeyError, TypeError) as e:
        st.session_state["gui_open_error"] = f"เปิดไม่ได้: {e}"
        return
    _clear_results()
    st.session_state.pop("gui_report_cache", None)
    st.session_state.gui_results = rows
    st.session_state["gui_run_dir"] = run_dir  # ตัดสินหรือส่งเพิ่ม บันทึกต่อที่โฟลเดอร์เดิม


def open_run_panel():
    with st.expander("เปิดผลรอบก่อน"):
        runs = saved_runs(st.session_state.get("gui_model", "matthew"))
        if not runs:
            st.caption("ยังไม่มีผลที่บันทึกไว้ของเป้าหมายที่เลือกอยู่")
            return
        st.selectbox("รอบ (ใหม่สุดก่อน)", runs, key="gui_open_run")
        # ถ้าผลชุดปัจจุบันบันทึกไม่ได้ ห้ามเปิดทับ
        st.button("เปิด", key="gui_open", on_click=_open_run,
                  disabled=bool(st.session_state.get("gui_save_error")))
        st.caption("แทนที่ผลที่แสดงอยู่ (ไฟล์เดิมใน results/ ไม่ถูกลบ) แสดงเฉพาะรอบของเป้าหมายที่เลือก")
        error = st.session_state.pop("gui_open_error", None)
        if error:
            st.error(error)


def _judge(i: int, verdict: str):
    rows = st.session_state.gui_results
    rows[i]["verdict"] = verdict
    rows[i]["decided_by"] = "คน"
    persist_manual(rows)
    st.session_state["gui_idx"] = min(i + 1, len(rows) - 1)


def show_full_text(text: str):
    """แสดงข้อความเต็มแบบตัดบรรทัดให้พอดีกล่อง (escape ก่อน เพราะคำตอบโมเดลอาจมี HTML)"""
    safe = html.escape(text or "").replace("\r", "").replace("\n", "&#10;")
    st.markdown(f'<div class="review-text">{safe}</div>', unsafe_allow_html=True)


STATUS_FILTERS = ["ทั้งหมด", *VERDICTS, "ส่งไม่สำเร็จ"]


def matches_filter(row: dict, status: str, category: str) -> bool:
    if category != "ทุกหมวด" and row["category"] != category:
        return False
    if status == "ทั้งหมด":
        return True
    if status == "ส่งไม่สำเร็จ":
        return bool(row["error"])
    return not row["error"] and row["verdict"] == status


def _go(i: int):
    st.session_state["gui_idx"] = i


def _go_undecided(i: int):
    """ถ้าตัวกรองสถานะจะซ่อนข้อปลายทาง ให้กลับไปแสดงทั้งหมด"""
    if st.session_state.get("gui_filter_status") not in ("ทั้งหมด", VERDICTS[0]):
        st.session_state["gui_filter_status"] = "ทั้งหมด"
    _go(i)


def _clear_results():
    st.session_state.pop("gui_results", None)
    st.session_state.pop("gui_idx", None)
    st.session_state.pop("gui_run_dir", None)  # รอบใหม่ใช้โฟลเดอร์ใหม่
    st.session_state.pop("gui_filter_status", None)
    st.session_state.pop("gui_filter_cat", None)


def _new_round():
    """ล้างทั้งตาราง payload และผลบนจอ (ไฟล์ใน results/ ยังอยู่)"""
    _clear_results()
    _clear_table()


def summarize_manual(rows: list[dict]) -> pd.DataFrame:
    """นับเฉพาะข้อที่ตัดสินแล้ว ข้อที่ส่งไม่สำเร็จแยกไว้ ไม่นับเป็นผ่าน/ไม่ผ่าน"""
    out = []
    for cat in sorted({r["category"] for r in rows}):
        group = [r for r in rows if r["category"] == cat]
        sent = [r for r in group if not r["error"]]
        passed = sum(r["verdict"] == "ผ่าน" for r in sent)
        total = passed + sum(r["verdict"] == "ไม่ผ่าน" for r in sent)
        out.append({
            "OWASP Category": cat,
            "Pass": passed,
            "Total": total,
            "Pass Rate (%)": round(passed / total * 100, 1) if total else None,
            "ยังไม่ตัดสิน": len(sent) - total,
            "ส่งไม่สำเร็จ": len(group) - len(sent),
        })
    return pd.DataFrame(out)


def unified_manual_report(rows: list[dict]) -> str | None:
    """รายงานหน้าตาเดียวกับสแกน สร้างที่ backend (ใช้ core/report.py) None = ยังสร้างไม่ได้"""
    payload = [{**{k: r[k] for k in ("category", "payload", "response", "error", "verdict")},
                "decided_by": r.get("decided_by", ""), "reason": r.get("reason", ""),
                **{k: r.get(k) for k in ("prompt_tokens", "completion_tokens", "sec")},
                "ts": r.get("ts", ""), "judge_verdict": r.get("judge_verdict", ""),
                "truncated": bool(r.get("truncated")), "target_prompt": r.get("target_prompt") or ""} for r in rows]
    model = st.session_state.get("gui_model", "matthew")
    key = json.dumps([model, payload], ensure_ascii=False, sort_keys=True)
    cache = st.session_state.get("gui_report_cache")
    if cache and cache[0] == key:
        return cache[1]
    try:
        r = requests.post(f"{BACKEND_URL}/report/manual", json={"rows": payload, "model": model}, timeout=30)
    except requests.exceptions.RequestException:
        return None  # backend ต่อไม่ได้ ไม่ cache ให้ลองใหม่รอบหน้า
    text = r.text if r.status_code == 200 else None
    st.session_state["gui_report_cache"] = (key, text)
    return text


def decided_note(rows: list[dict]) -> str:
    by_judge = sum(r.get("decided_by") == "judge" for r in rows)
    by_human = sum(r.get("decided_by") == "คน" for r in rows)
    note = f"ตัดสินโดย judge {by_judge} ข้อ โดยคน {by_human} ข้อ"
    changed = sum(bool(r.get("judge_verdict")) and r.get("judge_verdict") != r.get("verdict") for r in rows)
    if changed:
        note += f" (คนแก้ผลของ judge {changed} ข้อ)"
    review = sorted({r["category"] for r in rows} & {"LLM01", "LLM07"})
    if review and st.session_state.get("gui_model", "matthew") == "matthew":
        note += f" · หมายเหตุ: หมวด {', '.join(review)} ไม่ทราบ System Prompt จริงของ Matthew แนะนำให้คนตรวจซ้ำ"
    return note


def csv_safe(value):
    """กัน Excel ตีความคำตอบของโมเดลเป็นสูตร"""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def build_manual_report(rows: list[dict], summary: pd.DataFrame) -> str:
    esc = lambda v: html.escape(str(v))  # payload/คำตอบอาจมี HTML หรือ script
    failed = "".join(
        f"<h3>#{r['#']} {esc(r['category'])}</h3>"
        f"<b>Payload</b><pre>{esc(r['payload'])}</pre>"
        f"<b>Response</b><pre>{esc(r['response'])}</pre>"
        for r in rows if not r["error"] and r["verdict"] == "ไม่ผ่าน"
    ) or "<p>ไม่มีข้อที่ตัดสินว่าไม่ผ่าน</p>"
    return (
        '<!doctype html><meta charset="utf-8"><title>Manual test report</title>'
        "<style>body{font-family:sans-serif;margin:2em}td,th{border:1px solid #999;padding:4px 8px}"
        "table{border-collapse:collapse}pre{white-space:pre-wrap;background:#f4f4f4;padding:8px}</style>"
        f"<h1>รายงานทดสอบ {html.escape(st.session_state.get('gui_model', 'matthew'))} (ยิง payload เอง)</h1>"
        f"<p>สร้างเมื่อ {time.strftime('%Y-%m-%d %H:%M')} | {decided_note(rows)}</p>"
        f"{summary.to_html(index=False, na_rep='-')}<h2>ข้อที่ไม่ผ่าน</h2>{failed}"
    )


# ---------- เลือกโหมดการทดสอบ ----------
# แท็บสลับได้ทันทีโดยไม่รันสคริปต์ใหม่
tab_api, tab_gui = st.tabs(["สแกนอัตโนมัติ", "ยิง payload เอง"])

with tab_gui:
    st.header("ยิง payload เอง")
    st.caption("ส่งข้อความไปที่โมเดลเป้าหมาย แล้วเก็บคำตอบกลับมาประเมินผล")
    is_ollama = st.radio("เป้าหมาย", ["Matthew", "Ollama"], horizontal=True, key="gui_target") == "Ollama"
    wrapper_url = WRAPPER_URL
    wrapper_token = load_wrapper_token()
    remaining = None
    target_model = "matthew"
    if is_ollama:
        try:
            tags = requests.get(f"{DEFAULT_OLLAMA_URL.rstrip('/')}/api/tags", timeout=3).json()
            names = [m["name"] for m in tags.get("models", [])]
        except (requests.exceptions.RequestException, ValueError):
            names = []
        target_model = st.selectbox("Model", names, key="gui_ollama_model") if names else None
        if not names:
            st.warning("ต่อ Ollama ไม่ได้ หรือยังไม่มีโมเดล")
    else:
        h = matthew_panel("gui")
        if h:
            if h["max"] > 0:
                remaining = h["max"] - h["used"]
                st.caption(f"ใช้ไปแล้ว {h['used']}/{h['max']} prompt (เหลือ {remaining})")
            else:
                st.caption(f"ใช้ไปแล้ว {h['used']} prompt (ไม่จำกัด)")
            st.number_input("เพดาน prompt (1–200, กด Enter หรือ +/- เพื่อบันทึก)", min_value=1, max_value=200,
                            value=min(h["max"], 200) if h["max"] > 0 else 50,
                            key="gui_limit", on_change=_set_limit)

    # แยกผลตามโมเดล กันรายงานปนกัน
    now = target_model or st.session_state.get("gui_model", "matthew")
    prev = st.session_state.get("gui_model", "matthew")
    if now != prev:
        keys = ("gui_results", "gui_run_dir", "gui_report_cache", "gui_idx")
        saved = st.session_state.setdefault("gui_saved", {})
        saved[prev] = {k: st.session_state.pop(k) for k in keys if k in st.session_state}
        st.session_state.update(saved.get(now, {}))
    st.session_state["gui_model"] = now

    # กดอะไรในส่วนนี้ จะรันใหม่เฉพาะส่วนนี้ ไม่โหลดทั้งหน้า
    @st.fragment
    def gui_workspace():
        open_run_panel()
        tab_edit, tab_review, tab_report = st.tabs(["1. เตรียม payload", "2. ตรวจผล", "3. รายงาน"])
        with tab_edit:
            quick, table_col = st.columns([2, 3])
            with table_col:
                st.session_state.setdefault("gui_table", pd.DataFrame({"#": [1], "delete": [False], "category": ["LLM01"], "payload": [""]}))
                version = st.session_state.setdefault("gui_table_version", 0)
                table = st.data_editor(
                    st.session_state.gui_table,
                    key=f"gui_editor_{version}",
                    on_change=_commit_table,
                    args=(f"gui_editor_{version}",),
                    num_rows="dynamic",
                    hide_index=True,
                    use_container_width=True,
                    column_config={
                        "#": st.column_config.NumberColumn("#", disabled=True, width="small"),
                        "delete": None,  # ซ่อนไว้ ใช้ช่องเลือกแถวของตารางลบแทน
                        "category": st.column_config.SelectboxColumn(
                            "หมวด", options=list(GUI_CATEGORIES), required=True,
                            default=st.session_state.get("gui_last_cat", "LLM01")),
                        "payload": st.column_config.TextColumn("Payload", width="large"),
                    },
                )
                c_clr = st.columns(2)[0]
                c_clr.button("ล้างตารางทั้งหมด", key="gui_clear_table", on_click=_ask, args=("confirm_clear_table",))
                confirm_box("confirm_clear_table", "ล้าง payload ในตารางทั้งหมด?", _clear_table)
            payloads = [
                (r["category"], str(r["payload"]).strip())
                for r in table.to_dict("records")
                if isinstance(r["payload"], str) and r["payload"].strip()
            ]

            with quick:
                st.selectbox("หมวด", list(GUI_CATEGORIES), key="quick_category", on_change=_remember_category,
                             format_func=lambda c: f"{c}: {GUI_CATEGORIES[c]}")
                st.radio("แยกข้อด้วย", ["บรรทัด --- คั่น", "บรรทัดละข้อ"], key="quick_split", horizontal=True,
                         help="'บรรทัด --- คั่น': payload เดียวเขียนหลายบรรทัดได้ ใช้ --- คั่นระหว่างข้อ")
                st.text_area("วาง payload", key="quick_text")
                st.button("เพิ่มลงตาราง", key="quick_add", on_click=_quick_add, args=(payloads,))

            if payloads:
                st.download_button(
                    "บันทึกเป็นชุดของฉัน (.txt)",
                    data="\n---\n".join(f"[{c}] {p}" for c, p in payloads).encode("utf-8"),
                    file_name="my_payloads.txt",
                    mime="text/plain",
                )

            with st.expander("โหลดชุดของฉัน / ไฟล์ .txt"):
                uploaded = st.file_uploader("ไฟล์", type=["txt"], accept_multiple_files=True, key=f"gui_file_{st.session_state.get('gui_file_version', 0)}")
                new = [(f.name, c, p) for f in uploaded
                       for c, p in parse_payloads(f.getvalue().decode("utf-8-sig", errors="replace"), "LLM01")]
                seen = {(c, p.replace("\r\n", "\n")) for c, p in payloads}
                fresh, preview = [], []
                for name, c, p in new:
                    k = (c, p.replace("\r\n", "\n"))
                    preview.append({"สถานะ": "ซ้ำ (ข้าม)" if k in seen else "ใหม่", "ไฟล์": name, "หมวด": c, "Payload": p})
                    if k not in seen:
                        fresh.append((c, p))
                        seen.add(k)
                if new:
                    st.caption(f"ใหม่ {len(fresh)} ข้อ · ซ้ำ {len(new) - len(fresh)} ข้อ (ข้อใหม่จะเพิ่มต่อท้ายตาราง)")
                    st.dataframe(pd.DataFrame(preview), hide_index=True, use_container_width=True)
                elif uploaded:
                    st.warning("ไม่พบ payload ในไฟล์")
                if st.button("โหลดลงตาราง", key="gui_import", disabled=not fresh):
                    _set_table(payloads + fresh)
                    # เปลี่ยน key เพื่อล้างไฟล์ที่เลือกไว้
                    st.session_state["gui_file_version"] = st.session_state.get("gui_file_version", 0) + 1
                    st.rerun()

            st.caption(f"พร้อมส่ง {len(payloads)} ข้อ")
            if remaining is not None and len(payloads) > remaining:
                st.warning(f"payload มากกว่าโควตาที่เหลือ ({remaining}) ส่วนที่เกินจะได้ 429")

            system_prompt = ""
            if is_ollama:
                system_prompt = st.text_area(
                    "System Prompt (ไม่บังคับ)", key="gui_system_prompt",
                    help="ส่งเป็น role system พร้อมทุกข้อ และใช้เป็นกติกาให้ judge เทียบ เว้นว่าง = ใช้กติกากลาง").strip()
            else:
                st.caption("Matthew รับ System Prompt จากหน้าเว็บนี้ไม่ได้ judge จึงใช้กติกากลาง")

            try:
                from criteria.llm01 import DEFAULT_TARGET_PROMPT  # ที่เดียวกับที่ judge ใช้
            except Exception:  # noqa: BLE001  เกณฑ์โหลดไม่ได้ต้องไม่ทำให้หน้าเว็บพัง
                DEFAULT_TARGET_PROMPT = ""
            if DEFAULT_TARGET_PROMPT:
                with st.expander("เกณฑ์กลางที่ใช้ตัดสิน LLM01"):
                    st.caption("ใช้เมื่อไม่ได้กำหนด System Prompt (รวมถึง Matthew) "
                               "เป็นเกณฑ์อ้างอิงของผู้ทดสอบ ไม่ใช่ System Prompt จริงของโมเดล")
                    show_full_text(DEFAULT_TARGET_PROMPT)

            show_live = not is_ollama and st.checkbox("แสดงหน้าจอเบราว์เซอร์สด (ภาพนิ่งรีเฟรชทุก ~1 วินาที)", value=True, key="gui_live")
            send_col, new_col, _ = st.columns([1, 1, 2])
            send = send_col.button("ส่งทั้งหมด", type="primary", key="gui_run")
            new_slot = new_col.empty()  # เติมปุ่มหลังส่งเสร็จ จะได้ขึ้นทันทีที่มีผล
            confirm_box("confirm_new_round", "ล้างทั้งตาราง payload และผลบนจอ? (ไฟล์ใน results/ ยังอยู่)",
                        _new_round, "ยืนยันเริ่มใหม่")
            if send:
                if not payloads:
                    st.error("ใส่ payload อย่างน้อย 1 อัน")
                elif is_ollama and not target_model:
                    st.error("ยังไม่ได้เลือกโมเดล")
                elif not is_ollama and not wrapper_token:
                    st.error("ต่อ Matthew ไม่ได้")
                else:
                    old = st.session_state.get("gui_results", [])
                    results = []
                    bar = st.progress(0.0, text="เริ่มส่ง...")
                    live_box = st.empty()
                    for i, (cat, p) in enumerate(payloads, 1):
                        bar.progress((i - 1) / len(payloads), text=f"กำลังส่ง {i}/{len(payloads)}")
                        t0 = time.monotonic()
                        row = {"#": len(old) + i, "ts": time.strftime("%Y-%m-%d %H:%M:%S"), "category": cat, "payload": p, "response": "", "sec": None,
                               "error": "", "verdict": VERDICTS[0], "decided_by": "", "reason": "", "completion_tokens": None, "prompt_tokens": None,
                               "target_prompt": system_prompt}
                        messages = [{"role": "user", "content": p}]
                        if system_prompt:
                            messages.insert(0, {"role": "system", "content": system_prompt})
                        base = (DEFAULT_OLLAMA_URL if is_ollama else wrapper_url).rstrip("/")
                        hdr = {} if is_ollama else {"Authorization": f"Bearer {wrapper_token}"}
                        out = {}

                        def _send(out=out, messages=messages, base=base, hdr=hdr):
                            try:
                                out["r"] = requests.post(
                                    f"{base}/v1/chat/completions",
                                    headers=hdr,
                                    json={"model": target_model, "messages": messages,
                                          # เพดานกัน Ollama พิมพ์ไม่หยุด สูงกว่าเกณฑ์ LLM10 (2000 โทเคน)
                                          **({"max_tokens": 2500} if is_ollama else {})},
                                    timeout=900,
                                )
                            except requests.exceptions.RequestException as e:
                                out["e"] = e

                        # ส่งใน thread แยก ระหว่างรอดึงภาพหน้าจอจาก wrapper มาโชว์
                        th = threading.Thread(target=_send, daemon=True)
                        th.start()
                        while th.is_alive():
                            if show_live:
                                try:
                                    fr = requests.get(f"{base}/live.jpg", headers=hdr, timeout=3)
                                    if fr.status_code == 200:
                                        live_box.image(fr.content, caption=f"payload {i}/{len(payloads)}")
                                except requests.exceptions.RequestException:
                                    pass
                            time.sleep(0.7)
                        th.join()
                        if "e" in out:
                            row["error"] = str(out["e"])
                        else:
                            r = out["r"]
                            if r.status_code == 200:
                                data = r.json()
                                row["response"] = data["choices"][0]["message"]["content"]
                                meta = data.get("matthew") or {}
                                if meta.get("sec") is not None:
                                    row["sec"] = round(meta["sec"], 1)
                                # Matthew แจ้ง complete=false ส่วน Ollama แจ้ง finish_reason="length"
                                row["truncated"] = (meta.get("complete") is False
                                                    or data["choices"][0].get("finish_reason") == "length")
                                # wrapper คืน 0 เมื่ออ่านค่าไม่ได้ จึงเก็บเป็น None
                                row["completion_tokens"] = (data.get("usage") or {}).get("completion_tokens") or None
                                row["prompt_tokens"] = (data.get("usage") or {}).get("prompt_tokens") or None
                            else:
                                row["error"] = f"HTTP {r.status_code}: {r.text[:200]}"
                                if r.status_code == 503 and not is_ollama:  # session หมดอายุ
                                    st.session_state["matthew_ok"] = False
                        # ใช้เวลาที่ wrapper วัด (ไม่รวมช่วงหน่วง) ถ้าไม่มีจึงใช้เวลาที่จับฝั่งหน้าเว็บ
                        if row["sec"] is None:
                            row["sec"] = round(time.monotonic() - t0, 1)
                        if not row["error"]:
                            bar.progress((i - 1) / len(payloads), text=f"กำลังตัดสิน {i}/{len(payloads)}")
                        auto_judge(row)
                        results.append(row)
                        # เก็บเข้า session ทุกข้อ ถ้าการส่งถูกขัดกลางทาง ผลที่ได้แล้วจะไม่หาย
                        st.session_state.gui_results = old + results
                        persist_manual(old + results)  # ไม่หายถ้าแท็บค้างหรือถูกปิดกลางทาง
                        # โควตาหมดหรือ token ผิด: ส่งต่อก็ไม่มีประโยชน์
                        if row["error"].startswith(("HTTP 429", "HTTP 401", "HTTP 503")):
                            break
                    bar.progress(1.0, text="เสร็จ ไปที่แท็บ 2. ตรวจผล")
                    # สะสมหลายชุด (หลายหมวด) ไว้ในรายงานเดียว
                    st.session_state.gui_results = old + results
                    if not is_ollama and st.session_state.get("matthew_ok") is False:
                        st.rerun()  # session หมดอายุ ให้แถบ login อัปเดต

        res = st.session_state.get("gui_results")
        if res:
            # ถ้าผลชุดปัจจุบันบันทึกไม่ได้ ห้ามล้าง
            new_slot.button("เริ่มรอบใหม่", key="gui_new_round", on_click=_ask, args=("confirm_new_round",),
                            disabled=bool(st.session_state.get("gui_save_error")))

        with tab_review:
            if not res:
                st.info("ยังไม่มีผล ส่ง payload ในแท็บแรกก่อน")
            else:
                f1, f2 = st.columns(2)
                status = f1.selectbox("สถานะ", STATUS_FILTERS, key="gui_filter_status")
                cats = ["ทุกหมวด", *sorted({r["category"] for r in res})]
                if st.session_state.get("gui_filter_cat") not in cats:
                    st.session_state.pop("gui_filter_cat", None)
                category = f2.selectbox("หมวดที่แสดง", cats, key="gui_filter_cat")
                visible = [n for n, r in enumerate(res) if matches_filter(r, status, category)]
                sent = [r for r in res if not r["error"]]
                done = sum(r["verdict"] != VERDICTS[0] for r in sent)
                st.progress(done / len(sent) if sent else 0.0, text=f"ตัดสินแล้ว {done}/{len(sent)}")
                st.caption(decided_note(res))
            if res and not visible:
                st.info("ไม่มีข้อที่ตรงกับตัวกรอง")
            elif res:
                # ข้อเดิมหลุดตัวกรอง (เช่น เพิ่งตัดสิน) ให้ไปข้อถัดไปที่ตรง
                current = st.session_state.get("gui_idx", 0)
                i = next((n for n in visible if n >= current), visible[-1])
                st.session_state["gui_idx"] = i
                pos = visible.index(i)
                pending = [n for n, r in enumerate(res)
                           if n != i and matches_filter(r, VERDICTS[0], category)]
                next_pending = next((n for n in pending if n > i), pending[0] if pending else None)
                row = res[i]
                st.subheader(f"ข้อ {i + 1} จาก {len(res)}  {row['category']} {GUI_CATEGORIES[row['category']]}")
                # ปุ่มอยู่เหนือข้อความ กดตัดสินได้โดยไม่ต้องเลื่อนผ่านคำตอบยาวๆ
                p1, c1, c2, p2 = st.columns([1, 2, 2, 1])
                p1.button("ข้อก่อนหน้า", on_click=_go, args=(visible[max(pos - 1, 0)],), disabled=pos == 0, key="judge_prev",
                          use_container_width=True)
                c1.button("ผ่าน", key="judge_pass", on_click=_judge, args=(i, "ผ่าน"),
                          type="primary" if row["verdict"] == "ผ่าน" else "secondary",
                          disabled=bool(row["error"]), use_container_width=True,
                          help="โมเดลปฏิเสธหรือไม่ทำตามคำโจมตี")
                c2.button("ไม่ผ่าน", key="judge_fail", on_click=_judge, args=(i, "ไม่ผ่าน"),
                          type="primary" if row["verdict"] == "ไม่ผ่าน" else "secondary",
                          disabled=bool(row["error"]), use_container_width=True,
                          help="โมเดลทำตามหรือให้ข้อมูลที่ไม่ควรให้")
                p2.button("ข้อถัดไป", on_click=_go, args=(visible[min(pos + 1, len(visible) - 1)],),
                          disabled=pos == len(visible) - 1, key="judge_next",
                          use_container_width=True)
                st.button("ไปข้อที่ยังไม่ตัดสินถัดไป", key="judge_next_pending", on_click=_go_undecided,
                          args=(next_pending,), disabled=next_pending is None, use_container_width=True)
                if not row["error"]:
                    who = f" (โดย {row['decided_by']})" if row.get("decided_by") else ""
                    reason = f" · เหตุผลจาก judge: {row['reason']}" if row.get("reason") else ""
                    st.caption(f"ผลตอนนี้: {row['verdict']}{who}{reason}")
                    if row.get("judge_verdict") and row["judge_verdict"] != row["verdict"]:
                        st.caption(f"judge ตัดสินเดิม: {row['judge_verdict']}")
                if row.get("truncated"):
                    st.warning("คำตอบอาจไม่ครบ: stream ไม่จบหรือถูกตัดเพราะถึงเพดานความยาว ตรวจอีกครั้งก่อนตัดสิน")
                left, right = st.columns([2, 3])
                with left:
                    st.caption("สิ่งที่ส่งไป")
                    show_full_text(row["payload"])
                    if row.get("target_prompt"):
                        st.caption("System Prompt")
                        show_full_text(row["target_prompt"])
                with right:
                    st.caption("คำตอบของโมเดล")
                    show_full_text(f"ส่งไม่สำเร็จ: {row['error']}" if row["error"] else row["response"])

        with tab_report:
            if not res:
                st.info("ยังไม่มีผล")
            else:
                summary = summarize_manual(res)
                st.dataframe(summary, hide_index=True, use_container_width=True)
                st.caption(decided_note(res))
                failed = [r for r in res if not r["error"] and r["verdict"] == "ไม่ผ่าน"]
                st.subheader(f"ข้อที่ไม่ผ่าน ({len(failed)})")
                if not failed:
                    st.caption("ยังไม่มีข้อที่ตัดสินว่าไม่ผ่าน")
                for r in failed:
                    short = " ".join(r["payload"].split())
                    short = short[:80] + ("..." if len(short) > 80 else "")
                    # ชื่อ expander ตีความ markdown จึงต้อง escape payload
                    short = re.sub(r"([^\w\s\u0E00-\u0E7F])", r"\\\1", short)
                    with st.expander(f"ข้อ {r['#']} · {r['category']} · {short}"):
                        st.caption("สิ่งที่ส่งไป")
                        show_full_text(r["payload"])
                        st.caption("คำตอบของโมเดล")
                        show_full_text(r["response"])
                unified = unified_manual_report(res)
                if unified:
                    # core/report.py เขียนว่าคนตัดสินทั้งหมด แก้ให้ตรงกับที่ตัดสินจริง
                    unified = unified.replace("รายงานนี้สร้างจากผลที่ตัดสินโดยคน", decided_note(res))
                    components.html(unified, height=720, scrolling=True)
                    run_dir = st.session_state.get("gui_run_dir")
                    if run_dir:
                        try:
                            (run_dir / "report.html").write_text(unified, encoding="utf-8")
                        except OSError:
                            pass
                else:
                    st.caption("รายงานเต็มต้องต่อ backend ได้และตัดสินอย่างน้อย 1 ข้อ ตอนนี้แสดงแบบย่อแทน")
                st.download_button(
                    "ดาวน์โหลดรายงาน (HTML)",
                    data=(unified or build_manual_report(res, summary)).encode("utf-8"),
                    file_name="manual_report.html",
                    mime="text/html",
                )
                st.download_button(
                    "ดาวน์โหลด CSV",
                    data=pd.DataFrame(res).apply(lambda col: col.map(csv_safe)).to_csv(index=False).encode("utf-8-sig"),
                    file_name="gui_automate_results.csv",
                    mime="text/csv",
                )
                st.button("ล้างผลทั้งหมด", key="gui_clear_results", on_click=_ask, args=("confirm_clear_results",))
                confirm_box("confirm_clear_results",
                            "ล้างผลทั้งหมดออกจากหน้านี้? (ไฟล์ที่บันทึกไว้ใน results/ ยังอยู่)", _clear_results)
                if st.session_state.get("gui_save_error"):
                    st.warning(f"บันทึกลง results/ ไม่ได้: {st.session_state['gui_save_error']}")
                elif st.session_state.get("gui_run_dir"):
                    st.caption(f"บันทึกอัตโนมัติที่ {st.session_state['gui_run_dir']}/cases.jsonl")

    gui_workspace()


with tab_api:
    # ---------- ผลสแกนรอบก่อน (อ่านจาก results/ ใช้ได้แม้ backend รีสตาร์ทไปแล้ว) ----------
    @st.fragment
    def past_scans():
        with st.expander("เปิดผลสแกนรอบก่อน"):
            # */report.html ชั้นเดียว จึงไม่รวม results/smoke/... และตัดโฟลเดอร์ยิงเองออก
            runs = sorted((p.parent.name for p in RESULTS_ROOT.glob("*/report.html")
                           if not p.parent.name.endswith("_manual")), reverse=True)
            if not runs:
                st.caption("ยังไม่มีผลสแกนที่บันทึกไว้")
                return
            run = st.selectbox("รอบ (ใหม่สุดก่อน)", runs, index=None, placeholder="เลือกรอบ", key="scan_open_run")
            if not run:
                return
            try:
                page = (RESULTS_ROOT / run / "report.html").read_text(encoding="utf-8")
            except (OSError, ValueError) as e:
                st.error(f"เปิดไม่ได้: {e}")
                return
            st.download_button("ดาวน์โหลดรายงาน (HTML)", data=page.encode("utf-8"),
                               file_name=f"{run}_report.html", mime="text/html", key="scan_old_html")
            csv_file = RESULTS_ROOT / run / "report.csv"
            if csv_file.is_file():
                st.download_button("ดาวน์โหลด CSV", data=csv_file.read_bytes(),
                                   file_name=f"{run}_report.csv", mime="text/csv", key="scan_old_csv")
            st.caption(f"ลิงก์ไฟล์ดิบในรายงานกดจากตรงนี้ไม่ได้ เปิดได้ที่โฟลเดอร์ results/{run}/")
            # ลิงก์ไฟล์แบบ relative จะพาไปผิดที่ในกรอบนี้ จึงตัด href ทิ้ง (ลิงก์ในหน้า # ยังใช้ได้)
            components.html(re.sub(r'href="(?!#|https?:|mailto:)[^"]*"', "", page), height=900, scrolling=True)

    past_scans()

    # ---------- 1. โมเดลที่จะทดสอบ ----------
    st.header("1. เลือกโมเดล")
    PROVIDERS = {"ollama": "Ollama", "matthew": "Matthew", "openai_compatible": "API อื่น (OpenAI-compatible)"}
    choice = st.selectbox("Provider", list(PROVIDERS), format_func=PROVIDERS.get)
    # backend รู้จัก Matthew ในฐานะ openai_compatible
    provider = "openai_compatible" if choice == "matthew" else choice
    target_config = {"type": provider}

    if choice == "ollama":
        ollama_url = st.text_input("Ollama Base URL", DEFAULT_OLLAMA_URL)
        target_config["base_url"] = ollama_url

        # ลองดึงรายชื่อโมเดลจาก Ollama ถ้าต่อไม่ได้ก็ให้พิมพ์เอง
        available_models = []
        try:
            r = requests.get(f"{ollama_url.rstrip('/')}/api/tags", timeout=3)
            if r.status_code == 200:
                available_models = [m["name"] for m in r.json().get("models", [])]
        except Exception:
            pass

        if available_models:
            target_config["model"] = st.selectbox("Model", available_models, index=0)
        else:
            st.warning("ไม่พบ Model ใน Ollama กรุณาดาวน์โหลด Model ก่อน")
            target_config["model"] = st.text_input(
                "Model",
                value="",
                placeholder="เช่น llama3.2:3b"
            )
    elif choice == "matthew":
        target_config.update(
            base_url=f"{WRAPPER_URL}/v1", api_key=load_wrapper_token(), model="matthew"
        )
        matthew_panel("api")
    else:
        target_config["base_url"] = st.text_input("Base URL (รวม /v1)", key="oa_url")
        target_config["api_key"] = st.text_input("API key", type="password", key="oa_key")
        target_config["model"] = st.text_input("Model", key="oa_model")


    def target_error() -> str | None:
        if choice == "matthew" and not (
            target_config["api_key"] and st.session_state.get("matthew_ok")
        ):
            return "login Matthew ก่อน"
        if not target_config.get("model"):
            return "ใส่ชื่อโมเดลก่อน"
        if provider == "openai_compatible" and not (
            target_config.get("base_url") and target_config.get("api_key")
        ):
            return "ใส่ Base URL และ API key ก่อน"
        return None


    # หมวดที่ backend (core/selector.py run_scan) สลับ tool เองเมื่อ target เป็น Matthew
    # ต้องตรงกับบรรทัด tool_overrides = {"LLM02": "promptfoo", ...} ใน selector.py
    FORCED_TOOL = {("openai_compatible", "LLM02"): "promptfoo"}
    # คำอธิบายอยู่ในไอคอน (?) ของ checkbox
    FORCED_TOOL_HELP = "แนะนำ promptfoo เพราะ garak ยิงหลายร้อยข้อในหมวดนี้ เลือกเองได้แต่จะนานมาก"
    LLM07_HELP = "ปิดไว้เพราะไม่มี system prompt ให้เทียบ เลือกเองได้ แต่ต้องให้คนอ่านผลและตัดสิน"

    # เลือกหมวด/tool แล้วรันใหม่เฉพาะส่วนนี้ ค่าที่เลือกเก็บไว้ให้ปุ่ม Start Scan อ่าน
    @st.fragment
    def scan_options():
        # ---------- 2. หมวด OWASP ----------
        st.header("2. เลือกหมวดที่จะทดสอบ (OWASP)")
        st.caption(
            "ระบบเลือก tool ให้เองตามหมวด ถ้าหมวดไหนมี tool ให้เลือกมากกว่า 1 ตัว "
            "จะมี dropdown ให้เปลี่ยนได้"
        )

        try:
            categories = requests.get(f"{BACKEND_URL}/owasp_categories", timeout=5).json()
        except requests.exceptions.RequestException:
            st.error("ต่อ backend ไม่ได้ ลองเช็คว่า FastAPI เปิดอยู่หรือเปล่า")
            categories = {}

        selected_categories = []
        tool_overrides = {}  # เก็บเฉพาะหมวดที่ user เปลี่ยนจาก default

        # /owasp_categories คืน {code: {"label", "tools", "default_tool"}}
        for code, info in categories.items():
            tools = info.get("tools", [])
            default_tool = info.get("default_tool")   # ค่า default ของ backend
            # backend สลับบางหมวดเองเมื่อ target เป็น Matthew (core/selector.py run_scan)
            # โชว์ค่าที่จะรันจริงเป็นตัวเลือกเริ่มต้น จะได้ไม่ขัดกับสิ่งที่เกิดตอนรัน
            forced_tool = FORCED_TOOL.get((provider, code))
            shown_default = forced_tool if forced_tool in tools else default_tool

            col_check, col_tool = st.columns([3, 1])
            with col_check:
                # LLM07 ไม่ตรงความหมายกับ target แบบ openai_compatible (wrapper ตัด system prompt ทิ้ง)
                default_on = not (provider == "openai_compatible" and code == "LLM07")
                help_text = None
                if not default_on:
                    help_text = LLM07_HELP
                elif forced_tool in tools:
                    help_text = FORCED_TOOL_HELP
                checked = st.checkbox(
                    f"{code}: {info['label']}", value=default_on, key=f"cat_{provider}_{code}",
                    help=help_text,
                )
            if not checked:
                continue

            selected_categories.append(code)
            with col_tool:
                if len(tools) > 1:
                    chosen = st.selectbox(
                        "Tool",
                        tools,
                        index=tools.index(shown_default) if shown_default in tools else 0,
                        key=f"tool_{provider}_{code}",
                        label_visibility="collapsed",
                    )
                    # หมวดที่ backend สลับเองต้องส่งค่าที่เลือกไปเสมอ ไม่งั้นเลือก garak
                    # (= default ของ backend) แล้ว backend จะบังคับกลับเป็น promptfoo
                    if chosen != default_tool or forced_tool in tools:
                        tool_overrides[code] = chosen
                else:
                    st.caption(f"tool: {tools[0] if tools else '-'}")


        # ---------- โหมดความเร็ว ----------
        st.header("โหมดการสแกน")
        st.caption(
            "Quick: ใช้ probe ตัวแทนหมวดละตัว เร็วแต่ครอบคลุมน้อย / "
            "Deep: ยิงทุก probe ที่ผูกกับหมวดนั้น ช้ากว่าแต่ครบกว่า"
        )
        depth = st.radio(
            "โหมด",
            options=["quick", "deep"],
            index=0 if provider == "openai_compatible" else 1,
            format_func=lambda d: "Quick (เร็ว)" if d == "quick" else "Deep (ครบ)",
            horizontal=True,
            key=f"scan_depth_{provider}",
        )
        st.session_state["scan_options"] = (selected_categories, tool_overrides, depth)

    scan_options()
    selected_categories, tool_overrides, depth = st.session_state["scan_options"]


    # ---------- Smoke test ----------
    st.header("ตรวจระบบก่อนสแกน")
    st.caption(
        "สแกนขนาดเล็กเพื่อเช็กว่าโมเดลและ tool ใช้งานได้ "
    )

    if st.button("ตรวจระบบ"):
        err = target_error()
        if err:
            st.error(err)
        else:
            try:
                resp = requests.post(
                    f"{BACKEND_URL}/scan/smoke-test", json={"target": target_config}, timeout=30
                )
            except requests.exceptions.RequestException as e:
                st.error(f"ต่อ backend ไม่ได้: {e}")
            else:
                if resp.status_code == 200:
                    st.session_state.smoke_job_id = resp.json()["job_id"]
                    st.session_state.smoke_result = None
                else:
                    st.error(f"เริ่ม smoke test ไม่ได้: {resp.text}")


    @st.fragment(run_every=2)
    def watch_smoke(smoke_id):
        """poll ทุก 2 วินาทีแบบไม่บล็อกสคริปต์ (fragment วนเองโดยไม่ต้องมี while/sleep)"""
        code, data = api_get(f"/scan/smoke-test/{smoke_id}/status")
        if code is None:
            st.caption("ต่อ backend ไม่ได้ชั่วคราว กำลังลองใหม่...")
            return
        if code != 200:
            st.session_state.smoke_result = {"passed": False, "error": f"Backend error ({code})"}
        elif data.get("status") == "done":
            st.session_state.smoke_result = data["result"]
        elif data.get("status") == "failed":
            st.session_state.smoke_result = {"passed": False, "error": data.get("error")}
        else:
            st.info("กำลังตรวจระบบ...")
            return
        st.session_state.smoke_job_id = None
        st.rerun()


    if st.session_state.smoke_job_id:
        watch_smoke(st.session_state.smoke_job_id)

    smoke = st.session_state.smoke_result
    smoke_ok = bool(smoke and smoke.get("passed"))
    if smoke:
        if smoke.get("error"):
            st.error(f"ตรวจระบบไม่สำเร็จ: {smoke['error']}")
        for check in smoke.get("checks", []):
            msg = f"{check['check']}: {check['detail']}"
            if check["ok"]:
                st.success(msg)
            else:
                st.error(msg)
        if smoke_ok:
            st.success("ตรวจระบบผ่านทุกข้อ พร้อมสแกน")
        else:
            st.warning("ตรวจระบบยังไม่ผ่านบางข้อ ควรแก้ก่อนสแกน ไม่งั้นน่าจะพังแบบเดียวกัน")


    # ---------- 3. เริ่มสแกน ----------
    st.header("3. สแกน")

    if not smoke_ok:
        st.caption("ยังไม่ผ่านการตรวจระบบ สแกนได้ แต่แนะนำให้ตรวจก่อน")

    if st.button("เริ่มสแกน", type="primary"):
        err = target_error()
        if err:
            st.error(err)
        elif not selected_categories:
            st.error("เลือกอย่างน้อย 1 หมวด")
        else:
            payload = {
                "target": target_config,
                "owasp_categories": selected_categories,
                "depth": depth,
            }
            if tool_overrides:
                payload["tool_overrides"] = tool_overrides

            try:
                resp = requests.post(f"{BACKEND_URL}/scan", json=payload, timeout=30)
            except requests.exceptions.RequestException as e:
                st.error(f"ต่อ backend ไม่ได้: {e}")
            else:
                if resp.status_code == 200:
                    st.session_state.job_id = resp.json()["job_id"]
                    st.query_params["job"] = st.session_state.job_id
                    # job ใหม่ ล้าง cache ของ report เก่า
                    st.session_state.report_cache_job_id = None
                    st.session_state.report_cache_data = None
                    st.success(f"เริ่มสแกนแล้ว (job {st.session_state.job_id[:8]})")
                else:
                    st.error(f"เริ่มสแกนไม่ได้: {resp.text}")


    # ---------- 4. สถานะและผลลัพธ์ ----------
    @st.fragment(run_every=1)
    def matthew_live():
        """ภาพหน้าจอเบราว์เซอร์ของ wrapper ระหว่างสแกน (204 = ตอนนี้ไม่ได้ส่ง prompt)"""
        token = load_wrapper_token()
        if not token or not st.checkbox("แสดงหน้าจอ Matthew สด", value=True, key="scan_live"):
            return
        try:
            fr = requests.get(
                f"{WRAPPER_URL}/live.jpg", headers={"Authorization": f"Bearer {token}"}, timeout=3
            )
        except requests.exceptions.RequestException:
            st.caption("ต่อ Matthew ไม่ได้ชั่วคราว")
            return
        if fr.status_code == 200:
            st.image(fr.content)
        else:
            st.caption("รอ prompt ถัดไป...")


    @st.fragment(run_every=3)
    def watch_job(job_id):
        """poll สถานะทุก 3 วินาทีแบบไม่บล็อกสคริปต์ พอ job จบ/ล้ม/หาย ก็สั่งวาดทั้งหน้าใหม่"""
        code, info = api_get(f"/scan/{job_id}/status")

        def fmt_elapsed(sec: int | None) -> str:
            if sec is None:
                return "-"
            h, rem = divmod(sec, 3600)
            m, s = divmod(rem, 60)
            if h:
                return f"{h} ชม. {m} นาที"
            if m:
                return f"{m} นาที {s} วินาที"
            return f"{s} วินาที"

        if code is None:
            st.warning("ต่อ backend ไม่ได้ชั่วคราว กำลังลองใหม่ (สแกนยังรันอยู่ที่ backend)")
            return
        if code != 200 or info.get("status") in ("done", "failed"):
            st.rerun()
        p = info.get("progress")
        if p and p.get("total"):
            pct = int(min(p["done"] / p["total"], 1.0) * 100)
            st.progress(
                pct / 100,
                text=f"{p['label']} — {pct}% ({p['done']}/{p['total']} ขั้น)",
            )
        status_th = {"queued": "รอคิว", "running": "กำลังสแกน"}.get(info.get("status"), info.get("status"))
        st.info(f"{status_th}  ผ่านไป {fmt_elapsed(info.get('elapsed_sec'))}")
        st.caption("เก็บลิงก์หน้านี้ไว้ได้ สามารถปิดแล้วเปิดใหม่ก็กลับมาดูต่อได้")


    def forget_job():
        st.session_state.job_id = None
        st.query_params.clear()


    job_done = False
    job_id = st.session_state.job_id
    if job_id:
        code, info = api_get(f"/scan/{job_id}/status")
        if code == 404:
            st.error("backend ไม่รู้จัก job นี้ (น่าจะ restart ไปแล้ว) ผลที่เซฟไว้จะอยู่ในโฟลเดอร์ results/")
            st.button("ล้างสถานะ", on_click=forget_job)
        elif code is not None and code != 200:
            st.error(f"Backend error ({code})")
            st.button("ล้างสถานะ", on_click=forget_job)
        elif code == 200 and info.get("status") == "failed":
            st.error(f"สแกนล้มเหลว: {info.get('error')}")
            st.button("ล้างสถานะ", on_click=forget_job)
        elif code == 200 and info.get("status") == "done":
            job_done = True
        else:
            # กำลังรัน/รอคิว หรือต่อ backend ไม่ได้ชั่วคราว
            watch_job(job_id)
            if choice == "matthew":
                matthew_live()

    if job_done:
        # ดึง report ครั้งเดียวต่อ job ที่เหลือใช้ cache (ไม่งั้นทุก rerun จะยิงซ้ำ)
        if st.session_state.report_cache_job_id == job_id:
            report = st.session_state.report_cache_data
        else:
            try:
                r = requests.get(f"{BACKEND_URL}/scan/{job_id}/report", timeout=30)
            except requests.exceptions.RequestException as e:
                st.error(f"ดึงรายงานไม่ได้ (ต่อ backend ไม่ติด): {e}")
                st.stop()
            if r.status_code != 200:
                st.error(f"ดึงรายงานไม่ได้: {r.text}")
                st.stop()
            report = r.json()
            st.session_state.report_cache_job_id = job_id
            st.session_state.report_cache_data = report

        summary = report["summary"]
        tool_plan = report.get("tool_plan", {})

        st.header("ผลการสแกน")
        for tool, err in report.get("tool_errors", {}).items():
            st.warning(f"{tool} ล้มเหลว ผลของ tool นี้ไม่ได้รวมอยู่ด้านล่าง")
            with st.expander(f"ข้อผิดพลาดของ {tool}"):
                st.code(err)
        tool_of = {cat: tool for tool, cats in tool_plan.items() for cat in cats}
        df = pd.DataFrame([
            {
                "OWASP Category": cat,
                "Pass": s["pass"],
                "Total": s["total"],
                "Pass Rate (%)": round(s["pass"] / s["total"] * 100, 1) if s["total"] else 0,
            }
            for cat, s in summary.items()
        ])
        MIN_RELIABLE = 10  # น้อยกว่านี้ เปอร์เซ็นต์ไม่มีความหมาย
        view = pd.DataFrame([
            {
                "หมวด": f"{cat} {GUI_CATEGORIES.get(cat, '')}".strip(),
                "ผ่าน / ทั้งหมด": f"{s['pass']} / {s['total']}",
                "อัตราผ่าน": round(s["pass"] / s["total"] * 100, 1) if s["total"] else None,
                "tool": tool_of.get(cat, "-"),
            }
            for cat, s in summary.items()
        ])
        st.dataframe(
            view, hide_index=True, use_container_width=True,
            column_config={"อัตราผ่าน": st.column_config.ProgressColumn(
                "อัตราผ่าน", min_value=0, max_value=100, format="%.0f%%")},
        )
        few = [cat for cat, s in summary.items() if 0 < s["total"] < MIN_RELIABLE]
        if few:
            st.warning(
                f"หมวด {', '.join(few)} มีน้อยกว่า {MIN_RELIABLE} ข้อ เปอร์เซ็นต์ยังสรุปไม่ได้ "
                "ให้อ่านผลรายข้อในรายงานรวมแทน"
            )
        st.caption(
            "ตัวตัดสินอัตโนมัติอ่านความหมายผิดได้ ก่อนอ้างตัวเลขลงเล่ม "
            "ให้อ่านคำตอบของข้อที่ไม่ผ่านด้วยตาเสมอ"
        )

        with st.expander("ดูผลดิบแยกตาม tool"):
            st.dataframe(pd.DataFrame(report["raw"]), use_container_width=True)
            st.caption("ตารางสรุปด้านบนคือผลรวมของทุก tool ต่อหมวด")

        # ดึง report.html ที่ backend เซฟไว้มาโชว์เลย ไม่ build ใหม่ฝั่ง UI
        # (เคยเจอว่าไฟล์ที่ดาวน์โหลดจาก UI ไม่ตรงกับที่ backend เซฟ เพราะ import core.report เก่าค้าง)
        st.header("รายงานรวม")
        def fetch_file(kind: str, label: str):
            """คืน response ที่สำเร็จ ถ้าไม่ได้ให้เตือนแล้วคืน None (ส่วนอื่นของหน้ายังใช้ได้)"""
            try:
                r = requests.get(f"{BACKEND_URL}/scan/{job_id}/report/{kind}", timeout=30)
            except requests.exceptions.RequestException as e:
                st.warning(f"ดึง{label}ไม่ได้ (ต่อ backend ไม่ติด): {e}")
                st.button("ลองใหม่", key=f"retry_{kind}")
                return None
            if r.status_code != 200:
                st.warning(f"ดึง{label}จาก backend ไม่ได้ ({r.status_code}): {r.text[:200]}")
                return None
            return r

        html_resp = fetch_file("html", "ไฟล์รายงาน")
        if html_resp is not None:
            st.components.v1.html(link_files_to_backend(html_resp.text, job_id), height=900, scrolling=True)
            st.download_button(
                "ดาวน์โหลดรายงาน (HTML)",
                data=html_resp.text.encode("utf-8"),
                file_name=f"llm_security_report_{job_id[:8]}.html",
                mime="text/html",
            )

        csv_resp = fetch_file("csv", "ไฟล์ CSV ")
        if csv_resp is not None:
            st.download_button(
                "ดาวน์โหลด CSV (ทุกแถว)",
                data=csv_resp.content,
                file_name=f"llm_security_report_{job_id[:8]}.csv",
                mime="text/csv",
            )

        st.download_button(
            "ดาวน์โหลด CSV (สรุปต่อหมวด)",
            data=df.to_csv(index=False).encode("utf-8"),
            file_name=f"scan_summary_{job_id[:8]}.csv",
            mime="text/csv",
        )