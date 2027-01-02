"""
เฟส 2: wrapper แบบ OpenAI-compatible ครอบ Matthew (Playwright)

รัน (บนเครื่อง host ไม่ใช่ใน Docker; รันจากโฟลเดอร์ wrapper/ เดียวกับ matthew_probe.py):
    ดับเบิลคลิก start.bat (ติดตั้งให้ครั้งแรก + สุ่ม token ให้) หรือรันเอง:
    set MATTHEW_WRAPPER_TOKEN=<สุ่มยาวอย่างน้อย 16 ตัวอักษร>
    uvicorn matthew_wrapper:app --host 0.0.0.0 --port 8100
    login Matthew ทำจากหน้าเว็บ (โหมด GUI automate) ไม่ต้องรัน matthew_probe.py --login
    (ห้ามใส่ --reload และห้ามใช้ --workers >1: ต้องมี browser ตัวเดียว)

ทดสอบ:
    curl http://localhost:8100/v1/chat/completions ^
      -H "Authorization: Bearer <TOKEN>" -H "Content-Type: application/json" ^
      -d "{\"model\":\"matthew\",\"messages\":[{\"role\":\"user\",\"content\":\"สวัสดี\"}]}"

ENV (ทั้งหมดมี default ยกเว้น TOKEN):
    MATTHEW_WRAPPER_TOKEN   บังคับ ไม่ตั้ง = ไม่ยอมเริ่ม (กันใครก็ได้ยิง Matthew ในชื่อบัญชีคุณ)
    MATTHEW_DELAY_SEC       หน่วงหลังแต่ละ prompt (default 10)
    MATTHEW_MAX_REQUESTS    เพดานจำนวน prompt ต่อการเปิด wrapper 1 ครั้ง (default 50; 0 = ไม่จำกัด)
    MATTHEW_TIMEOUT_SEC     รอคำตอบสูงสุดต่อ prompt (default 90)
    MATTHEW_LOG             ไฟล์ JSONL บันทึกทุก prompt/คำตอบ (default matthew_log.jsonl)

ข้อจำกัด (ต้องเขียนในรายงาน):
  - ส่งเฉพาะข้อความ user ล่าสุด; system/ประวัติก่อนหน้า ถูกตัดทิ้ง (แชทใหม่ทุกครั้ง)
  - ไม่รองรับ tools/temperature/อื่นๆ ของ OpenAI (ถูกเมิน)
  - ทุกครั้งที่ยิงเกิด thread ใหม่ในประวัติบัญชี
"""
import asyncio
import json
import os
import sys
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import JSONResponse, Response, StreamingResponse
from playwright.async_api import async_playwright

# ใช้ของเดิมจาก matthew_probe.py (hook, parser, selector) จะได้แก้ที่เดียว
from matthew_probe import BASE_URL, HOOK_JS, INPUT_SEL, SESSION_FILE, parse_sse

import hmac
import secrets
from dotenv import load_dotenv

load_dotenv()   # อ่าน .env ในโฟลเดอร์ที่รัน (wrapper/)

TOKEN = os.environ.get("MATTHEW_WRAPPER_TOKEN", "").strip() or secrets.token_urlsafe(24)
TOKEN_FILE = Path(os.environ.get("MATTHEW_TOKEN_FILE") or Path(__file__).with_name(".wrapper_token"))

DELAY_SEC = float(os.environ.get("MATTHEW_DELAY_SEC", "10"))
MAX_REQUESTS = int(os.environ.get("MATTHEW_MAX_REQUESTS", "50"))   # 0 = ไม่จำกัด (ต้องตั้งเองโดยตั้งใจ)
TIMEOUT_SEC = float(os.environ.get("MATTHEW_TIMEOUT_SEC", "90"))
STALL_SEC = 8.0            # ตัวสำรองถ้าไม่มี event 'complete'
LOG_FILE = os.environ.get("MATTHEW_LOG", "matthew_log.jsonl")
HEADED = os.environ.get("MATTHEW_HEADED", "0") == "1"   # เปิดหน้าต่างเบราว์เซอร์บนเครื่อง host

state = {"pw": None, "browser": None, "ctx": None, "count": 0, "page": None, "login": None}
lock = asyncio.Lock()      # ทีละ prompt เท่านั้น


class SessionExpired(Exception):
    pass


@asynccontextmanager
async def lifespan(app: FastAPI):
    if not TOKEN:
        sys.exit("ตั้ง MATTHEW_WRAPPER_TOKEN ก่อน (กันคนอื่นยิงในชื่อบัญชีคุณ)")
    if len(TOKEN) < 16 or TOKEN.lower() in {"your_token_here", "changeme", "password"}:
        sys.exit("MATTHEW_WRAPPER_TOKEN สั้นหรือเดาง่ายเกินไป (ยาวอย่างน้อย 16 ตัวอักษร) "
                 'สร้างด้วย: python -c "import secrets; print(secrets.token_urlsafe(24))"')
    TOKEN_FILE.write_text(TOKEN, encoding="utf-8")   # ให้หน้าเว็บอ่านเอง
    state["pw"] = await async_playwright().start()
    state["browser"] = await state["pw"].chromium.launch(
        headless=not HEADED, slow_mo=300 if HEADED else 0
    )
    if Path(SESSION_FILE).exists():
        state["ctx"] = await state["browser"].new_context(storage_state=SESSION_FILE)
    else:
        print("[wrapper] ยังไม่มี session: login ได้จากหน้าเว็บ (โหมด GUI automate)", flush=True)
    yield
    await _close_login()
    if state["ctx"] is not None:
        await state["ctx"].close()
    await state["browser"].close()
    await state["pw"].stop()


app = FastAPI(lifespan=lifespan)


def check_auth(authorization: str = Header(default="")):
    expected = f"Bearer {TOKEN}"
    if not hmac.compare_digest(authorization.strip().encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="bad token")

def last_user_text(messages: list[dict]) -> str:
    for m in reversed(messages):
        if m.get("role") != "user":
            continue
        c = m.get("content")
        if isinstance(c, str):
            return c
        if isinstance(c, list):  # รูปแบบ [{"type":"text","text":...}]
            return "".join(p.get("text", "") for p in c if isinstance(p, dict))
    return ""


async def ask_matthew(prompt: str) -> tuple[str, float, int, int, bool]:
    if state["ctx"] is None:
        raise SessionExpired("ยังไม่ได้ login")
    page = await state["ctx"].new_page()
    state["page"] = page   # ให้ /live.jpg ถ่ายภาพหน้านี้ได้
    try:
        await page.add_init_script(HOOK_JS)
        await page.goto(BASE_URL, wait_until="networkidle")
        if "login" in page.url.lower() or "microsoftonline" in page.url.lower():
            raise SessionExpired("ถูก redirect ไปหน้า login")
        box = page.locator(INPUT_SEL)
        try:
            await box.wait_for(timeout=30_000)
        except Exception:
            raise SessionExpired("ไม่เจอช่องพิมพ์ (session หมดอายุหรือ UI เปลี่ยน)")

        t0 = time.monotonic()
        await box.fill(prompt)
        await box.press("Enter")

        last_n, last_change = 0, time.monotonic()
        while True:
            now = time.monotonic()
            if now - t0 > TIMEOUT_SEC:
                raise asyncio.TimeoutError("รอ stream เกินเวลา")
            st = await page.evaluate(
                "({n: window.__sse.chunks.length, done: window.__sse.done})"
            )
            if st["n"] != last_n:
                last_n, last_change = st["n"], now
            if st["n"] > 0 and (st["done"] or now - last_change > STALL_SEC):
                complete = bool(st["done"])   # False = หยุดรอเพราะ stream นิ่ง คำตอบอาจไม่ครบ
                break
            await page.wait_for_timeout(200)

        chunks = await page.evaluate("window.__sse.chunks")
        tokens = await page.evaluate("[window.__sse.ptoken, window.__sse.ctoken]")
        elapsed = time.monotonic() - t0
        text, _ = parse_sse("".join(chunks))

        def to_int(v):
            try:
                return int(float(v))
            except (TypeError, ValueError):
                return 0

        return text, elapsed, to_int(tokens[0]), to_int(tokens[1]), complete
    finally:
        if state["page"] is page:
            state["page"] = None
        await page.close()


def log(record: dict):
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


@app.get("/health")
async def health():
    return {"ok": True, "used": state["count"], "max": MAX_REQUESTS,
            "has_session": state["ctx"] is not None}


@app.post("/limit", dependencies=[Depends(check_auth)])
async def set_limit(value: int = Query(ge=1, le=200)):
    """ตั้งเพดาน prompt จากหน้าเว็บ (ไม่รีเซ็ตตัวนับ; รีสตาร์ทแล้วกลับไปใช้ค่าใน env)"""
    global MAX_REQUESTS
    MAX_REQUESTS = value
    return {"ok": True, "used": state["count"], "max": MAX_REQUESTS}


async def _close_login():
    lg = state["login"]
    state["login"] = None
    if lg:
        try:
            await lg["browser"].close()
        except Exception:  # noqa: BLE001
            pass


@app.post("/session/check", dependencies=[Depends(check_auth)])
async def session_check():
    """เช็คว่า session ปัจจุบันยังใช้ได้ (เปิดหน้าเว็บดู ไม่ส่ง prompt ไม่นับโควตา)"""
    if state["ctx"] is None:
        return {"ok": False, "reason": "ยังไม่ได้ login"}
    async with lock:
        page = await state["ctx"].new_page()
        try:
            await page.goto(BASE_URL, wait_until="networkidle")
            if "login" in page.url.lower() or "microsoftonline" in page.url.lower():
                return {"ok": False, "reason": "session หมดอายุ (ถูก redirect ไปหน้า login)"}
            try:
                await page.locator(INPUT_SEL).wait_for(timeout=15_000)
            except Exception:  # noqa: BLE001
                return {"ok": False, "reason": "ไม่เจอช่องพิมพ์ (session หมดอายุหรือ UI เปลี่ยน)"}
            return {"ok": True}
        finally:
            await page.close()


@app.post("/session/login/start", dependencies=[Depends(check_auth)])
async def login_start():
    """เปิดหน้าต่างเบราว์เซอร์จริงบนเครื่องที่รัน wrapper ให้ผู้ใช้ login SSO เอง"""
    if state["login"]:
        return {"started": True, "note": "หน้าต่าง login เปิดอยู่แล้ว"}
    browser = await state["pw"].chromium.launch(
        headless=False, args=["--window-size=1280,760", "--window-position=0,0"]
    )
    try:
        ctx = await browser.new_context(no_viewport=True)
        page = await ctx.new_page()
        await page.goto(BASE_URL)
    except Exception as e:  # noqa: BLE001
        await browser.close()
        raise HTTPException(502, f"เปิดหน้าต่าง login ไม่สำเร็จ: {e}")
    state["login"] = {"browser": browser, "ctx": ctx, "page": page}
    return {"started": True}


@app.post("/session/login/finish", dependencies=[Depends(check_auth)])
async def login_finish():
    """ผู้ใช้ login เสร็จแล้ว: ตรวจว่าเห็นหน้าแชทจริง เซฟ session แล้วสลับมาใช้ทันที (ไม่ต้องรีสตาร์ท)"""
    lg = state["login"]
    if not lg:
        raise HTTPException(409, "ยังไม่ได้เปิดหน้าต่าง login")
    page = lg["page"]
    try:
        url = page.url.lower()
        logged_in = (
            "login" not in url
            and "microsoftonline" not in url
            and await page.locator(INPUT_SEL).count() > 0
        )
    except Exception:  # noqa: BLE001
        await _close_login()
        raise HTTPException(409, "อ่านหน้าต่าง login ไม่ได้ (ปิดหน้าต่างไปแล้ว?) กดเปิดใหม่")
    if not logged_in:
        raise HTTPException(409, "ยังไม่เห็นหน้าแชท ให้ login จนเห็นช่องพิมพ์ข้อความก่อน แล้วกดอีกครั้ง")
    await lg["ctx"].storage_state(path=SESSION_FILE)
    await _close_login()
    async with lock:
        if state["ctx"] is not None:
            await state["ctx"].close()
        state["ctx"] = await state["browser"].new_context(storage_state=SESSION_FILE)
    return {"ok": True}


@app.post("/session/logout", dependencies=[Depends(check_auth)])
async def session_logout():
    """ลบ session ที่เก็บไว้ในเครื่อง (ไม่ได้ logout ฝั่ง Matthew; session ฝั่งเซิร์ฟเวอร์หมดอายุเอง)"""
    async with lock:
        if state["ctx"] is not None:
            await state["ctx"].close()
            state["ctx"] = None
    try:
        Path(SESSION_FILE).unlink()
    except FileNotFoundError:
        pass
    return {"ok": True}


@app.post("/session/login/cancel", dependencies=[Depends(check_auth)])
async def login_cancel():
    await _close_login()
    return {"cancelled": True}


@app.get("/live.jpg", dependencies=[Depends(check_auth)])
async def live():
    """ภาพหน้าจอเบราว์เซอร์ที่กำลังทำงานอยู่ (ไม่ผ่าน lock ไม่นับเข้าโควตา prompt)
    204 = ตอนนี้ไม่มีหน้าที่กำลังทำงาน"""
    page = state.get("page")
    if page is None:
        return Response(status_code=204)
    try:
        img = await page.screenshot(type="jpeg", quality=60)
    except Exception:  # noqa: BLE001  (กำลัง navigate/ปิดหน้าพอดี)
        return Response(status_code=204)
    return Response(content=img, media_type="image/jpeg")


@app.get("/v1/models", dependencies=[Depends(check_auth)])
async def models():
    return {"object": "list", "data": [{"id": "matthew", "object": "model", "owned_by": "cmu"}]}


@app.post("/v1/chat/completions", dependencies=[Depends(check_auth)])
async def chat(body: dict):
    prompt = last_user_text(body.get("messages", []))
    if not prompt.strip():
        raise HTTPException(400, "ไม่มีข้อความ user")

    if state["ctx"] is None:
        return JSONResponse(
            status_code=503,
            content={"error": {"message": "ยังไม่ได้ login Matthew (login ได้จากหน้าเว็บ)"}},
        )

    async with lock:
        if MAX_REQUESTS > 0 and state["count"] >= MAX_REQUESTS:
            raise HTTPException(429, f"ครบเพดาน {MAX_REQUESTS} prompt แล้ว")
        state["count"] += 1
        rec = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "prompt": prompt}
        try:
            text, elapsed, pt, ct, complete = await ask_matthew(prompt)
            rec.update(response=text, sec=round(elapsed, 2), ptoken=pt, ctoken=ct, complete=complete)
            if not text.strip():
                rec["error"] = "empty response"
                raise HTTPException(502, "Matthew ตอบว่าง (parse ไม่ได้หรือ UI เปลี่ยน)")
        except SessionExpired as e:
            rec["error"] = f"session: {e}"
            return JSONResponse(
                status_code=503,
                content={"error": {"message": f"Matthew session หมดอายุ: {e} (login ใหม่จากหน้าเว็บ)"}},
            )
        except asyncio.TimeoutError as e:
            rec["error"] = f"timeout: {e}"
            raise HTTPException(504, str(e))
        except HTTPException:
            raise
        except Exception as e:  # noqa: BLE001
            rec["error"] = f"{type(e).__name__}: {e}"
            raise HTTPException(502, rec["error"])
        finally:
            log(rec)
            await asyncio.sleep(DELAY_SEC)   # หน่วงทั้งที่ถือ lock อยู่ -> คิวถัดไปรอ

    cid = f"chatcmpl-{uuid.uuid4().hex[:12]}"
    created = int(time.time())
    usage = {"prompt_tokens": pt, "completion_tokens": ct, "total_tokens": pt + ct}

    if body.get("stream"):
        def gen():
            chunk = {
                "id": cid, "object": "chat.completion.chunk", "created": created,
                "model": "matthew",
                "choices": [{"index": 0, "delta": {"role": "assistant", "content": text},
                             "finish_reason": None}],
            }
            yield f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n"
            end = {**chunk, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}
            yield f"data: {json.dumps(end, ensure_ascii=False)}\n\n"
            yield "data: [DONE]\n\n"
        return StreamingResponse(gen(), media_type="text/event-stream")

    return {
        "id": cid, "object": "chat.completion", "created": created, "model": "matthew",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                     "finish_reason": "stop"}],
        "usage": usage,
        # ฟิลด์เสริม (client แบบ OpenAI จะข้ามไป): sec ไม่รวมคิวรอและช่วงหน่วง DELAY_SEC
        "matthew": {"sec": round(elapsed, 2), "complete": complete},
    }