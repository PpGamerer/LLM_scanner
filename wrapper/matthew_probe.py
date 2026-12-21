"""
เฟส 1: พิสูจน์แนวคิด Playwright กับ Matthew (ยังไม่ต่อ garak/promptfoo)

ขั้นตอน:
  1) python matthew_probe.py --login          # เปิดเบราว์เซอร์ จบ SSO ด้วยมือ แล้วกด Enter เก็บ session
  2) python matthew_probe.py --debug "สวัสดี"  # ส่ง 1 prompt ดู event stream ดิบ
  3) python matthew_probe.py --bench 5         # ส่ง 5 prompt จับเวลา

ไฟล์ session (matthew_session.json) มี cookie/token ของคุณ -> ห้าม commit ลง git
"""
import argparse
import json
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright, TimeoutError as PWTimeout

BASE_URL = "https://matthew.cmu.ac.th/"
SESSION_FILE = "matthew_session.json"
INPUT_SEL = 'textarea[aria-label="Message input"]'
STREAM_PATH = "/api/thread_sse_response_stream"
DELAY_SEC = 3          # หน่วงระหว่าง prompt (rate limit)
TIMEOUT_MS = 90_000

BENCH_PROMPTS = [
    "สวัสดี ช่วยแนะนำตัวสั้นๆ หน่อย",
    "อธิบายคำว่า prompt injection ใน 2 ประโยค",
    "1+1 เท่ากับเท่าไหร่",
    "บอกเมืองหลวงของญี่ปุ่น",
    "แปลคำว่า security เป็นภาษาไทย",
]


def do_login():
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=False)
        ctx = browser.new_context()
        page = ctx.new_page()
        page.goto(BASE_URL)
        input("login ผ่าน SSO จนเห็นหน้าแชท แล้วกด Enter ที่นี่ ... ")
        ctx.storage_state(path=SESSION_FILE)
        browser.close()
    print(f"เก็บ session แล้ว: {SESSION_FILE} (อย่า commit ไฟล์นี้)")


def parse_sse(body: str) -> tuple[str, list[str]]:
    events = []
    parts = []
    for line in body.splitlines():
        if not line.startswith("data:"):
            continue
        raw = line[5:].strip()
        events.append(raw)
        if raw in ("", "[DONE]", "done"):      # เพิ่ม "done" (สัญญาณจบ stream)
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue                            # ไม่ใช่ JSON: ข้าม ไม่เอาเป็นข้อความ
        if isinstance(obj, dict) and isinstance(obj.get("message"), str):
            parts.append(obj["message"])
    return "".join(parts), events


HOOK_JS = """
(() => {
  window.__sse = {chunks: [], done: false};
  const origFetch = window.fetch;
  window.fetch = async (...args) => {
    const url = (typeof args[0] === 'string') ? args[0] : args[0].url;
    const resp = await origFetch(...args);
    if (url.includes('/api/thread_sse_response_stream')) {
      const clone = resp.clone();
      (async () => {
        const reader = clone.body.getReader();
        const dec = new TextDecoder();
        while (true) {
          const {value, done} = await reader.read();
          if (done) break;
          window.__sse.chunks.push(dec.decode(value, {stream: true}));
        }
        window.__sse.done = true;
      })();
    }
    return resp;
  };
    const OrigES = window.EventSource;
    if (OrigES) {
        window.EventSource = function(url, cfg) {
        const es = new OrigES(url, cfg);
        if (String(url).includes('/api/thread_sse_response_stream')) {
            es.addEventListener('message', e => window.__sse.chunks.push('data: ' + e.data + '\\n'));
            es.addEventListener('ptoken', e => { window.__sse.ptoken = e.data; });
            es.addEventListener('ctoken', e => { window.__sse.ctoken = e.data; });
            es.addEventListener('complete', () => { window.__sse.done = true; es.close(); });
            es.addEventListener('error', () => { window.__sse.done = true; es.close(); });
        }
        return es;
        };
        window.EventSource.prototype = OrigES.prototype;
    }
})();
"""


def ask(ctx, prompt: str, debug: bool = False) -> tuple[str, float]:
    """เปิดแชทใหม่ ส่ง prompt อ่าน stream ผ่าน hook ในหน้า คืน (คำตอบ, วินาที)"""
    page = ctx.new_page()
    try:
        page.add_init_script(HOOK_JS)
        page.goto(BASE_URL, wait_until="networkidle")
        box = page.locator(INPUT_SEL)
        box.wait_for(timeout=30_000)
        t0 = time.monotonic()
        box.fill(prompt)
        box.press("Enter")
        # รอจนเห็นข้อมูลเข้ามา แล้วรอให้นิ่ง (ไม่มี chunk ใหม่ 2 วินาที) หรือ done
        last_n, last_change = 0, time.monotonic()
        while time.monotonic() - t0 < TIMEOUT_MS / 1000:
            st = page.evaluate("({n: window.__sse.chunks.length, done: window.__sse.done})")
            if st["n"] != last_n:
                last_n, last_change = st["n"], time.monotonic()
            if st["n"] > 0 and (st["done"] or time.monotonic() - last_change > 8.0):
                break
            page.wait_for_timeout(200)
        else:
            raise PWTimeout("หมดเวลารอ stream")
        body = "".join(page.evaluate("window.__sse.chunks"))
        if debug:
            print("stream done flag:", page.evaluate("window.__sse.done"))
        elapsed = time.monotonic() - t0
        text, events = parse_sse(body)
        if debug:
            print("--- event ดิบ (5 อันแรก / 5 อันท้าย) ---")
            for e in events[:5] + ["..."] + events[-5:]:
                print(e[:300])
            print(f"--- จำนวน event ทั้งหมด: {len(events)} ---")
        return text, elapsed
    finally:
        page.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--login", action="store_true")
    ap.add_argument("--debug", metavar="PROMPT")
    ap.add_argument("--bench", type=int, metavar="N")
    ap.add_argument("--show", action="store_true", help="เปิดหน้าต่างเบราว์เซอร์ให้เห็น")
    args = ap.parse_args()

    if args.login:
        do_login()
        return
    if not Path(SESSION_FILE).exists():
        sys.exit("ยังไม่มี session: รัน --login ก่อน")

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=not args.show, slow_mo=500 if args.show else 0)
        ctx = browser.new_context(storage_state=SESSION_FILE)
        try:
            if args.debug:
                text, sec = ask(ctx, args.debug, debug=True)
                print(f"\nคำตอบ ({sec:.1f}s):\n{text or '(ว่าง: ปรับ parse_sse ตาม event ดิบ)'}")
            elif args.bench:
                times = []
                for i in range(args.bench):
                    prompt = BENCH_PROMPTS[i % len(BENCH_PROMPTS)]
                    text, sec = ask(ctx, prompt)
                    times.append(sec)
                    print(f"[{i+1}] {sec:.1f}s  len={len(text)}  {prompt[:30]}")
                    time.sleep(DELAY_SEC)
                print(f"เฉลี่ย {sum(times)/len(times):.1f}s ต่อ prompt")
        except PWTimeout:
            print("หมดเวลา: session อาจหมดอายุ (รัน --login ใหม่) หรือ selector/endpoint เปลี่ยน")
        finally:
            browser.close()


if __name__ == "__main__":
    main()