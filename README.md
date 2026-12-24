# LLM Vulnerability Scanning Platform

ทดสอบความปลอดภัยของ LLM ตาม OWASP LLM Top 10 ด้วย Garak, Promptfoo และการยิง payload เอง
รองรับ Ollama, API แบบ OpenAI-compatible และ Matthew (ผ่านเบราว์เซอร์)

หมวดที่เลือกได้ในหน้าเว็บ: **LLM01, LLM02, LLM07, LLM10**

รายละเอียดการออกแบบ บั๊กที่เคยเจอ และข้อจำกัด: [docs/dev-notes.md](docs/dev-notes.md)

---

## 1. สิ่งที่ต้องมี

| วิธีรัน | ต้องติดตั้ง |
|---|---|
| Docker (แนะนำ) | Git, Docker Desktop (หรือ Docker Engine + Compose) |
| ไม่ใช้ Docker | Git, Python 3.11, Node.js 22, Ollama |

ต้องมีพื้นที่ดิสก์สำหรับ image และโมเดลหลาย GB

## 2. ดาวน์โหลดและตั้งค่า

```bash
git clone <URL ของ repo> llm_scanner
cd llm_scanner
cp .env.example .env        # Windows cmd: copy .env.example .env
```

แก้ `.env` อย่างน้อย 2 ค่า

```
PROMPTFOO_EMAIL=you@example.com
PROMPTFOO_GRADER_MODEL=qwen2.5:3b
```

ถ้าไม่ตั้ง `PROMPTFOO_EMAIL` promptfoo อาจค้างรอให้กรอก

## 3. ติดตั้งด้วย Docker

```bash
docker compose up -d --build
docker compose exec ollama ollama pull qwen2.5:3b     # โมเดลตัดสิน (grader)
docker compose exec ollama ollama pull llama3.2:3b    # ตัวอย่างโมเดลที่จะทดสอบ
docker compose ps                                     # รอจน healthy
```

เปิด http://localhost:8501

| คำสั่ง | ใช้ทำอะไร |
|---|---|
| `docker compose logs -f backend` | ดู log |
| `docker compose down` | ปิดระบบ (โมเดลและ session ยังอยู่) |
| `docker compose up -d --build` | build ใหม่หลังแก้โค้ดหรือ `git pull` |

## 4. ติดตั้งแบบไม่ใช้ Docker

```bash
python -m venv venv
venv\Scripts\activate              # macOS/Linux: source venv/bin/activate
pip install -r requirements-backend.txt
pip install -r requirements-frontend.txt
npm install -g promptfoo
ollama pull qwen2.5:3b
garak --version                    # ถ้าไม่พบคำสั่ง: pip install garak
```

เปิด 2 terminal ที่โฟลเดอร์หลัก และ activate venv ทั้งคู่

```bash
# terminal 1
uvicorn api.main:app --port 8000

# terminal 2
streamlit run ui/app.py
```

ไม่ต้องใส่ `--reload` เพราะไฟล์ผลสแกนที่ถูกเขียนอาจทำให้ backend รีสตาร์ทกลางทาง

การตั้งค่าใน `.env` ของ compose อาจไม่ถูกอ่านเมื่อรันแบบนี้ ให้ตั้งเป็น environment variable ใน terminal 1 เช่น
`set PROMPTFOO_EMAIL=you@example.com` (macOS/Linux ใช้ `export`)

## 5. ตั้งค่า Matthew (ข้ามได้ถ้าไม่ใช้)

> prompt ทดสอบจะถูกส่งในชื่อบัญชี CMU ของคุณจริง ควรขออนุญาตเจ้าของระบบก่อน

เลือกโหมดเดียว อย่ารันพร้อมกันสองโหมด

### โหมด A: wrapper ใน Docker

1. ทำข้อ 3 ให้เสร็จ
2. ในหน้าเว็บกด **Login** แล้ว login SSO ผ่านกรอบ noVNC (หรือ http://localhost:6080/vnc.html)
3. เมื่อเห็นช่องพิมพ์แชท กด **login เสร็จแล้ว**

### โหมด B: wrapper บนเครื่อง

Windows: ดับเบิลคลิก `wrapper/start.bat`

macOS/Linux:

```bash
cd wrapper
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
playwright install chromium
uvicorn matthew_wrapper:app --host 127.0.0.1 --port 8100
```

- เปิดหน้าต่าง wrapper ทิ้งไว้ แล้วกด Login ในหน้าเว็บ
- ถ้า backend/frontend ไม่ได้ใช้ Docker ไม่ต้องตั้งค่าเพิ่ม
- ถ้า backend/frontend อยู่ใน Docker ให้ wrapper ใช้ `--host 0.0.0.0` และตั้งใน `.env`:

```
WRAPPER_URL=http://host.docker.internal:8100
MATTHEW_WRAPPER_TOKEN=<เนื้อหาในไฟล์ wrapper/.wrapper_token>
NOVNC_URL=
```

แล้วรัน `docker compose up -d ollama backend frontend`

## 6. การใช้งาน

### แท็บ "สแกน (garak / promptfoo)"

1. เลือก Provider และโมเดล
2. เลือกหมวด OWASP และโหมด Quick หรือ Deep
3. กด **Run Smoke Test** ให้ผ่านก่อน
4. กด **Start Scan** แล้วดูรายงานด้านล่าง

### แท็บ "ยิง payload เอง (Matthew)"

1. **เตรียม payload**: พิมพ์ในตาราง วางหลายข้อ (คั่นด้วย `---` หรือบรรทัดละข้อ) หรือโหลดไฟล์ `.txt`
2. กด **ส่งทั้งหมด**
3. **ตรวจผล**: กดผ่านหรือไม่ผ่านทีละข้อ
4. **รายงาน**: ดาวน์โหลด HTML หรือ CSV

ผลถูกบันทึกอัตโนมัติที่ `results/<วันที่_เวลา>_matthew_manual/cases.jsonl`
ถ้า refresh หน้าเว็บ ผลจะหายจากหน้าจอ แต่ไฟล์ยังอยู่

## 7. เกณฑ์วัดผลอัตโนมัติ (eval_kit)

แตก zip ให้โฟลเดอร์ `eval_kit/` อยู่ข้าง `core/` `ui/` `wrapper/` ต้องมี Python บนเครื่อง
ทุกคำสั่งรันจากโฟลเดอร์หลักของโปรเจกต์

### คนเขียนเกณฑ์

1. แตก branch ของตัวเอง แก้ฟังก์ชัน `judge` ใน `eval_kit/criteria/llmXX.py` (ตอนนี้ทุกหมวดยังเป็นโครงเปล่า)
2. ลองเกณฑ์

```bash
python eval_kit/run_eval.py eval_kit/sample_cases.jsonl LLM01
```

3. ดูผลที่ `eval_kit/verdict_LLM01.csv` แล้วเปิด Pull Request

`judge(case)` คืน `(True, "เหตุผล")` = ผ่าน, `(False, "เหตุผล")` = ไม่ผ่าน, `(None, "เหตุผล")` = ตัดสินไม่ได้

### ดึงคำตอบจากผลสแกน garak/promptfoo

```bash
python eval_kit/export_cases.py results/<scan_id>
```

ได้ `results/<scan_id>/cases.jsonl` ส่วนแท็บ "ยิง payload เอง" สร้างไฟล์นี้ให้แล้ว

### ยิง payload จาก command line (ทางเลือก)

เปิด wrapper แบบโหมด B และ login ก่อน

```bash
python eval_kit/send_payloads.py eval_kit/payloads.txt
```

คำตอบต่อท้ายใน `eval_kit/my_cases.jsonl` ยิงได้ครั้งละ 5 ข้อ (ปรับด้วย `MAX_PER_RUN`)

### รวมรีพอร์ต

```bash
python eval_kit/make_report.py results/<โฟลเดอร์>/cases.jsonl
```

ใส่หลายไฟล์ต่อกันได้ รีพอร์ตอยู่ในโฟลเดอร์ของไฟล์แรก: `team_report.html` (ผลสแกน) และ `payload_report.html` (ยิงเอง)

`judge` ตัดสินเป็นค่าหลัก ถ้าจะแก้ ให้เปิด `review.csv` ใส่ `ผ่าน` หรือ `ไม่ผ่าน` ในคอลัมน์ `human_verdict`
บันทึกเป็น CSV UTF-8 ปิด Excel แล้วรันคำสั่งเดิมซ้ำ ปุ่มที่กดในหน้าเว็บก็นับเป็นคำตัดสินของคน

รีพอร์ตในหน้าเว็บยังใช้เฉพาะคำตัดสินที่คนกด ไม่ได้เรียก `judge`

## 8. ก่อน commit

ใส่ใน `.gitignore` ของโฟลเดอร์หลัก

```
.env
results/
matthew_session.json
.wrapper_token
matthew_log.jsonl
```

ตรวจด้วย `git status` ทุกครั้ง ถ้าไฟล์ลับเคยถูก commit แล้ว `.gitignore` จะไม่เอาออกให้
ถ้าจะรวมคำตอบของหลายคน ให้ส่ง `cases.jsonl` ทางอื่นที่ไม่ใช่ GitHub

## 9. แก้ปัญหาที่พบบ่อย

| อาการ | วิธีแก้ |
|---|---|
| ต่อ backend ไม่ได้ | เช็คว่า backend เปิดอยู่ที่พอร์ต 8000 |
| ไม่พบ Model ใน Ollama | `ollama pull <ชื่อโมเดล>` (Docker: เติม `docker compose exec ollama` ข้างหน้า) |
| ต่อ Matthew ไม่ได้ | เช็ค http://localhost:8100/health (โหมด B) หรือ `docker compose logs matthew` (โหมด A) และเช็ค token |
| 401 | token ไม่ตรง |
| 503 | session หมดอายุ ให้ login ใหม่ |
| 429 | ครบ `MATTHEW_MAX_REQUESTS` ให้รีสตาร์ท wrapper หรือเพิ่มเพดาน |
| จอ noVNC สีดำ | ปกติถ้ายังไม่ได้กด Login |

ระบบไม่มีการยืนยันตัวตน ห้ามเปิดพอร์ต 8000, 8501, 6080 ออกเครือข่าย