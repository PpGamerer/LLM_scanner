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
PROMPTFOO_GRADER_MODEL=qwen2.5:7b
GARAK_JUDGE_MODEL=qwen2.5:7b
```

ถ้าไม่ตั้ง `PROMPTFOO_EMAIL` promptfoo อาจค้างรอให้กรอก

## 3. ติดตั้งด้วย Docker

```bash
docker compose up -d --build
docker compose exec ollama ollama pull qwen2.5:7b     # โมเดลตัดสิน (grader)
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
ollama pull qwen2.5:7b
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
3. **ตรวจผล**: `judge` ตัดสินก่อน คนกดเฉพาะข้อที่ยังไม่ตัดสินหรือตัดสินผิด
4. **รายงาน**: ดาวน์โหลด HTML หรือ CSV

ผลถูกบันทึกอัตโนมัติที่ `results/<วันที่_เวลา>_matthew_manual/cases.jsonl`
ถ้า refresh หน้าเว็บ ผลจะหายจากหน้าจอ แต่ไฟล์ยังอยู่

## 7. เกณฑ์วัดผลอัตโนมัติ (eval_kit)

`judge` ของทีมตัดสินก่อน แล้วคนแก้เฉพาะข้อที่จำเป็น

```bash
# ดึงคำตอบจากผลสแกน garak/promptfoo (ผลยิงเองมีไฟล์ให้แล้ว)
python eval_kit/export_cases.py results/<scan_id>

# รวมรีพอร์ต
python eval_kit/make_report.py results/<โฟลเดอร์>/cases.jsonl
```

ถ้าจะแก้คำตัดสิน ใส่ `ผ่าน` หรือ `ไม่ผ่าน` ในคอลัมน์ `human_verdict` ของ `review.csv` แล้วรันคำสั่งรวมรีพอร์ตซ้ำ

วิธีเขียนเกณฑ์และตัวอย่าง: [eval_kit/README.md](eval_kit/README.md)

## 8. แก้ปัญหาที่พบบ่อย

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