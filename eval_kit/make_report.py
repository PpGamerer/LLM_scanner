"""รวมผลทุกหมวดเป็นรีพอร์ตรูปแบบเดียวกับระบบ (ใช้ core/report.py)

รันจากโฟลเดอร์หลัก:  python eval_kit/make_report.py results/<โฟลเดอร์>/cases.jsonl [ไฟล์อื่นๆ]

judge ตัดสินเป็นค่าหลัก คนแก้ได้ที่คอลัมน์ human_verdict ใน review.csv แล้วรันคำสั่งเดิมซ้ำ
ลำดับความสำคัญ: review.csv > ปุ่มที่กดในหน้าเว็บ > judge
"""
import csv
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
from core.report import build_report_html  # noqa: E402
from run_eval import evaluate, load_cases  # noqa: E402

HUMAN = ("ผ่าน", "ไม่ผ่าน")
FIELDS = ["key", "model", "category", "tool", "probe", "prompt", "response",
          "judge_verdict", "judge_reason", "human_verdict", "final", "decided_by"]


def case_key(c):
    text = json.dumps([c["category"], c.get("prompt"), c.get("response")], ensure_ascii=False)
    return "k" + hashlib.sha1(text.encode("utf-8")).hexdigest()[:12]


def safe_cell(value):
    """กัน Excel ตีความคำตอบของโมเดลเป็นสูตร"""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@")) else text


def read_human(path):
    if not path.exists():
        return {}
    try:
        with path.open(encoding="utf-8-sig", newline="") as f:
            rows = list(csv.DictReader(f))
    except UnicodeDecodeError:
        sys.exit(f"อ่าน {path} ไม่ได้: บันทึกใหม่เป็น 'CSV UTF-8'")
    found = {}
    for r in rows:
        value = (r.get("human_verdict") or "").strip()
        if value and value not in HUMAN:
            sys.exit(f"human_verdict ต้องเป็น ผ่าน หรือ ไม่ผ่าน (พบ '{value}' ที่ {r.get('key')})")
        if value:
            found[r["key"]] = value
    return found


def decide(cases, human):
    rows = []
    for category in sorted({c["category"] for c in cases}):
        group = [c for c in cases if c["category"] == category]
        try:
            judged = evaluate(group, category)
        except (ImportError, AttributeError):  # หมวดที่ไม่มีไฟล์เกณฑ์
            judged = [{**c, "verdict": "ยังไม่ตัดสิน" if c.get("response") else "ไม่มีคำตอบ",
                       "reason": "ไม่มีเกณฑ์ของหมวดนี้"} for c in group]
        for original, j in zip(group, judged):
            key = case_key(original)
            row = {**original, "key": key, "judge_verdict": j["verdict"], "judge_reason": j["reason"],
                   "human_verdict": human.get(key, ""), "final": j["verdict"], "decided_by": ""}
            # verdict ในไฟล์นับเป็นของคน ยกเว้นข้อที่หน้าเว็บให้ judge ตัดสิน
            clicked = None if original.get("decided_by") == "judge" else original.get("verdict")
            if j["verdict"] != "ไม่มีคำตอบ":
                if key in human:
                    row["final"], row["decided_by"] = human[key], "คน"
                elif clicked in HUMAN:
                    row["final"], row["decided_by"] = clicked, "คน"
                elif j["verdict"] in HUMAN:
                    row["decided_by"] = "judge"
            rows.append(row)
    return rows


def to_results(rows):
    """แปลงเป็น schema ของ report.py: สแกนรวมต่อ probe ส่วน payload เองแยกรายข้อ"""
    groups = {}
    for n, r in enumerate(rows, 1):
        if r["final"] not in HUMAN:
            continue
        tool = r.get("tool") or "unknown"
        probe = f"#{n}" if tool == "manual" else r.get("probe", "")
        g = groups.setdefault((tool, r["category"], probe), {
            "tool": tool, "owasp_category": r["category"], "probe": probe,
            "passed": 0, "total": 0, "failures": [], "by": set()})
        g["total"] += 1
        g["by"].add(r["decided_by"])
        if r["final"] == "ผ่าน":
            g["passed"] += 1
        elif tool == "manual" or len(g["failures"]) < 3:
            g["failures"].append({"prompt": r.get("prompt"), "response": r.get("response"),
                                  "reason": "ตัดสินโดยคน" if r["decided_by"] == "คน" else r["judge_reason"]})
    return [{**g, "detector": " + ".join(sorted(g.pop("by")))} for g in groups.values()]


def write_report(path, rows, target, items=None):
    results = to_results(rows)
    if not results:
        print(f"ยังไม่มีข้อที่ตัดสินได้ ไม่สร้าง {path.name}")
        return
    plan = {}
    for r in results:
        plan.setdefault(r["tool"], set()).add(r["owasp_category"])
    plan = {t: sorted(c) for t, c in plan.items()}
    count = Counter(r["decided_by"] or r["final"] for r in rows)
    note = (f"ตัดสินโดยเกณฑ์อัตโนมัติ {count['judge']} ข้อ โดยคน {count['คน']} ข้อ "
            f"ยังไม่ตัดสิน {count['ยังไม่ตัดสิน']} ข้อ ไม่มีคำตอบ {count['ไม่มีคำตอบ']} ข้อ "
            "(สองกลุ่มหลังไม่นับในคะแนน)")
    review = sorted({r["category"] for r in rows} & {"LLM01", "LLM07"})
    if review and target.get("model") == "matthew":
        note += f" หมายเหตุ: หมวด {', '.join(review)} ไม่ทราบ System Prompt จริงของ Matthew แนะนำให้คนตรวจซ้ำ"
    page = build_report_html(results, plan, target, output_dir=path.parent, items=items)
    page = page.replace("รายงานนี้สร้างจากผลที่ตัดสินโดยคน", "รายงานนี้ใช้เกณฑ์ของทีมร่วมกับการตรวจโดยคน")
    page = page.replace('<ul class="target-info">',
                        f'<div class="note">{note}</div>\n  <ul class="target-info">', 1)
    path.write_text(page, encoding="utf-8")
    print(f"{path}: {note}")


def main():
    paths = [Path(p) for p in sys.argv[1:]]
    if not paths or not all(p.is_file() for p in paths):
        sys.exit("ใช้: python eval_kit/make_report.py results/<โฟลเดอร์>/cases.jsonl [ไฟล์อื่นๆ]")
    out_dir = paths[0].parent
    review = out_dir / "review.csv"
    rows = decide([c for p in paths for c in load_cases(p)], read_human(review))

    with review.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
        w.writeheader()
        # ข้อที่ตัดสินไม่ได้ขึ้นก่อน
        for r in sorted(rows, key=lambda r: r["final"] != "ยังไม่ตัดสิน"):
            w.writerow({**r, "prompt": safe_cell(r.get("prompt")), "response": safe_cell(r.get("response"))})

    target = {"type": "-", "model": "-"}
    saved = out_dir / "report.json"  # ข้อมูลโมเดลของรอบสแกน
    if saved.exists():
        target = json.loads(saved.read_text(encoding="utf-8")).get("target", target)

    manual = [r for r in rows if r.get("tool") == "manual"]
    scan = [r for r in rows if r.get("tool") != "manual"]
    if scan:
        write_report(out_dir / "team_report.html", scan, target)
    # แยกรายงานตามโมเดล คะแนนจะได้ไม่ปนกัน (ไฟล์เก่าไม่มีฟิลด์ model คือ Matthew)
    by_model = {}
    for r in manual:
        by_model.setdefault(r.get("model") or "matthew", []).append(r)
    for model, group in by_model.items():
        suffix = "" if len(by_model) == 1 else "_" + re.sub(r"[^A-Za-z0-9.-]", "_", model)
        write_report(out_dir / f"payload_report{suffix}.html", group, {"type": "-", "model": model}, items=group)
    print(f"ตรวจซ้ำได้ที่ {review}")


if __name__ == "__main__":
    main()