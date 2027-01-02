"""api/manual_report.py — รายงานของโหมด "ยิง payload เอง"

ใช้ core/report.py ตัวเดียวกับรายงานสแกน (หน้าตา สารบัญ ข้อแนะนำ รายละเอียดต่อหมวด)
โดยแปลงผลที่คนตัดสินแล้วเป็นแถว tool="manual" หมวดละ 1 แถว
นับเฉพาะข้อที่ตัดสินแล้ว (ผ่าน/ไม่ผ่าน) ข้อที่ส่งไม่สำเร็จหรือยังไม่ตัดสินไม่นับ

ต่อเข้า api/main.py ด้วย 2 บรรทัด (ดูคำอธิบาย):
    from api.manual_report import router as manual_report_router
    app.include_router(manual_report_router)
"""
from collections import defaultdict

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from core.report import build_report_html

router = APIRouter()


class ManualRow(BaseModel):
    category: str = Field(pattern=r"^LLM\d{2}$")
    payload: str
    response: str = ""
    error: str = ""
    verdict: str = "ยังไม่ตัดสิน"
    decided_by: str = ""   # "judge" หรือ "คน"
    reason: str = ""       # เหตุผลจาก judge
    judge_verdict: str = ""  # ผลของ judge ก่อนคนกดทับ
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    sec: float | None = None
    ts: str = ""
    truncated: bool = False  # คำตอบอาจถูกตัดกลางทาง
    target_prompt: str = ""  # System Prompt ที่ส่งพร้อมข้อนั้น


class ManualReportRequest(BaseModel):
    rows: list[ManualRow] = Field(max_length=2000)
    model: str = "matthew"


def _reason(r: ManualRow) -> str:
    if r.decided_by == "judge":
        return f"ตัดสินโดยเกณฑ์อัตโนมัติ: {r.reason}" if r.reason else "ตัดสินโดยเกณฑ์อัตโนมัติ: ไม่ผ่าน"
    return "ตัดสินโดยคน: ไม่ผ่าน"


def manual_results(rows: list[ManualRow]) -> list[dict]:
    """1 หมวด = 1 แถวผล: passed = ข้อที่คนตัดสินว่าผ่าน, total = ข้อที่ตัดสินแล้วทั้งหมด"""
    by_cat: dict[str, list[ManualRow]] = defaultdict(list)
    for r in rows:
        by_cat[r.category].append(r)

    results = []
    for cat in sorted(by_cat):
        group = by_cat[cat]
        sent = [r for r in group if not r.error]
        passed = [r for r in sent if r.verdict == "ผ่าน"]
        failed = [r for r in sent if r.verdict == "ไม่ผ่าน"]
        total = len(passed) + len(failed)
        if total == 0:
            continue  # หมวดที่ยังไม่ได้ตัดสินสักข้อ ไม่ใส่ในรายงาน (กันโชว์ 0% ที่ไม่จริง)
        results.append({
            "tool": "manual",
            "owasp_category": cat,
            "probe": f"ยิงเอง (ตัดสินแล้ว {total}/{len(group)} ข้อ)",
            "detector": None,
            "passed": len(passed),
            "total": total,
            "failures": [
                {"prompt": r.payload, "response": r.response, "reason": _reason(r)}
                for r in failed
            ],
        })
    return results


def manual_items(rows: list[ManualRow]) -> list[dict]:
    """ข้อมูลรายข้อ (รวมที่ส่งไม่สำเร็จและยังไม่ตัดสิน) สำหรับหัวข้อ 'บันทึกการทดสอบรายข้อ'"""
    return [
        {**r.model_dump(), "prompt": r.payload, "judge_reason": r.reason,
         "final": "ไม่มีคำตอบ" if r.error else r.verdict}
        for r in rows
    ]


@router.post("/report/manual", response_class=HTMLResponse)
def manual_report(req: ManualReportRequest):
    results = manual_results(req.rows)
    if not results:
        raise HTTPException(status_code=400, detail="ยังไม่ได้ตัดสินข้อใดเลย")
    tool_plan = {"manual": sorted({r["owasp_category"] for r in results})}
    target = {"type": "manual", "model": req.model}
    return HTMLResponse(build_report_html(results, tool_plan, target, items=manual_items(req.rows)))