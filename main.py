import asyncio
import json
import os
import shutil
import uuid
import time
from typing import Any, Dict

from fastapi import FastAPI, File, UploadFile, HTTPException
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from analysis import analyze_apk
from diff import compare

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TMP_DIR = os.path.join(BASE_DIR, "tmp")
WEB_DIR = BASE_DIR

os.makedirs(TMP_DIR, exist_ok=True)

app = FastAPI(title="Descopilador Inteligente de APKs", version="1.0.0")

# Serve UI
if os.path.isdir(WEB_DIR):
    app.mount("/", StaticFiles(directory=WEB_DIR, html=True), name="web")


class ProgressChannel:
    def __init__(self):
        self.queue: asyncio.Queue = asyncio.Queue()

    async def send(self, event: Dict[str, Any]):
        await self.queue.put(event)

    async def stream(self):
        while True:
            event = await self.queue.get()
            yield f"data: {json.dumps(event)}\n\n"


TASKS: Dict[str, Dict[str, Any]] = {}


async def run_analysis(task_id: str, path_a: str, path_b: str):
    chan: ProgressChannel = TASKS[task_id]["channel"]
    loop = asyncio.get_running_loop()

    # Progress helpers
    async def p(msg: str, apk: str | None = None, progress: int | None = None, phase: str | None = None, details: Dict[str, Any] | None = None):
        await chan.send({
            "type": "progress",
            "message": msg,
            "apk": apk,
            "progress": progress,
            "phase": phase,
            "details": details or {},
        })

    try:
        await p("Iniciando análise", progress=1, phase="start")
        # Run both analyses in parallel
        async def analyze_one(label: str, path: str):
            start = time.perf_counter()
            await p(f"{label}: preparando", apk=label, progress=2, phase="init")

            def cb_raw(ev: Dict[str, Any]):
                # Enrich with APK label and timing
                prog = ev.get("progress")
                elapsed_ms = int((time.perf_counter() - start) * 1000)
                eta_ms = None
                if isinstance(prog, (int, float)) and prog and prog > 0:
                    try:
                        eta_ms = int(elapsed_ms * (100.0 / float(prog) - 1.0))
                    except Exception:
                        eta_ms = None
                payload = {
                    "type": "progress",
                    "apk": label,
                    "progress": prog,
                    "message": ev.get("message"),
                    "phase": ev.get("phase"),
                    "details": ev.get("details") or {},
                    "elapsed_ms": elapsed_ms,
                    "eta_ms": eta_ms,
                }
                asyncio.run_coroutine_threadsafe(chan.send(payload), loop)

            res = await asyncio.to_thread(analyze_apk, path, cb_raw)
            await p(f"{label}: análise concluída", apk=label, progress=95, phase="done")
            return res

        res_a_task = asyncio.create_task(analyze_one("APK A", path_a))
        res_b_task = asyncio.create_task(analyze_one("APK B", path_b))

        res_a, res_b = await asyncio.gather(res_a_task, res_b_task)

        await p("Calculando diferenças", progress=97, phase="diff")
        diff = await asyncio.to_thread(compare, res_a, res_b)

        TASKS[task_id]["result"] = {
            "a": res_a,
            "b": res_b,
            "diff": diff,
        }
        await p("Concluído", progress=100, phase="done")
        await chan.send({"type": "done"})
    except Exception as ex:
        await chan.send({
            "type": "error",
            "message": str(ex),
        })


@app.post("/api/analyze")
async def api_analyze(apk1: UploadFile = File(...), apk2: UploadFile = File(...)):
    # Basic validations
    for f in [apk1, apk2]:
        if not f.filename.lower().endswith(".apk"):
            raise HTTPException(status_code=400, detail=f"Arquivo inválido: {f.filename}. Envie APKs.")

    task_id = uuid.uuid4().hex
    work_dir = os.path.join(TMP_DIR, task_id)
    os.makedirs(work_dir, exist_ok=True)
    path_a = os.path.join(work_dir, "app_a.apk")
    path_b = os.path.join(work_dir, "app_b.apk")

    try:
        with open(path_a, "wb") as out:
            out.write(await apk1.read())
        with open(path_b, "wb") as out:
            out.write(await apk2.read())
    except Exception as ex:
        shutil.rmtree(work_dir, ignore_errors=True)
        raise HTTPException(status_code=500, detail=f"Falha ao salvar APKs: {ex}")

    chan = ProgressChannel()
    TASKS[task_id] = {"channel": chan, "result": None}

    asyncio.create_task(run_analysis(task_id, path_a, path_b))

    return JSONResponse({"task_id": task_id})


@app.get("/api/progress/{task_id}")
async def api_progress(task_id: str):
    task = TASKS.get(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Tarefa não encontrada")
    chan: ProgressChannel = task["channel"]
    return StreamingResponse(chan.stream(), media_type="text/event-stream")


@app.get("/api/result/{task_id}")
async def api_result(task_id: str):
    task = TASKS.get(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Tarefa não encontrada")
    res = task.get("result")
    if not res:
        return JSONResponse({"status": "pending"})
    return JSONResponse(res)