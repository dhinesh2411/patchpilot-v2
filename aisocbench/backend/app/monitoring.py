"""Aggregate origin metrics for a private monitoring collector."""
import hmac
import os
import time
from pathlib import Path
from fastapi import HTTPException, Request, Response
from .db import connect


def mount(api, path):
    @api.get("/internal/metrics",include_in_schema=False)
    def metrics(request: Request):
        configured=os.getenv("SOC_METRICS_TOKEN_FILE")
        if not configured:
            raise HTTPException(404)
        secret=Path(configured).read_text().strip()
        supplied=request.headers.get("authorization","").encode()
        if len(secret)<32 or not hmac.compare_digest(supplied,("Bearer "+secret).encode()):
            raise HTTPException(403)
        with connect(path) as db:
            now=int(time.time())
            values={
                "investigation_dead_jobs":db.execute("SELECT count(*) FROM work WHERE stage='dead'").fetchone()[0],
                "investigation_overdue_seconds":db.execute("SELECT max(0,?-coalesce(min(due),?)) FROM work WHERE stage!='dead'",(now,now)).fetchone()[0],
                "collector_errors":db.execute("SELECT count(*) FROM collector_state WHERE failures>0").fetchone()[0],
                "delivery_failures":db.execute("SELECT count(*) FROM notification_deliveries WHERE state='failed'").fetchone()[0],
                # AI pipeline health: cases that exhausted model retries, reports issued and model tokens in the last 24h.
                "investigation_recovery_exhausted_24h":db.execute(
                    "SELECT count(*) FROM investigation_reports WHERE outcome='recovery_exhausted' AND created_at>?",(now-86400,)).fetchone()[0],
                "investigation_reports_24h":db.execute(
                    "SELECT count(*) FROM investigation_reports WHERE created_at>?",(now-86400,)).fetchone()[0],
                "model_tokens_24h":db.execute(
                    "SELECT coalesce(sum(coalesce(input_tokens,0)+coalesce(output_tokens,0)),0) FROM model_usage WHERE created_at>?",
                    (now-86400,)).fetchone()[0],
            }
        lines=[]
        for name,value in values.items():
            lines.extend((f"# TYPE soc_{name} gauge",f"soc_{name} {value}"))
        return Response("\n".join(lines)+"\n",media_type="text/plain; version=0.0.4")
