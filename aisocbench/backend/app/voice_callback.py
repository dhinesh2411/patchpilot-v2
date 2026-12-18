"""Tenant-specific, replay-safe Vapi end-of-call callbacks."""
import hmac
import json
import os
import re
import time
from pathlib import Path

from fastapi import HTTPException, Request
from .db import connect, transaction
from .research_agent import redact


def mount_voice_callback(api, path):
    @api.post("/api/integrations/vapi/{tenant}/callback")
    async def callback(tenant: str, request: Request):
        config_path = os.getenv("SOC_VOICE_CALLBACKS_FILE")
        configs = json.loads(Path(config_path).read_text()) if config_path else {}
        config = configs.get(tenant)
        if not config:
            raise HTTPException(403, "Voice callback unavailable")
        secret = Path(config["tokenFile"]).read_text().strip()
        supplied = request.headers.get("authorization", "").encode()
        if len(secret) < 32 or not hmac.compare_digest(supplied, ("Bearer " + secret).encode()):
            raise HTTPException(403, "Invalid provider authentication")
        raw = bytearray()
        async for chunk in request.stream():
            if len(raw) + len(chunk) > 256 * 1024:
                raise HTTPException(413, "Call report too large")
            raw.extend(chunk)
        try:
            payload = json.loads(raw)["message"]
            call_id = payload["call"]["id"]
            reason = payload["endedReason"]
            if payload["type"] != "end-of-call-report" or not re.fullmatch(r"[\w-]{1,128}", call_id) or not re.fullmatch(r"[a-z0-9.-]{1,128}", reason):
                raise ValueError()
        except (ValueError, KeyError, TypeError, RecursionError):
            raise HTTPException(400, "Invalid end-of-call report") from None
        now = int(time.time())
        with connect(path) as db, transaction(db):
            call = db.execute("SELECT * FROM voice_calls WHERE tenant_id=? AND provider_id=?", (tenant,call_id)).fetchone()
            if not call:
                raise HTTPException(404, "Unknown tenant call")
            if call["completed_at"]:
                return {"accepted": True, "duplicate": True}
            answered = reason in {"customer-ended-call","assistant-ended-call"}
            transcript = None
            if config.get("retainTranscript") is True:
                artifact = payload.get("artifact")
                text = artifact.get("transcript") if isinstance(artifact, dict) else None
                if isinstance(text,str):
                    transcript = redact(text[:8000])
            db.execute("UPDATE voice_calls SET state=?,ended_reason=?,completed_at=?,transcript=? WHERE tenant_id=? AND provider_id=?",
                       ("ended" if answered else "unanswered",reason,now,transcript,tenant,call_id))
            db.execute("INSERT INTO events(tenant_id,case_id,kind,message,created_at) VALUES (?,?,?,?,?)",
                       (tenant,call["case_id"],"voice_ended" if answered else "voice_unanswered","Provider ended call: "+reason,now))
        return {"accepted": True, "duplicate": False}
