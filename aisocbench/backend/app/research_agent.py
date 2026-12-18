"""One bounded private-agent call over evidence already authorized by the research query."""
import asyncio
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

import httpx

TOKENS = re.compile(
    r"(?-i:-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+PRIVATE KEY-----)|\b(?:(?:Bearer|Basic)\s+[a-z0-9._~+/=-]+|(?:nvapi-|sk[-_]|gh[pous]_|github_pat_|glpat-|hf_|gsk_|pplx-|csk-|r8_|xox[baprs]-)[a-z0-9_-]{12,}|(?-i:AIza)[0-9A-Za-z_-]{20,}|(?-i:(?:AKIA|ASIA)[0-9A-Z]{16})|(?-i:eyJ)[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\b)",
    re.I,
)
_URL_CREDS = re.compile(r"(https?://)[^:\s/@]+:[^@\s/@]+@", re.I)
_KV_SECRETS = re.compile(
    r"""(['"]?)\b(password|passwd|pwd|secret|token|api_key|apikey|access_token|refresh_token|client_secret|authorization)\1\s*([=:])\s*(?:(['"])[^'"\r\n]*\4|[^\s&;,)"']+)""",
    re.I,
)


def redact(value: str) -> str:
    value = TOKENS.sub("[redacted]", value)
    value = _URL_CREDS.sub(r"\1[redacted]@", value)
    return _KV_SECRETS.sub(r"\1\2\1\3\4[redacted]\4", value)


def redact_obj(value):
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        return [redact_obj(v) for v in value]
    if isinstance(value, dict):
        return {str(k): redact_obj(v) for k, v in value.items()}
    return value


def env_token(name: str) -> str:
    token_file = (os.getenv(f"{name}_FILE") or "").strip()
    token_env = (os.getenv(name) or "").strip()
    if token_file and token_env:
        raise ValueError(f"Configure one source for {name}")
    return Path(token_file).read_text(encoding="utf-8").strip() if token_file else token_env


def _env_token():
    return env_token("SOC_AGENT_TOKEN")


def settings(tenant, role):
    path = os.getenv("SOC_RESEARCH_AGENTS_FILE")
    if path:
        config = json.loads(Path(path).read_text(encoding="utf8")).get(tenant,{})
        if not isinstance(config, dict):
            raise ValueError("Invalid research agent config")
        roles = config.get("roles",[])
        if not isinstance(roles, list):
            raise ValueError("Invalid research agent roles")
        if role not in roles:
            return None
        model = config["model"].strip() if isinstance(config.get("model"), str) else config["model"]
        token_file = config.get("tokenFile").strip() if isinstance(config.get("tokenFile"), str) else config.get("tokenFile")
        token_val = config.get("token").strip() if isinstance(config.get("token"), str) else config.get("token")
        token = Path(token_file).read_text(encoding="utf8").strip() if token_file else (token_val or _env_token())
    else:
        model = (os.getenv("SOC_AI_MODEL") or "").strip()
        token = _env_token()
        if not model or not token:
            return None
        raw_roles = (os.getenv("SOC_RESEARCH_ROLES") or "").strip()
        roles = [r.strip() for r in raw_roles.split(",") if r.strip()] if raw_roles else ["intel", "assistant"]
        if role not in roles:
            return None
    if not re.fullmatch(r"[A-Za-z0-9_./:@+-]{1,128}",model) or TOKENS.search(model):
        raise ValueError("Invalid configured model")
    origin = os.getenv("SOC_RESEARCH_AGENT_ORIGIN") or os.getenv("SOC_AGENT_ORIGIN") or "http://agent:8081"
    url = urlsplit(origin)
    internal = url.hostname in {"agent","localhost","127.0.0.1","::1"}
    if (not url.hostname or url.username or url.password or url.path not in {"","/"} or url.query or url.fragment
            or not (url.scheme=="https" or url.scheme=="http" and internal)):
        raise ValueError("Invalid private agent origin")
    if not re.fullmatch(r"[!-~]{32,512}",token):
        raise ValueError("Invalid service credential")
    return model,token,origin.rstrip("/")


def text(value,limit):
    if not isinstance(value,str) or not 0<len(value.strip())<=limit:
        raise ValueError("Invalid text")
    return redact(value.strip())[:limit]


def validate(body, evidence):
    summary = text(body["summary"],900)
    findings = body["findings"]
    if not isinstance(findings,list) or not 1<=len(findings)<=5:
        raise ValueError("Invalid findings")
    validated=[]
    for row in findings:
        refs=row["recordIds"]
        if (row["type"] not in {"observation","hypothesis","contradiction"} or not isinstance(refs,list)
                or not 1<=len(refs)<=6 or any(type(i) is not int or not 1<=i<=len(evidence) for i in refs)):
            raise ValueError("Invalid citation")
        validated.append({"type":row["type"],"text":text(row["text"],450),
                          "evidenceIds":list(dict.fromkeys(evidence[i-1]["id"] for i in refs))})
    gaps=body.get("gaps",[])
    if not isinstance(gaps,list) or len(gaps)>5:
        raise ValueError("Invalid coverage gaps")
    out={"status":"assessed","summary":summary,"findings":validated,"gaps":[text(g,200) for g in gaps]}
    usage=body.get("usage")
    if usage is not None:
        keys=("inputTokens","outputTokens")
        if not isinstance(usage,dict) or not all(type(usage.get(k)) is int and 0<=usage[k]<=2**31-1 for k in keys):
            raise ValueError("Invalid usage")
        out["usage"]={k:usage[k] for k in keys}
    return out


async def run_agent(report,config,transport=None):
    model,token,origin=config
    if TOKENS.search(model):
        return {"model":"[redacted]","status":"unavailable"}
    items=report["items"][:12]
    base={"model":model}
    if not items:
        return {**base,"status":"no_evidence"}
    records=[{"seq":i,"kind":"observation","title":row["source"][:160],"detail":row["detail"][:1000]}
             for i,row in enumerate(items,1)]
    body={"role":report["kind"],"model":model,"context":{"records":records,"prompt":report["prompt"][:360],
          "partial":len(report["items"])>len(records)}}
    async def request():
        async with httpx.AsyncClient(transport=transport,timeout=48,follow_redirects=False,trust_env=False) as client:
            async with client.stream("POST",origin+"/v1/analyze",json=body,
                    headers={"Authorization":"Bearer "+token,"Accept-Encoding":"identity"}) as response:
                if response.status_code!=200:
                    return {**base,"status":"unavailable"}
                if response.headers.get("Content-Encoding","identity")!="identity":
                    raise ValueError("Invalid response encoding")
                raw=bytearray()
                async for chunk in response.aiter_bytes():
                    if len(raw)+len(chunk)>64000:
                        raise ValueError("Oversized response")
                    raw.extend(chunk)
                return {**base,**validate(json.loads(raw),items)}
    try:
        return await asyncio.wait_for(request(),timeout=50)
    except (httpx.HTTPError,asyncio.TimeoutError):
        return {**base,"status":"unavailable"}
    except (ValueError,KeyError,TypeError,AttributeError,RecursionError):
        return {**base,"status":"invalid_result"}


def assess(tenant,report):
    try:
        configured=settings(tenant,report["kind"])
        return asyncio.run(run_agent(report,configured)) if configured else None
    except (OSError,ValueError,KeyError,TypeError,AttributeError):
        return {"model":"unconfigured","status":"unavailable"}
