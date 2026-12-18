"""Passive tenant-authorized VirusTotal v3 reports for public indicators typed by the user."""
import asyncio
import ipaddress
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

import httpx

HASH = re.compile(r"(?:[a-f\d]{32}|[a-f\d]{40}|[a-f\d]{64})")
DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
SECTIONS = {"file":"files","ip":"ip_addresses","domain":"domains"}
PRIVATE_SUFFIXES = {"internal","local","localhost","test","invalid","example","onion","lan","corp","home","arpa"}


def indicators(prompt):
    found = []
    for word in prompt.lower().split():
        value = word.strip("()[]<>,;!\"'").rstrip(".")
        if HASH.fullmatch(value):
            kind = "file"
        else:
            try:
                addr = ipaddress.ip_address(value)
                if not addr.is_global or addr.is_multicast or "%" in value:
                    continue
                value,kind = str(addr),"ip"
            except ValueError:
                if (len(value)>253 or not DOMAIN.fullmatch(value) or value.rsplit(".",1)[-1] in PRIVATE_SUFFIXES):
                    continue
                kind = "domain"
        if (kind,value) not in found:
            found.append((kind,value))
        if len(found)==3:
            break
    return found


def iso(seconds=None):
    if seconds is None:
        return datetime.now(timezone.utc).isoformat()
    return datetime.fromtimestamp(seconds,timezone.utc).isoformat()


async def lookup(items, key, transport=None):
    async with httpx.AsyncClient(transport=transport, timeout=4, follow_redirects=False, trust_env=False) as client:
        async def one(kind,value):
            url = "https://www.virustotal.com/api/v3/"+SECTIONS[kind]+"/"+quote(value,safe="")
            citation = {"provider":"VirusTotal","indicator":value,"kind":kind,"url":url,"queriedAt":iso(),"status":"unavailable"}
            try:
                async def fetch():
                    async with client.stream("GET", url,headers={"x-apikey":key,"Accept-Encoding":"identity"}) as result:
                        if result.status_code!=200:
                            citation["status"]={404:"not_found",429:"rate_limited"}.get(result.status_code,"unavailable")
                            return
                        if result.headers.get("Content-Encoding","identity")!="identity":
                            return
                        raw=bytearray()
                        async for chunk in result.aiter_bytes():
                            if len(raw)+len(chunk)>1024*1024:
                                return
                            raw.extend(chunk)
                        data=json.loads(raw)["data"]
                        if data.get("type")!={"file":"file","ip":"ip_address","domain":"domain"}[kind]:
                            return
                        attr=data["attributes"]
                        stats=attr.get("last_analysis_stats") or {}
                        keys=("malicious","suspicious","harmless","undetected")
                        if not all(type(stats.get(k)) is int and 0<=stats[k]<=100000 for k in keys):
                            citation["status"]="no_statistics"
                            return
                        citation.update(status="found",counts={k:stats[k] for k in keys})
                        date=attr.get("last_analysis_date")
                        if type(date) is int and 0<date<4102444800:
                            citation["lastAnalysisAt"]=iso(date)
                await asyncio.wait_for(fetch(),timeout=6)
            except (httpx.HTTPError, asyncio.TimeoutError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
                pass
            return citation
        return await asyncio.gather(*(one(kind,value) for kind,value in items))


def enrich(tenant,prompt):
    path = os.getenv("SOC_INTEL_PROVIDERS_FILE")
    items = indicators(prompt)
    if not path or not items:
        return [],None
    try:
        config=json.loads(Path(path).read_text(encoding="utf-8")).get(tenant,{})
        if config.get("virusTotalEnabled") is not True:
            return [],None
        key=Path(config["apiKeyFile"]).read_text(encoding="utf-8").strip()
        if not re.fullmatch(r"[\w-]{12,256}",key,re.ASCII):
            raise ValueError()
        return asyncio.run(lookup(items,key)), "VirusTotal counts describe engine observations at the cited time. Attribution requires independent evidence."
    except (OSError,KeyError,TypeError,ValueError,AttributeError):
        return [], "External intelligence configuration is unavailable. No provider result was collected."
