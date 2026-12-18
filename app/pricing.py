"""LLM pricing: live provider rate card (models API) + per-call USD cost calculation.

Real token counts come from each provider response. Cost rules:
  1. If the response carries provider cost fields (e.g. OpenCode ``usage.cost`` / ``usage.opencode.list_cost``),
     those exact values are stored by the harness (``cost_source='provider'``).
  2. Otherwise (historical rows / providers without cost fields) cost is computed from the model rate card
     fetched from ``GET {llm.baseUrl}/models`` (or operator pricing in config) — clearly labelled ``computed``.
Never invents numbers: when neither is available cost stays NULL.
"""
from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from .config import AppConfig

CACHE_TTL_SECONDS = 900  # re-check the provider rate card at most every 15 minutes (and always when a model is missing)
NEGATIVE_CACHE_TTL_SECONDS = 120
REGISTRY_URL = "https://models.dev/api.json"
_REGISTRY_CACHE: dict[str, Any] = {"data": None, "at": 0.0, "lock": threading.Lock()}
REGISTRY_TTL_SECONDS = 12 * 3600


def models_url(base_url: str) -> str:
    base = str(base_url or "").strip().rstrip("/")
    if base.endswith("/chat/completions"):
        base = base[: -len("/chat/completions")]
    if base.endswith("/models"):
        return base
    return base + "/models"


def _float(v: Any) -> float | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        try:
            return float(v.strip())
        except Exception:
            return None
    return None


def _parse_model_entry(entry: dict[str, Any]) -> dict[str, Any] | None:
    """Parse pricing from provider model entries. Supports:
      - OpenCode / models.dev style: cost.text.input.price / cost.text.output.price / cost.text.input.cache.read (+ multipliers)
      - models.dev registry style: cost.input / cost.output / cost.cache_read (per 1M)
      - OpenRouter style: pricing.prompt / pricing.completion / pricing.input_cache_read (strings per token)
      - flat inputPerM / outputPerM entries
    """
    cost = entry.get("cost") if isinstance(entry.get("cost"), dict) else {}
    text = cost.get("text") if isinstance(cost.get("text"), dict) else {}
    inp = text.get("input") if isinstance(text.get("input"), dict) else (cost.get("input") if isinstance(cost.get("input"), dict) else {})
    out = text.get("output") if isinstance(text.get("output"), dict) else (cost.get("output") if isinstance(cost.get("output"), dict) else {})
    input_price = (_float(inp.get("price")) if isinstance(inp, dict) and inp.get("price") is not None else _float(cost.get("input")))
    output_price = (_float(out.get("price")) if isinstance(out, dict) and out.get("price") is not None else _float(cost.get("output")))
    cache = inp.get("cache") if isinstance(inp, dict) and isinstance(inp.get("cache"), dict) else {}
    cache_read = _float(cache.get("read"))
    cache_write = _float(cache.get("write"))
    if cache_read is None:
        cache_read = _float(cost.get("cache_read", cost.get("cacheRead")))
    if cache_write is None:
        cache_write = _float(cost.get("cache_write", cost.get("cacheWrite")))
    # OpenRouter / per-token pricing block
    pricing = entry.get("pricing") if isinstance(entry.get("pricing"), dict) else None
    if pricing is not None:
        def _per_m(v: Any) -> float | None:
            f = _float(v)
            if f is None:
                return None
            # OpenRouter returns USD-per-token strings; small numbers < 0.01 are per-token
            return f * 1_000_000 if abs(f) < 0.01 else f
        if input_price is None:
            input_price = _per_m(pricing.get("prompt", pricing.get("input")))
        if output_price is None:
            output_price = _per_m(pricing.get("completion", pricing.get("output")))
        if cache_read is None:
            cache_read = _per_m(pricing.get("input_cache_read", pricing.get("cache_read")))
        if cache_write is None:
            cache_write = _per_m(pricing.get("input_cache_write", pricing.get("cache_write")))
    if input_price is None:
        input_price = _float(entry.get("inputPerM"))
    if output_price is None:
        output_price = _float(entry.get("outputPerM"))
    if input_price is None and output_price is None:
        return None
    multipliers = cost.get("multipliers") if isinstance(cost.get("multipliers"), list) else []
    if not multipliers and isinstance(entry.get("multipliers"), list):
        multipliers = entry.get("multipliers")
    out_entry = {
        "id": entry.get("id"), "canonicalId": entry.get("canonical_id"), "name": entry.get("name"),
        "inputPerM": input_price, "outputPerM": output_price,
        "cacheReadPerM": cache_read, "cacheWritePerM": cache_write,
        "multipliers": multipliers, "currency": "USD",
    }
    for extra_key in ("registryProvider", "registryProviderName"):
        if entry.get(extra_key):
            out_entry[extra_key] = entry.get(extra_key)
    return out_entry


def _norm_api(base: str) -> str:
    b = str(base or "").strip().rstrip("/").lower()
    for suffix in ("/chat/completions", "/responses", "/messages"):
        if b.endswith(suffix):
            b = b[: -len(suffix)]
    return b.rstrip("/")


def _load_registry() -> dict[str, Any] | None:
    now = time.time()
    with _REGISTRY_CACHE["lock"]:
        if _REGISTRY_CACHE.get("data") is not None and (now - float(_REGISTRY_CACHE.get("at") or 0)) < REGISTRY_TTL_SECONDS:
            return _REGISTRY_CACHE["data"]
        try:
            resp = httpx.get(REGISTRY_URL, timeout=12.0, headers={"Accept": "application/json", "User-Agent": "PatchPilot/2.0 pricing"})
            if resp.status_code >= 400:
                return _REGISTRY_CACHE.get("data")
            data = resp.json()
            if isinstance(data, dict) and data:
                _REGISTRY_CACHE["data"] = data
                _REGISTRY_CACHE["at"] = now
                return data
        except Exception:
            return _REGISTRY_CACHE.get("data")
    return None


def _registry_lookup(base_url: str, model: str) -> dict[str, Any] | None:
    """Fallback vendor price lookup from the public models.dev pricing registry API when the provider's own /models
    endpoint does not expose prices (e.g. OpenAI / Anthropic / many OpenAI-compatible gateways)."""
    data = _load_registry()
    if not isinstance(data, dict):
        return None
    target_api = _norm_api(base_url)
    target_model = str(model or "")
    short = target_model.split("/")[-1]
    base_host = ""
    try:
        from urllib.parse import urlparse
        base_host = (urlparse(target_api).hostname or "").lower()
    except Exception:
        base_host = ""

    def _models_for(prov: dict[str, Any]) -> dict[str, Any]:
        m = prov.get("models")
        return m if isinstance(m, dict) else {}

    def _entry(prov_id: str, prov: dict[str, Any], mid: str, mv: dict[str, Any]) -> dict[str, Any] | None:
        cost = mv.get("cost") if isinstance(mv.get("cost"), dict) else {}
        inp, outp = _float(cost.get("input")), _float(cost.get("output"))
        if inp is None and outp is None:
            return None
        parsed = _parse_model_entry({"id": mid, "canonicalId": mv.get("id"), "name": mv.get("name"),
                                     "cost": {"input": inp, "output": outp,
                                              "cache_read": _float(cost.get("cache_read")),
                                              "cache_write": _float(cost.get("cache_write"))}})
        if parsed:
            parsed["registryProvider"] = prov_id
            parsed["registryProviderName"] = prov.get("name")
        return parsed

    # 1) exact provider API URL match
    for prov_id, prov in data.items():
        if not isinstance(prov, dict):
            continue
        api = _norm_api(str(prov.get("api") or ""))
        if api and target_api and (api == target_api or (base_host and api.split("/")[2:3] and base_host in api)):
            # prefer exact api equality; fall through to host match only if provider name/host aligns
            if api == target_api or (prov_id.lower() in base_host) or (base_host and base_host in api):
                models = _models_for(prov)
                for mid in (target_model, short):
                    if mid in models and isinstance(models[mid], dict):
                        e = _entry(str(prov_id), prov, mid, models[mid])
                        if e:
                            e["sourceDetail"] = f"models.dev registry provider '{prov_id}' (API URL match)"
                            return e
    # 2) exact model id match across providers; accept only when provider host matches or the match is unambiguous
    matches: list[tuple[str, dict[str, Any], str, dict[str, Any]]] = []
    for prov_id, prov in data.items():
        if not isinstance(prov, dict):
            continue
        models = _models_for(prov)
        for mid in (target_model, short):
            if mid in models and isinstance(models[mid], dict):
                cost = models[mid].get("cost") if isinstance(models[mid].get("cost"), dict) else {}
                if _float(cost.get("input")) is not None or _float(cost.get("output")) is not None:
                    matches.append((str(prov_id), prov, mid, models[mid]))
                break
    if len(matches) == 1:
        prov_id, prov, mid, mv = matches[0]
        e = _entry(prov_id, prov, mid, mv)
        if e:
            e["sourceDetail"] = f"models.dev registry provider '{prov_id}' (unique model id match)"
            return e
    if len(matches) > 1:
        for prov_id, prov, mid, mv in matches:
            api = _norm_api(str(prov.get("api") or ""))
            if base_host and base_host in api:
                e = _entry(prov_id, prov, mid, mv)
                if e:
                    e["sourceDetail"] = f"models.dev registry provider '{prov_id}' (host match)"
                    return e
    return None


def _parse_ts(value: Any) -> datetime:
    if isinstance(value, datetime):
        dt = value
    else:
        dt = datetime.fromisoformat(str(value or "").replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _hours_match(spec: Any, hour: float) -> bool:
    if not isinstance(spec, dict):
        return False
    def _h(v: Any) -> float | None:
        if isinstance(v, (int, float)):
            return float(v)
        if isinstance(v, str) and ":" in v:
            try:
                h, m = v.split(":", 1)
                return int(h) + int(m) / 60.0
            except Exception:
                return None
        return None
    ok = True
    if "gte" in spec:
        g = _h(spec["gte"])
        ok = ok and g is not None and hour >= g
    if "lt" in spec:
        l = _h(spec["lt"])
        ok = ok and l is not None and hour < l
    if "gt" in spec:
        g = _h(spec["gt"])
        ok = ok and g is not None and hour > g
    if "lte" in spec:
        l = _h(spec["lte"])
        ok = ok and l is not None and hour <= l
    return ok


def _cond_match(cond: Any, dt: datetime) -> bool:
    if not isinstance(cond, dict):
        return False
    checks: list[bool] = []
    if "all" in cond and isinstance(cond["all"], list):
        checks.append(all(_cond_match(c, dt) for c in cond["all"]))
    if "any" in cond and isinstance(cond["any"], list):
        checks.append(any(_cond_match(c, dt) for c in cond["any"]))
    if isinstance(cond.get("utc_days"), dict) and isinstance(cond["utc_days"].get("in"), list):
        day = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"][dt.weekday()]
        checks.append(day in [str(x).lower()[:3] for x in cond["utc_days"]["in"]])
    hour = dt.hour + dt.minute / 60.0 + dt.second / 3600.0
    if isinstance(cond.get("utc_hours"), dict):
        checks.append(_hours_match(cond["utc_hours"], hour))
    if isinstance(cond.get("utc_hours"), (int, float, str)):
        checks.append(_hours_match({"gte": cond["utc_hours"], "lt": _shift_hour(cond["utc_hours"])}, hour))
    return bool(checks) and all(checks)


def _shift_hour(v: Any) -> float | None:
    if isinstance(v, (int, float)):
        return float(v) + 1
    if isinstance(v, str) and ":" in v:
        try:
            h, m = v.split(":", 1)
            return int(h) + 1 + int(m) / 60.0
        except Exception:
            return None
    return None


def effective_multiplier(multipliers: list[Any] | None, created_at: Any = None) -> float:
    """Apply provider time-window multipliers (e.g. OpenCode list-price peak hours)."""
    if not multipliers:
        return 1.0
    try:
        dt = _parse_ts(created_at) if created_at else datetime.now(timezone.utc)
    except Exception:
        dt = datetime.now(timezone.utc)
    factor = 1.0
    for m in multipliers:
        if not isinstance(m, dict):
            continue
        when = m.get("when")
        if _cond_match(when, dt):
            f = _float(m.get("factor"))
            if f is not None:
                factor = max(factor, f)
    return factor


class PricingService:
    """Fetches/caches provider model pricing and computes USD cost from real tokens."""

    def __init__(self, config: AppConfig, *, cache_path: str | Path | None = None, force_refresh: bool = False):
        self.config = config
        self.cache_path = Path(cache_path) if cache_path else (config.data_path() / "pricing-cache.json")
        self.force_refresh = force_refresh
        self._lock = threading.Lock()
        self._cache: dict[str, Any] | None = None
        self._loaded = False
        self._tried: set[str] = set()

    def _ensure(self) -> None:
        if not self._loaded:
            self._load_or_fetch()
            self._loaded = True

    def ensure_fresh(self, *, force: bool = False) -> None:
        """Re-check the live provider/registry pricing API (force=True bypasses the cache TTL)."""
        if force:
            self.force_refresh = True
            self._loaded = False
            self._tried.clear()
            self._cache = None
        self._ensure()

    @staticmethod
    def _has_model(cache: dict[str, Any] | None, model: str) -> bool:
        if not cache:
            return False
        models = cache.get("models") if isinstance(cache.get("models"), dict) else {}
        if not models:
            return False
        if model in models or model.split("/")[-1] in models:
            return True
        return any(isinstance(v, dict) and (v.get("id") == model or v.get("canonicalId") == model) for v in models.values())

    # ------------------------------------------------------------------ cache / fetch
    def _load_cache(self) -> dict[str, Any] | None:
        try:
            if self.cache_path.is_file():
                data = json.loads(self.cache_path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and data.get("baseUrl") == self.config.llm.baseUrl:
                    return data
        except Exception:
            pass
        return None

    def _load_or_fetch(self, force_model: str | None = None) -> None:
        with self._lock:
            cached = self._load_cache()
            now = time.time()
            model = str(self.config.llm.model or "")
            age = now - float((cached or {}).get("fetchedAt") or 0)
            if cached and not self.force_refresh and not force_model and age < CACHE_TTL_SECONDS:
                has_model = self._has_model(cached, model)
                negative_ok = cached.get("source") == "unavailable" and age < NEGATIVE_CACHE_TTL_SECONDS and not cached.get("models")
                if has_model or negative_ok:
                    self._cache = cached
                    return
            fetched = self._fetch()
            models: dict[str, Any] = dict((fetched or {}).get("models") or {})
            source = (fetched or {}).get("source")
            source_detail = (fetched or {}).get("sourceDetail")
            models_url_used = (fetched or {}).get("modelsUrl") or models_url(self.config.llm.baseUrl)
            if not self._has_model({"models": models}, model):
                reg = _registry_lookup(self.config.llm.baseUrl, model)
                if reg:
                    models[model] = reg
                    models.setdefault(model.split("/")[-1], reg)
                    if isinstance(reg.get("id"), str):
                        models.setdefault(reg["id"], reg)
                    source = "models.dev registry" if not fetched else "provider_models_api + models.dev registry"
                    source_detail = reg.get("sourceDetail")
            if models:
                doc: dict[str, Any] = {
                    "baseUrl": self.config.llm.baseUrl, "modelsUrl": models_url_used,
                    "fetchedAt": now, "fetchedAtIso": datetime.now(timezone.utc).isoformat(),
                    "source": source or "provider_models_api", "models": models,
                }
                if source_detail:
                    doc["sourceDetail"] = source_detail
                if fetched is None and cached and cached.get("models"):
                    doc["providerFetchFailed"] = True
                self._cache = doc
            elif cached and cached.get("models") and not self.force_refresh:
                # provider + registry unavailable: keep last known rates (marked stale) instead of losing them
                doc = dict(cached)
                doc["refreshedAt"] = now
                doc["stale"] = True
                if not self._has_model(doc, model):
                    pass
                self._cache = doc
            else:
                self._cache = {"baseUrl": self.config.llm.baseUrl, "modelsUrl": models_url_used,
                               "models": {}, "fetchedAt": now, "fetchedAtIso": datetime.now(timezone.utc).isoformat(),
                               "source": "unavailable",
                               "error": "provider models endpoint and pricing registry returned no pricing (using config pricing if set)"}
            try:
                self.cache_path.parent.mkdir(parents=True, exist_ok=True)
                self.cache_path.write_text(json.dumps(self._cache, ensure_ascii=False, indent=2), encoding="utf-8")
            except Exception:
                pass

    def _fetch(self) -> dict[str, Any] | None:
        try:
            key = self.config.llm_api_key()
        except Exception:
            key = None
        if not key:
            return None
        url = models_url(self.config.llm.baseUrl)
        headers = {"Accept": "application/json", "User-Agent": "PatchPilot/2.0 pricing"}
        headers["Authorization"] = f"Bearer {key}"
        headers.update(self.config.llm.extraHeaders or {})
        try:
            resp = httpx.get(url, headers=headers, timeout=15.0)
            if resp.status_code >= 400:
                return None
            payload = resp.json()
        except Exception:
            return None
        items = payload.get("data") if isinstance(payload, dict) and isinstance(payload.get("data"), list) else []
        models: dict[str, Any] = {}
        for it in items:
            if not isinstance(it, dict):
                continue
            parsed = _parse_model_entry(it)
            if not parsed:
                continue
            for key_ in (it.get("id"), it.get("canonical_id")):
                if isinstance(key_, str) and key_:
                    models[key_] = parsed
                    short = key_.split("/")[-1]
                    models.setdefault(short, parsed)
        if not models:
            return None
        return {"baseUrl": self.config.llm.baseUrl, "modelsUrl": url, "fetchedAt": time.time(),
                "fetchedAtIso": datetime.now(timezone.utc).isoformat(), "source": "provider_models_api",
                "models": models}

    # ------------------------------------------------------------------ rate lookup / cost
    def _lookup(self, model: str) -> dict[str, Any] | None:
        cache = self._cache or {}
        models = cache.get("models") if isinstance(cache.get("models"), dict) else {}
        r = models.get(model) or models.get(str(model).split("/")[-1])
        if not r:
            for v in models.values():
                if isinstance(v, dict) and (v.get("id") == model or v.get("canonicalId") == model):
                    r = v
                    break
        return r

    def rate_for(self, model: str | None = None) -> dict[str, Any] | None:
        self._ensure()
        model = model or self.config.llm.model
        cache = self._cache or {}
        r = self._lookup(model)
        if r is None and model not in self._tried:
            # model not in cache (new/changed model): re-check the live API once for it
            self._tried.add(model)
            self._load_or_fetch(force_model=model)
            cache = self._cache or {}
            r = self._lookup(model)
        if r:
            return {**r, "source": r.get("sourceDetail") or cache.get("source"), "sourceDetail": cache.get("sourceDetail"),
                    "fetchedAt": cache.get("fetchedAtIso"), "modelsUrl": cache.get("modelsUrl")}
        # operator fallback from config (per 1M tokens)
        if self.config.llm.pricingPromptPerM is not None and self.config.llm.pricingCompletionPerM is not None:
            return {"id": model, "inputPerM": self.config.llm.pricingPromptPerM,
                    "outputPerM": self.config.llm.pricingCompletionPerM, "cacheReadPerM": None,
                    "multipliers": [], "currency": "USD", "source": "config",
                    "fetchedAt": None, "modelsUrl": None}
        return None

    def compute_cost(self, *, model: str | None = None, prompt_tokens: int | None, completion_tokens: int | None,
                     cached_tokens: int | None = None, created_at: Any = None) -> dict[str, Any]:
        """Compute USD from tokens for one call. Returns NULLs when no rate card is available."""
        out: dict[str, Any] = {"cost_usd": None, "list_cost_usd": None, "allowance_usd": None,
                               "cost_source": None, "rate": None}
        rate = self.rate_for(model)
        if not rate:
            return out
        prompt = int(prompt_tokens or 0)
        completion = int(completion_tokens or 0)
        cached = max(0, min(int(cached_tokens or 0), prompt))
        inp = _float(rate.get("inputPerM"))
        outp = _float(rate.get("outputPerM"))
        cache_read = _float(rate.get("cacheReadPerM"))
        if inp is None and outp is None:
            return out
        uncached = prompt - cached
        input_cost = (uncached / 1_000_000.0) * (inp or 0.0)
        if cached:
            input_cost += (cached / 1_000_000.0) * (cache_read if cache_read is not None else (inp or 0.0))
        output_cost = (completion / 1_000_000.0) * (outp or 0.0)
        mult = effective_multiplier(rate.get("multipliers") if isinstance(rate.get("multipliers"), list) else [], created_at)
        listed = round((input_cost + output_cost) * mult, 10)
        out.update({"cost_usd": listed, "list_cost_usd": listed, "cost_source": "computed", "rate": rate,
                    "multiplier": mult})
        return out

    def info(self) -> dict[str, Any]:
        self._ensure()
        cache = self._cache or {}
        model = self.config.llm.model
        rate = self.rate_for(model)
        return {"source": (rate or {}).get("source") or cache.get("source") or "unavailable",
                "sourceDetail": (rate or {}).get("sourceDetail") or cache.get("sourceDetail"),
                "modelsUrl": cache.get("modelsUrl"), "fetchedAt": cache.get("fetchedAtIso"),
                "baseUrl": cache.get("baseUrl") or self.config.llm.baseUrl,
                "model": model, "rate": rate,
                "billingNote": ("Real tokens per call are provider-reported. Headline USD is the vendor list-price value of "
                                "those tokens (provider list_cost or computed from the live provider/registry rate card); billed "
                                "USD is provider-reported usage.cost (e.g. OpenCode Go plan = $0 billed, list value shown).")}

    def usage_cost_fields(self, usage: dict[str, Any] | None, *, model: str | None = None,
                          created_at: Any = None) -> dict[str, Any]:
        """Cost fields for db.add_llm_usage: provider values are preferred by the DB; this adds computed fallback."""
        x = db_extract_usage(usage)
        if x["provider_cost"] is not None and x["provider_list_cost"] is not None:
            # provider returned both actual billed cost and list-price value (e.g. OpenCode): exact, no rate-card call needed
            return {"cost_usd": None, "list_cost_usd": None, "allowance_usd": None, "cost_source": "provider"}
        computed = self.compute_cost(model=model, prompt_tokens=x["prompt_tokens"],
                                     completion_tokens=x["completion_tokens"],
                                     cached_tokens=x["cached_tokens"], created_at=created_at)
        if x["provider_cost"] is not None:
            return {"cost_usd": None, "list_cost_usd": computed.get("list_cost_usd"),
                    "allowance_usd": None, "cost_source": "provider"}
        return {"cost_usd": computed.get("cost_usd"), "list_cost_usd": computed.get("list_cost_usd"),
                "allowance_usd": None, "cost_source": computed.get("cost_source")}


def db_extract_usage(usage: dict[str, Any] | None) -> dict[str, Any]:
    """Same normalization as Database._usage_extract (kept here so pricing has no DB dependency)."""
    u = usage if isinstance(usage, dict) else {}

    def _int(*keys: str) -> int | None:
        for k in keys:
            v = u.get(k)
            if isinstance(v, bool):
                continue
            if isinstance(v, (int, float)):
                return int(v)
            if isinstance(v, str) and v.strip().lstrip("-").isdigit():
                return int(v.strip())
        return None

    prompt = _int("prompt_tokens", "input_tokens", "promptTokens", "inputTokens")
    completion = _int("completion_tokens", "output_tokens", "completionTokens", "outputTokens")
    pdet = u.get("prompt_tokens_details") if isinstance(u.get("prompt_tokens_details"), dict) else {}
    cached = _int("cached_tokens")
    if cached is None and isinstance(pdet, dict) and isinstance(pdet.get("cached_tokens"), (int, float)):
        cached = int(pdet["cached_tokens"])
    oc = u.get("opencode") if isinstance(u.get("opencode"), dict) else {}
    oc_tokens = oc.get("tokens") if isinstance(oc.get("tokens"), dict) else {}
    if cached is None and isinstance(oc_tokens.get("cache_read"), (int, float)):
        cached = int(oc_tokens["cache_read"])
    c = u.get("cost")
    provider_cost = float(c) if isinstance(c, (int, float)) and not isinstance(c, bool) else None
    list_cost = oc.get("list_cost") if isinstance(oc.get("list_cost"), (int, float)) else None
    allowance = oc.get("allowance") if isinstance(oc.get("allowance"), (int, float)) else None
    return {"prompt_tokens": prompt, "completion_tokens": completion, "cached_tokens": cached,
            "provider_cost": provider_cost, "provider_list_cost": float(list_cost) if list_cost is not None else None,
            "provider_allowance": float(allowance) if allowance is not None else None,
            "billing_source": oc.get("billing_source") if isinstance(oc.get("billing_source"), str) else None}


def backfill_usage_costs(config: AppConfig, db: Any, *, service: PricingService | None = None) -> dict[str, int]:
    """Populate list_cost_usd/cost_usd for historical llm_usage rows that lack them (marked computed)."""
    svc = service or PricingService(config)
    rows = []
    with db.session() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT id, model, prompt_tokens, completion_tokens, cached_tokens, created_at, cost_usd, list_cost_usd FROM llm_usage").fetchall()]
    updated = skipped = unpriced = 0
    for r in rows:
        if r.get("cost_usd") is not None and r.get("list_cost_usd") is not None:
            skipped += 1
            continue
        comp = svc.compute_cost(model=r.get("model") or config.llm.model, prompt_tokens=r.get("prompt_tokens"),
                                completion_tokens=r.get("completion_tokens"), cached_tokens=r.get("cached_tokens"),
                                created_at=r.get("created_at"))
        if comp.get("list_cost_usd") is None:
            unpriced += 1
            continue
        with db.session() as c:
            c.execute("UPDATE llm_usage SET list_cost_usd=?, cost_usd=COALESCE(cost_usd, ?), cost_source=COALESCE(cost_source, ?) WHERE id=?",
                      (comp["list_cost_usd"], comp["cost_usd"], comp.get("cost_source") or "computed", r["id"]))
        updated += 1
    return {"updated": updated, "skipped": skipped, "unpriced": unpriced}
