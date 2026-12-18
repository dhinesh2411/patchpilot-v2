"""Safe, idempotent .env loader for standalone CLI, API, and integration runs."""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent


def _running_under_test() -> bool:
    return bool(
        os.environ.get("PYTEST_CURRENT_TEST")
        or os.environ.get("SOC_SKIP_DOTENV") == "1"
        or "pytest" in sys.modules
        or "unittest" in sys.modules
    )


def candidate_env_files(root: Path | None = None) -> list[Path]:
    base = ROOT if root is None else Path(root)
    explicit = (os.environ.get("SOC_ENV_FILE") or "").strip()
    candidates: list[Path] = []
    if explicit:
        path = Path(explicit)
        if not path.is_absolute():
            path = base / path
        candidates.append(path)
    candidates.extend([base / ".env", base / "detections" / ".env"])
    seen: set[Path] = set()
    ordered: list[Path] = []
    for path in candidates:
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            ordered.append(path)
    return ordered


def parse_dotenv_file(path: Path) -> dict[str, str]:
    parsed: dict[str, str] = {}
    if not path.is_file():
        return parsed
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        if (
            not key
            or not (key[0].isalpha() or key[0] == "_")
            or not all(ch.isalnum() or ch == "_" for ch in key)
        ):
            continue
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        parsed[key] = val
    return parsed


def load_dotenv_dict(root: Path | None = None, base_env: dict[str, str] | None = None) -> dict[str, str]:
    merged = dict(os.environ if base_env is None else base_env)
    for env_path in candidate_env_files(root):
        for key, val in parse_dotenv_file(env_path).items():
            merged.setdefault(key, val)
    return merged


def autoload_dotenv(root: Path | None = None) -> None:
    if _running_under_test():
        return
    for env_path in candidate_env_files(root):
        for key, val in parse_dotenv_file(env_path).items():
            os.environ.setdefault(key, val)
