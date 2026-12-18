"""Publish the API contract from the same FastAPI applications used in deployment."""
import argparse
import json
import sys
from pathlib import Path

root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/"backend"))
from app.main import create_app

if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    content=json.dumps(create_app().openapi(),indent=2,sort_keys=True,ensure_ascii=False)+"\n"
    target=root/"shared"/"contracts"/"openapi.json"
    if args.check:
        if target.read_text(encoding="utf8")!=content:sys.exit("Regenerate the API contract with scripts/contract.py")
    else:
        target.parent.mkdir(exist_ok=True,parents=True)
        target.write_text(content,encoding="utf8")
