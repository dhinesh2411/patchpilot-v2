"""Create an online SQLite snapshot and publish only an integrity-checked copy."""
import argparse
import contextlib
import os
import sqlite3
import tempfile
from pathlib import Path


def backup(source, target):
    source, target = Path(source).resolve(strict=True), Path(target).resolve()
    if target.exists():
        raise FileExistsError(target)
    fd, name = tempfile.mkstemp(prefix=".pending-backup-", dir=target.parent)
    os.close(fd)
    try:
        with contextlib.closing(sqlite3.connect(source.as_uri()+"?mode=ro", uri=True)) as src:
            if src.execute("PRAGMA application_id").fetchone()[0] != 0x53565832:
                raise ValueError("Unexpected application database")
            with contextlib.closing(sqlite3.connect(name)) as dst:
                src.backup(dst)
                dst.execute("PRAGMA journal_mode=DELETE")
                if dst.execute("PRAGMA integrity_check").fetchall() != [("ok",)] or dst.execute("PRAGMA foreign_key_check").fetchone():
                    raise ValueError("Restore validation failed.")
        os.link(name,target)
    finally:
        Path(name).unlink(missing_ok=True)


if __name__ == "__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("database")
    cli.add_argument("new_snapshot")
    args=cli.parse_args()
    backup(args.database,args.new_snapshot)
