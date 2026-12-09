import sqlite3
from datetime import date

from glashaus.backup import backup, sqlite_path


def make_db(path):
    con = sqlite3.connect(path)
    con.execute("create table t (x int)")
    con.execute("insert into t values (42)")
    con.commit()
    con.close()


def test_backup_copies_and_prunes(tmp_path):
    db = tmp_path / "g.db"
    make_db(db)
    url = f"sqlite:///{db}"
    target = tmp_path / "b"
    for day in range(1, 5):
        backup(url, str(target), keep=2, today=date(2026, 12, day))
    names = sorted(p.name for p in target.iterdir())
    assert names == ["glashaus-2026-12-03.db", "glashaus-2026-12-04.db"]
    con = sqlite3.connect(target / names[-1])
    assert con.execute("select x from t").fetchone() == (42,)
    con.close()


def test_backup_skips_non_sqlite(tmp_path):
    assert sqlite_path("postgresql+psycopg://u@h/db") is None
    assert backup("postgresql+psycopg://u@h/db", str(tmp_path), keep=3) is None
    assert backup(f"sqlite:///{tmp_path / 'x.db'}", "", keep=3) is None
