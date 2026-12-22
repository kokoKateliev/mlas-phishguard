"""ml.download_data: Kaggle credentials, the manual zip, the redirect and resuming. No internet needed."""

import base64
import http.server
import io
import json
import threading
import zipfile
from pathlib import Path

import pytest

from ml import download_data as dd
from ml.config import REPO_ROOT

CSV = b",url,label,result\n0,https://www.site.example,benign,0\n"


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("urldata.csv", CSV)
    return buf.getvalue()


@pytest.fixture()
def cfg(tmp_path, monkeypatch) -> dict:
    for var in ("KAGGLE_API_TOKEN", "KAGGLE_USERNAME", "KAGGLE_KEY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("KAGGLE_CONFIG_DIR", str(tmp_path / "kaggle-config"))
    (tmp_path / "kaggle-config").mkdir()
    raw = tmp_path / "raw"
    (raw / "kaggle").mkdir(parents=True)
    return {"paths": {"raw_dir": str(raw), "artifacts_dir": str(tmp_path / "artifacts")},
            "sources": {"kaggle": {"file": str(raw / "kaggle" / "urldata.csv")}}}


@pytest.fixture()
def server(monkeypatch):
    """Two local servers: /start on "Kaggle" redirects to the "storage" host, like the real one."""
    seen = {}

    class Storage(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen["storage_auth"] = self.headers.get("Authorization")
            self.send_response(200)
            self.end_headers()
            self.wfile.write(_zip())

        def log_message(self, *args): ...

    storage = http.server.HTTPServer(("127.0.0.1", 0), Storage)

    class Kaggle(Storage):
        def do_GET(self):
            seen["kaggle_auth"] = self.headers.get("Authorization")
            if seen.get("refuse"):
                self.send_error(403)
                return
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{storage.server_port}/file")
            self.end_headers()

    kaggle = http.server.HTTPServer(("127.0.0.1", 0), Kaggle)
    for s in (storage, kaggle):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    monkeypatch.setattr(dd, "KAGGLE_API", f"http://127.0.0.1:{kaggle.server_port}/start")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    yield seen
    for s in (storage, kaggle):
        s.shutdown()
        s.server_close()


def test_kaggle_auth_sources(cfg, tmp_path, monkeypatch):
    conf = tmp_path / "kaggle-config"
    assert dd.kaggle_auth() is None
    (conf / "kaggle.json").write_text(json.dumps({"username": "me", "key": "k"}))
    assert dd.kaggle_auth() == "Basic " + base64.b64encode(b"me:k").decode()
    (conf / "access_token").write_text("KGAT_file\n")
    assert dd.kaggle_auth() == "Bearer KGAT_file"
    monkeypatch.setenv("KAGGLE_API_TOKEN", "KGAT_env")
    assert dd.kaggle_auth() == "Bearer KGAT_env"


def test_kaggle_download_keeps_token_off_storage_host(cfg, server, monkeypatch):
    monkeypatch.setenv("KAGGLE_API_TOKEN", "KGAT_env")
    dd.get_kaggle(cfg)
    dest = Path(cfg["sources"]["kaggle"]["file"])
    assert dest.read_bytes() == CSV
    assert (dest.parent / "snapshot.json").exists()
    assert server["kaggle_auth"] == "Bearer KGAT_env"
    assert server["storage_auth"] is None
    assert dd.get_kaggle(cfg) == "already there"


def test_kaggle_refusal_explains_what_to_do(cfg, server):
    server["refuse"] = True
    with pytest.raises(RuntimeError, match="settings/api"):
        dd.get_kaggle(cfg)
    assert list(Path(cfg["sources"]["kaggle"]["file"]).parent.iterdir()) == []


def test_kaggle_zip_from_the_browser(cfg):
    dest = Path(cfg["sources"]["kaggle"]["file"])
    (dest.parent / "archive.zip").write_bytes(_zip())
    assert "NOT the same file" in dd.get_kaggle(cfg)  # the fixture isn't the report's file
    assert dest.read_bytes() == CSV


def test_one_failure_does_not_stop_the_rest(tmp_path):
    def broken():
        raise SystemExit("no network")

    assert dd.run({"a": broken, "b": lambda: dd.get_lists(tmp_path, ("b.txt",), lambda: (["x", "y"],))}) == ["a"]
    assert (tmp_path / "b.txt").read_bytes() == b"x\ny"
    assert dd.get_lists(tmp_path, ("b.txt",), broken) == "already there"


def test_datalinks_table_matches_readme():
    def table(name: str) -> str:
        text = (REPO_ROOT / name).read_text(encoding="utf-8")
        return text[text.index("| Source and link |"):].split("\n\n")[0]

    assert table("datalinks.md") == table("README.md")


def test_asks_until_the_answer_is_1_or_2(monkeypatch):
    for typed, main_only in ((["", "x", "1"], True), (["2"], False)):
        answers = iter(typed)
        monkeypatch.setattr("builtins.input", lambda _, a=answers: next(a))
        assert dd.ask_main_only() is main_only
