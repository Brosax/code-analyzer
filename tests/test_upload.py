"""A source tree arrives as an uploaded archive -- and nothing in the archive is trusted."""
from __future__ import annotations

import io
import json
import tarfile
import zipfile
from pathlib import Path
from urllib.parse import quote

import pytest
from test_evaluate import SOURCE
from test_web import Client, _serve

from code_analyzer.errors import UserError
from code_analyzer.evidence.workspace import Workspace
from code_analyzer.settings import Settings
from code_analyzer.web import upload
from code_analyzer.web.server import App


@pytest.fixture
def server(tmp_path: Path):
    app = App(Settings(data_root=tmp_path / "evaluations"))
    httpd = _serve(app)
    yield app
    httpd.shutdown()


def _zip(files: dict[str, bytes], *, links: dict[str, str] | None = None) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as bundle:
        for name, data in files.items():
            bundle.writestr(name, data)
        for name, target in (links or {}).items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (0o120777 << 16)
            bundle.writestr(info, target)
    return buffer.getvalue()


def _tar(files: dict[str, bytes], mode: str = "w:gz", *, links: dict[str, str] | None = None) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode, format=tarfile.PAX_FORMAT) as bundle:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755 if name.endswith(".sh") else 0o644
            bundle.addfile(info, io.BytesIO(data))
        for name, target in (links or {}).items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            bundle.addfile(info)
    return buffer.getvalue()


def _upload(client: Client, data: bytes, filename: str, query: str = "confidentiality=public&profile=generic-sesip&review=off",
            **headers: str) -> tuple[int, dict]:
    status, _, payload = client.request("POST", f"/api/evaluations/upload?{query}", raw=data, headers={
        "Content-Type": "application/octet-stream", "X-Filename": quote(filename), **headers})
    return status, json.loads(payload)


def test_a_zip_becomes_an_evaluation_in_the_store(server: App) -> None:
    client = Client(server)
    status, created = _upload(client, _zip({"fw/a.c": SOURCE.encode(), "fw/inc/a.h": b"int x;\n"}), "fw-1.0.zip")
    assert status == 201, created
    assert created["files"] == 2 and created["id"].startswith("fw-1.0-")
    workspace = Workspace(server.data_root / created["id"])
    # the single top-level folder is the source root, so relative paths do not depend on how it was zipped
    assert workspace.source.name == "fw" and workspace.source.parent.parent == server.sources
    assert (workspace.source / "inc" / "a.h").read_bytes() == b"int x;\n"
    kinds = [record["kind"] for record in workspace.ledger.read()]
    assert kinds[0] == "evaluation_created" and "source_uploaded" in kinds
    view = client.get(f"/api/e/{created['id']}")
    assert any(block["title"] == "源码已上传：fw-1.0.zip" for block in view["blocks"])


def test_a_tarball_of_loose_files_keeps_them_at_the_root_and_skips_links(server: App) -> None:
    data = _tar({"a.c": b"int main(void){return 0;}\n", "build.sh": b"#!/bin/sh\n", "__MACOSX/._a.c": b"x"},
                links={"evil": "/etc/passwd"})
    status, created = _upload(Client(server), data, "客户 源码.tar.gz")
    assert status == 201, created
    assert created["id"].startswith("upload-")  # a name with no ASCII left still makes a valid id
    assert created["skipped"] == {"symlink": 1} and created["files"] == 2
    source = Workspace(server.data_root / created["id"]).source
    assert sorted(p.name for p in source.iterdir()) == ["a.c", "build.sh"]
    assert (source / "build.sh").stat().st_mode & 0o777 == 0o755
    assert (source / "a.c").stat().st_mode & 0o777 == 0o644
    assert Workspace(server.data_root / created["id"]).evaluation["confidentiality"] == "public"


def test_the_default_is_client_code(server: App) -> None:
    status, created = _upload(Client(server), _zip({"a.c": b"int x;\n"}), "c.zip", query="review=off")
    assert status == 201 and Workspace(server.data_root / created["id"]).evaluation["confidentiality"] == "client"


@pytest.mark.parametrize("name", ["../escape.c", "/etc/cron.d/x", "a/../../escape.c", "C:/windows/x"])
def test_a_path_that_leaves_the_tree_refuses_the_whole_archive(server: App, name: str) -> None:
    status, body = _upload(Client(server), _zip({"ok.c": b"int x;\n", name: b"pwned"}), "bad.zip")
    assert status == 400 and "refusing" in body["error"]
    assert not any(server.data_root.iterdir())
    assert [p.name for p in server.sources.iterdir()] == []  # nothing left behind, not even the archive


def test_zip_symlinks_are_skipped(server: App) -> None:
    status, created = _upload(Client(server), _zip({"a.c": b"int x;\n"}, links={"key": "/home/ubuntu/.ssh/id_ed25519"}),
                              "l.zip")
    assert status == 201 and created["skipped"] == {"symlink": 1}
    assert not (Workspace(server.data_root / created["id"]).source / "key").exists()


def test_what_is_not_an_archive_is_refused(server: App) -> None:
    client = Client(server)
    status, body = _upload(client, b"just some text, not an archive" * 20, "notes.txt")
    assert status == 400 and "not a supported archive" in body["error"]
    status, body = _upload(client, _zip({"dir/": b""}), "empty.zip")
    assert status == 400 and "no regular files" in body["error"]
    status, _, _ = client.request("POST", "/api/evaluations/upload", raw=b"PK", headers={"Content-Type": "text/plain"})
    assert status == 415
    assert [p.name for p in server.sources.iterdir()] == []


def test_upload_needs_a_same_origin_request(server: App) -> None:
    status, _, _ = Client(server).request("POST", "/api/evaluations/upload", raw=_zip({"a.c": b"x"}), origin=False,
                                          headers={"Content-Type": "application/octet-stream"})
    assert status == 403


def test_a_page_create_cannot_point_at_the_rest_of_the_disk(server: App, tmp_path: Path) -> None:
    client = Client(server)
    elsewhere = tmp_path / "secrets"
    elsewhere.mkdir()
    status, _, payload = client.request("POST", "/api/evaluations", {"source": str(elsewhere)})
    assert status == 403 and "upload" in json.loads(payload)["error"]
    # a tree already in the store can be evaluated again (another profile, say)
    status, created = _upload(client, _zip({"a.c": b"int x;\n"}), "again.zip")
    source = Workspace(server.data_root / created["id"]).source
    again = client.post("/api/evaluations", {"source": str(source), "profile": "generic-sesip"}, expect=201)
    assert Workspace(server.data_root / again["id"]).source == source


def test_unpacking_counts_real_bytes_not_declared_ones(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(upload, "MAX_UNPACKED", 1000)
    archive = tmp_path / "bomb.zip"
    archive.write_bytes(_zip({"zeros.bin": b"\0" * 5000}))
    with pytest.raises(UserError, match="unpacks to more than"):
        upload.unpack(archive, "bomb.zip", tmp_path / "store", sha256="0" * 64)
    assert list((tmp_path / "store").iterdir()) == []


def test_evaluation_names_are_safe_ids() -> None:
    assert upload.evaluation_name("TF-M v2.3.0.tar.gz") == "TF-M-v2.3.0"
    assert upload.evaluation_name("客户源码.zip") == "upload"
    assert upload.evaluation_name("..\\..\\x.tgz") == "x"
    assert upload.evaluation_name(".hidden.zip") == "hidden"
