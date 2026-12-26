"""Repository, credential and runtime files must never reach a docroot."""
import pytest

from urirun_connector_plesk import core

BLOCKED = [
    ".env", ".aider.conf.yml", ".github/workflows/ci.yml", "sub/.env", "AGENTS.md",
    "project/TICKETS.md", "scripts/deploy.sh", "cache/admin/admin.sqlite",
    "data/app.db", "server.log", "certs/site.key",
]
ALLOWED = [
    ".htaccess", ".user.ini", ".well-known/security.txt", "index.html",
    "assets/scripts/app.js", "docs/project/overview.html", "install/linux.sh",
]


@pytest.fixture
def site(tmp_path):
    for rel in BLOCKED + ALLOWED:
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x")
    return str(tmp_path)


@pytest.mark.parametrize("exclude", [(), ("*.less",)])
def test_plan_keeps_only_publishable_files(site, exclude):
    planned = {item["path"] for item in core._plan_local_tree(site, "/httpdocs", exclude)}
    assert planned == set(ALLOWED)


class _FakeSftp:
    def __init__(self):
        self.files = []

    def put(self, _local, remote):
        self.files.append(remote)


def test_sftp_upload_matches_the_plan(site, monkeypatch):
    made_dirs = []
    monkeypatch.setattr(core, "_sftp_mkdirs", lambda _sftp, path, _made: made_dirs.append(path))
    sftp = _FakeSftp()
    try:
        core._sftp_upload_dir(sftp, site, "/httpdocs")
    except AttributeError:
        pytest.fail("upload touched an unexpected SFTP call")
    assert set(sftp.files) == {f"/httpdocs/{rel}" for rel in ALLOWED}
    assert not any(path.startswith(("/httpdocs/cache", "/httpdocs/project", "/httpdocs/scripts")) for path in made_dirs)
