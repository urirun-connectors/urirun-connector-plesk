"""Repository, credential and runtime files must never reach a docroot."""
import pytest

from urirun_connector_plesk import core

BLOCKED = [
    ".env", ".aider.conf.yml", ".github/workflows/ci.yml", "sub/.env", "AGENTS.md",
    "project/TICKETS.md", "scripts/deploy.sh", "cache/admin/admin.sqlite",
    "data/app.db", "server.log", "certs/site.key", "cache/api-tokens/tenant.json",
    "cache/topology.json", "cache/html/.env", "cache/html/debug.log", "nested/cache/html/x.sqlite",
]
ALLOWED = [
    ".htaccess", ".user.ini", ".well-known/security.txt", "index.html",
    "assets/scripts/app.js", "docs/project/overview.html", "install/linux.sh",
    "cache/html/index.html", "cache/html/assets/app.js",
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


class _FakeTransport:
    def __init__(self):
        self.files = []

    def put(self, _local, remote):
        self.files.append(remote)

    def storbinary(self, command, _handle):
        self.files.append(command.removeprefix("STOR "))


@pytest.mark.parametrize("protocol", ["sftp", "ftp"])
def test_upload_matches_the_plan(site, monkeypatch, protocol):
    made_dirs = set()
    monkeypatch.setattr(core, f"_{protocol}_mkdirs", lambda _client, path, _made: made_dirs.add(path))
    client = _FakeTransport()
    getattr(core, f"_{protocol}_upload_dir")(client, site, "/httpdocs")
    assert set(client.files) == {f"/httpdocs/{rel}" for rel in ALLOWED}
    blocked = ("/httpdocs/project", "/httpdocs/scripts", "/httpdocs/cache/admin", "/httpdocs/cache/api-tokens")
    assert not any(path.startswith(blocked) for path in made_dirs)


def test_cache_without_a_build_is_not_created(tmp_path):
    (tmp_path / "cache" / "admin").mkdir(parents=True)
    assert core._publish_dirs(str(tmp_path), str(tmp_path), ["cache"], ()) == []
