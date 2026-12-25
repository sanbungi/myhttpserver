from contextlib import contextmanager

from tests.advanced.test_request_parsing import fetch, started_server

ROUTE = """
  route "/public" {
    type = "static"
    methods = ["GET", "HEAD", "OPTIONS"]
    index = []
    autoindex = true
  }
"""


@contextmanager
def serve(directory, files: dict):
    for name, content in files.items():
        path = directory / "www" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    with started_server(directory, ROUTE) as port:
        yield port


def test_autoindex_listing_returns_html(tmp_path):
    (tmp_path / "www" / "public" / "subdir").mkdir(parents=True)

    with serve(tmp_path, {"public/readme.txt": "hello"}) as port:
        response = fetch(port, "/public")

    assert response.status == 200
    assert "text/html" in response.header("content-type", "")
    body = response.body.decode("utf-8")
    assert "Index of /public" in body
    assert "readme.txt" in body
    assert "subdir/" in body


def test_autoindex_supports_if_none_match(tmp_path):
    with serve(tmp_path, {"public/file.txt": "hello"}) as port:
        first = fetch(port, "/public")
        assert first.status == 200
        etag = first.header("etag")
        assert etag

        second = fetch(port, "/public", {"If-None-Match": etag})
        assert second.status == 304


def test_autoindex_uses_startup_snapshot(tmp_path):
    with serve(tmp_path, {"public/initial.txt": "hello"}) as port:
        public = tmp_path / "www" / "public"
        (public / "runtime.txt").write_text("created after startup", encoding="utf-8")
        response = fetch(port, "/public")

    assert response.status == 200
    body = response.body.decode("utf-8")
    assert "initial.txt" in body
    assert "runtime.txt" not in body


def test_autoindex_prefers_directory_index_not_root_index(tmp_path):
    files = {"index.html": "root index", "public/index.html": "public index"}

    with serve(tmp_path, files) as port:
        response = fetch(port, "/public")

    assert response.status == 200
    body = response.body.decode("utf-8")
    assert "public index" in body
    assert "root index" not in body
