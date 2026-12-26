import re

from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def test_root_serves_frontend_html() -> None:
    response = client.get("/")

    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "DiffGuard" in response.text


def test_frontend_javascript_is_served() -> None:
    response = client.get("/static/app.js")

    assert response.status_code == 200
    assert "javascript" in response.headers["content-type"]
    assert "api/v1/audit" in response.text


def test_static_icons_have_intrinsic_dimensions_and_assets_are_served() -> None:
    html = client.get("/")
    svg_tags = re.findall(r"<svg\b[^>]*>", html.text)

    assert svg_tags
    assert all(re.search(r'\bwidth="\d+"', tag) for tag in svg_tags)
    assert all(re.search(r'\bheight="\d+"', tag) for tag in svg_tags)

    css = client.get("/static/styles.css")
    assert css.status_code == 200
    assert "text/css" in css.headers["content-type"]
    assert 'svg { max-width: 100%; height: auto; }' in css.text


def test_benchmarks_endpoint_returns_summary() -> None:
    response = client.get("/api/v1/benchmarks")

    assert response.status_code == 200
    assert "metrics" in response.json()
