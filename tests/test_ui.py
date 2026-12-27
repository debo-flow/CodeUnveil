from app import VERSION, app, resolve_global_command
from ui_template import INDEX_HTML


def test_cross_platform_ui_template_and_app():
    assert "CodeUnveil" in INDEX_HTML
    assert "__VERSION__" in INDEX_HTML
    assert app.title == f"CodeUnveil v{VERSION}"

    route_paths = {route.path for route in app.routes}
    assert "/" in route_paths
    assert "/api/v1/health" in route_paths
    assert "/api/v1/analyze" in route_paths
    assert "/api/v1/workspaces" in route_paths
    assert "/api/v1/qa/audit" in route_paths


def test_global_command_router():
    assert resolve_global_command("> AST Explorer") == "ast"
    assert resolve_global_command("> SECURITY") == "security"
    assert resolve_global_command("> qa") == "qa"
    assert resolve_global_command("> editor") == "editor"
    assert resolve_global_command("") is None
    assert resolve_global_command("unknown command") is None
