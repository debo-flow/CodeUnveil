import os
import platform
from datetime import datetime
from typing import Any

from fastapi import FastAPI, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, Field

from perf_engine import AnalysisCache, PipelineOrchestrator
from plugin_engine import PLUGIN_DIR, PluginRegistry
from project_engine import ProjectAnalyzer
from qa_engine import QAEngine
from security_engine import SecurityAnalyzer
from ui_template import INDEX_HTML
from workspace_engine import ConfigManager, HistoryManager, WorkspaceDB, WorkspaceEngine

VERSION = "2.0.0"

GLOBAL_COMMANDS: dict[str, str] = {
    "> dashboard": "dashboard",
    "> workspace": "workspace",
    "> config": "config",
    "> history": "history",
    "> editor": "editor",
    "> transform": "transform",
    "> ast": "ast",
    "> graph": "graphs",
    "> security": "security",
    "> perf": "perf",
    "> plugins": "plugins",
    "> api": "plugins",
    "> qa": "qa",
    "> audit": "qa",
}


class AnalyzePayload(BaseModel):
    source_code: str
    apply_dce: bool = False
    apply_ast_regen: bool = True
    run_sym_exec: bool = False
    target_b: str = ""
    project_id: str | None = None


class WorkspaceCreate(BaseModel):
    name: str
    description: str = ""


class ProjectCreate(BaseModel):
    workspace_id: str
    name: str
    description: str = ""
    profile_id: str = "default"


class ProjectConfigUpdate(BaseModel):
    profile_id: str | None = None
    config: dict[str, Any] = Field(default_factory=dict)


class CommandPayload(BaseModel):
    query: str


class ReportPayload(BaseModel):
    results: dict[str, Any]


def resolve_global_command(query: str) -> str | None:
    cmd = query.strip().lower()
    if not cmd:
        return None
    for prefix, page in GLOBAL_COMMANDS.items():
        if cmd.startswith(prefix):
            return page
    return None


def _ensure_default_workspace(ws_engine: WorkspaceEngine) -> str:
    workspaces = ws_engine.get_workspaces()
    if not workspaces:
        return ws_engine.create_workspace("Default Workspace", "Auto-generated default workspace.")
    return next(iter(workspaces.keys()))


def create_app() -> FastAPI:
    api = FastAPI(
        title=f"CodeUnveil v{VERSION}",
        description="Cross-Platform Static JavaScript Deobfuscation & Analysis Laboratory",
        version=VERSION,
    )

    ws_engine = WorkspaceEngine()
    _ensure_default_workspace(ws_engine)
    cache = AnalysisCache(max_size=50)
    registry = PluginRegistry.get_instance()

    @api.get("/", response_class=HTMLResponse)
    def serve_ui() -> HTMLResponse:
        return HTMLResponse(content=INDEX_HTML.replace("__VERSION__", VERSION))

    @api.get("/api/v1/health")
    def health() -> dict[str, Any]:
        return {
            "status": "healthy",
            "version": VERSION,
            "os": platform.system(),
            "python": platform.python_version(),
        }

    @api.post("/api/v1/command")
    def run_command(payload: CommandPayload) -> dict[str, Any]:
        page = resolve_global_command(payload.query)
        return {"matched": page is not None, "page": page}

    # --- Workspaces ---
    @api.get("/api/v1/workspaces")
    def list_workspaces() -> dict[str, Any]:
        default_id = _ensure_default_workspace(ws_engine)
        return {"workspaces": ws_engine.get_workspaces(), "default_id": default_id}

    @api.post("/api/v1/workspaces")
    def create_workspace(payload: WorkspaceCreate) -> dict[str, Any]:
        name = payload.name.strip()
        if not name:
            raise HTTPException(status_code=400, detail="Workspace name cannot be empty.")
        wid = ws_engine.create_workspace(name, payload.description.strip())
        return {"id": wid, "workspaces": ws_engine.get_workspaces()}

    # --- Projects & Files ---
    @api.get("/api/v1/projects")
    def list_projects(workspace_id: str | None = None) -> dict[str, Any]:
        return {"projects": ws_engine.get_projects(workspace_id)}

    @api.post("/api/v1/projects")
    def create_project(payload: ProjectCreate) -> dict[str, Any]:
        name = payload.name.strip()
        if not name:
            raise HTTPException(status_code=400, detail="Project name cannot be empty.")
        pid = ws_engine.create_project(payload.workspace_id, name, payload.description.strip(), payload.profile_id)
        return {"id": pid, "project": ws_engine.get_project(pid)}

    @api.delete("/api/v1/projects/{project_id}")
    def delete_project(project_id: str) -> dict[str, str]:
        ws_engine.delete_project(project_id)
        return {"status": "deleted"}

    @api.get("/api/v1/projects/{project_id}/export")
    def export_project(project_id: str) -> Response:
        data = ws_engine.export_project(project_id)
        if not data:
            raise HTTPException(status_code=404, detail="Project not found.")
        return Response(
            content=data,
            media_type="application/zip",
            headers={"Content-Disposition": 'attachment; filename="project_export.zip"'},
        )

    @api.post("/api/v1/projects/import")
    async def import_project(workspace_id: str, file: UploadFile) -> dict[str, Any]:
        try:
            raw = await file.read()
            pid = ws_engine.import_project_safe(workspace_id, raw)
            return {"id": pid, "project": ws_engine.get_project(pid)}
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.post("/api/v1/projects/{project_id}/files")
    async def upload_project_file(project_id: str, file: UploadFile) -> dict[str, Any]:
        if not file.filename:
            raise HTTPException(status_code=400, detail="Missing filename.")
        try:
            content = (await file.read()).decode("utf-8", errors="replace")
            ws_engine.add_file_to_project(project_id, file.filename, content)
            return {"project": ws_engine.get_project(project_id)}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.get("/api/v1/projects/{project_id}/files/{filename}")
    def get_project_file(project_id: str, filename: str) -> dict[str, str]:
        content = ws_engine.get_file_content(project_id, filename)
        return {"filename": filename, "content": content}

    # --- Configuration & Profiles ---
    @api.get("/api/v1/config/profiles")
    def get_profiles() -> dict[str, Any]:
        return {"profiles": ConfigManager.get_profiles()}

    @api.get("/api/v1/projects/{project_id}/config")
    def get_project_config(project_id: str) -> dict[str, Any]:
        proj = ws_engine.get_project(project_id)
        if not proj:
            raise HTTPException(status_code=404, detail="Project not found.")
        return {
            "project": proj,
            "effective_config": ConfigManager.get_effective_config(project_id),
        }

    @api.put("/api/v1/projects/{project_id}/config")
    def update_project_config(project_id: str, payload: ProjectConfigUpdate) -> dict[str, Any]:
        projs = WorkspaceDB.read("projects")
        if project_id not in projs:
            raise HTTPException(status_code=404, detail="Project not found.")
        if payload.profile_id:
            projs[project_id]["profile_id"] = payload.profile_id
        if payload.config:
            projs[project_id]["config"] = payload.config
        WorkspaceDB.write("projects", projs)
        HistoryManager.log(project_id, "CONFIG_UPDATED", "Project pipeline configuration updated.")
        return {"effective_config": ConfigManager.get_effective_config(project_id)}

    # --- History & Sessions ---
    @api.get("/api/v1/projects/{project_id}/sessions")
    def get_sessions(project_id: str) -> dict[str, Any]:
        return {"sessions": ws_engine.get_sessions(project_id)}

    @api.get("/api/v1/projects/{project_id}/history")
    def get_history(project_id: str) -> dict[str, Any]:
        return {"history": HistoryManager.get_project_history(project_id)}

    # --- Core Analysis Pipeline ---
    @api.post("/api/v1/analyze")
    def analyze_code(payload: AnalyzePayload) -> dict[str, Any]:
        if not payload.source_code.strip():
            raise HTTPException(status_code=400, detail="Source code cannot be empty.")

        config = {
            "apply_dce": payload.apply_dce,
            "apply_ast_regen": payload.apply_ast_regen,
            "run_sym_exec": payload.run_sym_exec,
            "target_b": payload.target_b,
        }
        orchestrator = PipelineOrchestrator(cache=cache)
        results = orchestrator.execute(payload.source_code, config)
        if results.get("status") != "Success":
            raise HTTPException(status_code=500, detail=results.get("status", "Pipeline execution failed."))

        if payload.project_id:
            session_name = f"Session {datetime.now().strftime('%H:%M:%S')}"
            ws_engine.save_session(payload.project_id, session_name, results)

        return results

    @api.post("/api/v1/project-zip/analyze")
    async def analyze_project_zip(file: UploadFile) -> dict[str, Any]:
        raw = await file.read()
        result = ProjectAnalyzer().analyze_zip(raw)
        if result.get("status") != "success":
            raise HTTPException(status_code=400, detail=result.get("message", "ZIP analysis failed."))
        return result

    @api.post("/api/v1/security/html-report")
    def security_html_report(payload: ReportPayload) -> HTMLResponse:
        html_out = SecurityAnalyzer.generate_html_report(payload.results)
        return HTMLResponse(content=html_out)

    # --- Plugins ---
    @api.get("/api/v1/plugins")
    def list_plugins() -> dict[str, Any]:
        registry.discover_plugins()
        items = []
        for pid, info in registry.discovered_plugins.items():
            st_info = registry.state.get(pid, {})
            items.append(
                {
                    "id": pid,
                    "metadata": info["metadata"].to_dict(),
                    "approved": st_info.get("approved", False),
                    "enabled": st_info.get("enabled", False),
                }
            )
        return {"plugins": items}

    @api.post("/api/v1/plugins/upload")
    async def upload_plugin(file: UploadFile) -> dict[str, Any]:
        if not file.filename or not file.filename.endswith(".py"):
            raise HTTPException(status_code=400, detail="Only .py plugin files are supported.")
        os.makedirs(PLUGIN_DIR, exist_ok=True)
        safe_name = os.path.basename(file.filename.replace("\\", "/"))
        dest = os.path.join(PLUGIN_DIR, safe_name)
        with open(dest, "wb") as handle:
            handle.write(await file.read())
        registry.discover_plugins()
        return {"status": "installed", "filename": safe_name}

    @api.post("/api/v1/plugins/{plugin_id}/approve-enable")
    def approve_and_enable_plugin(plugin_id: str) -> dict[str, Any]:
        registry.approve_plugin(plugin_id)
        ok, msg = registry.enable_plugin(plugin_id)
        if not ok:
            raise HTTPException(status_code=400, detail=msg)
        return {"status": "enabled", "message": msg}

    @api.post("/api/v1/plugins/{plugin_id}/enable")
    def enable_plugin(plugin_id: str) -> dict[str, Any]:
        ok, msg = registry.enable_plugin(plugin_id)
        if not ok:
            raise HTTPException(status_code=400, detail=msg)
        return {"status": "enabled", "message": msg}

    @api.post("/api/v1/plugins/{plugin_id}/disable")
    def disable_plugin(plugin_id: str) -> dict[str, str]:
        registry.disable_plugin(plugin_id)
        return {"status": "disabled"}

    @api.delete("/api/v1/plugins/{plugin_id}")
    def delete_plugin(plugin_id: str) -> dict[str, str]:
        registry.delete_plugin(plugin_id)
        return {"status": "deleted"}

    @api.get("/api/v1/plugins/template/{template_type}")
    def get_plugin_template(template_type: str) -> dict[str, str]:
        return {"type": template_type, "code": registry.get_template(template_type)}

    # --- QA Center ---
    @api.post("/api/v1/qa/audit")
    def run_qa_audit() -> dict[str, Any]:
        return QAEngine().run_comprehensive_audit()

    @api.post("/api/v1/qa/html-report")
    def qa_html_report(payload: ReportPayload) -> HTMLResponse:
        qa = QAEngine()
        qa.results = payload.results
        return HTMLResponse(content=qa.generate_html_report())

    return api


app = create_app()

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8501)
