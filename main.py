from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from pathlib import Path
from contextlib import asynccontextmanager
import re
from . import config, __version__
from .storage import Store

# Backward-compatible state handles used by existing tests/integrations.
browser_state = None
browser_service = None
from .browser_routes import (
    router as browser_router,
    close_browser_service,
    _get_browser_state,
    _get_browser_service,
    browser_list_profiles,
    browser_create_profile,
    browser_open_session,
    browser_navigate,
    browser_screenshot,
    browser_pdf,
    browser_close_session,
    browser_preview_action,
    browser_approve_action,
    browser_execute_action,
    browser_create_gui_command,
    browser_list_gui_commands,
    browser_approve_gui_command,
    browser_claim_gui_command,
    browser_complete_gui_command,
    browser_save_gui_observation,
    browser_list_gui_observations,
)


@asynccontextmanager
async def app_lifespan(application):
    yield
    await close_browser_service()

app = FastAPI(title="CSASF Control Plane", version=__version__, lifespan=app_lifespan)

from .api_routes.tasks import (
    router as task_router,
    list_project_tasks, get_task_lifecycle, transition_project_task,
    get_factory_workflows, get_project_task_worker_runs, get_project_task_plan,
    approve_project_task_plan, move_backlog_task, get_backlog, add_task,
)
app.include_router(task_router)

store = Store(config.CSASF_HOME, config.PROJECTS_HOME)

@app.middleware("http")
async def local_only_without_token(request: Request, call_next):
    if request.url.path.startswith("/api/") and not config.API_TOKEN:
        host = request.client.host if request.client else ""
        if host not in {"127.0.0.1", "::1", "testclient"}:
            return __import__("fastapi").responses.JSONResponse(
                status_code=403, content={"detail": "API is local-only until CSASF_API_TOKEN is configured"})
    return await call_next(request)

from .api_models import (
    ProjectIn,
    CategoryIn,
    MigrationApplyIn,
    TaskIn,
    BacklogMoveIn,
    TaskTransitionIn,
    LinkedItemIn,
    FileWriteIn,
    RestoreIn,
    RulebookPreviewIn,
    RulebookApplyIn,
    TaskReviewIn,
    FactoryRunIn,
    TaskFactoryRunLookupIn,
    FactoryIntegrationIn,
    TaskPlanApprovalIn,
    ScheduledPrepareIn,
    OrchestratorIn,
    WorkerRunIn,
    SessionStartIn,
    SessionIntegrateIn,
    SessionInputIn,
    BrowserProfileIn,
    BrowserSessionOpenIn,
    BrowserNavigateIn,
    BrowserActionPreviewIn,
    BrowserApprovalIn,
    BrowserGuiCommandIn,
    BrowserGuiCompleteIn,
    BrowserObservationIn,
)


def _require_independent_reviewer_model() -> None:
    reviewer = str(config.REVIEW_LLM_MODEL or "").strip()
    worker = str(config.WORKER_LLM_MODEL or "").strip()
    if not reviewer or not worker or reviewer.casefold() == worker.casefold():
        raise HTTPException(503, "Independent ReviewPanel model is not configured. Set CSASF_REVIEW_LLM_MODEL to a model distinct from CSASF_WORKER_LLM_MODEL.")


def _auth(authorization: str | None) -> None:
    # Local-only by default. If a token is configured, all API routes except health require it.
    if config.API_TOKEN and authorization != f"Bearer {config.API_TOKEN}":
        raise HTTPException(401, "Bearer token required")

@app.get("/health")
def health():
    return {"status": "ok", "service": "csasf-control-plane", "version": __version__}

@app.get("/", response_class=HTMLResponse)
def command_center():
    page = Path(__file__).with_name("command_center.html")
    return HTMLResponse(page.read_text(encoding="utf-8"))

@app.get("/api/dashboard")
def dashboard(background_tasks: BackgroundTasks, authorization: str | None = Header(default=None)):
    _auth(authorization)
    from .telemetry import dashboard as build_dashboard, schedule_summary
    result = build_dashboard(store)
    # Summaries run after the response; a failed/unfinished job is retried on a later refresh.
    if config.LLM_CONFIGURED:
        for card in result["projects"]:
            schedule_summary(store, card["project_id"], background_tasks=background_tasks)
    return result

@app.get("/api/categories")
def list_categories(authorization: str | None = Header(default=None)):
    _auth(authorization)
    return {"categories": store.list_categories()}

@app.patch("/api/projects/{project_id}/category")
def set_project_category(project_id: str, data: CategoryIn, authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return store.set_project_category(project_id, data.category)
    except FileNotFoundError:
        raise HTTPException(404, "Project not found")
    except ValueError as exc:
        raise HTTPException(422, str(exc))

@app.post("/api/projects/{project_id}/read")
def mark_project_read(project_id: str, authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return store.mark_project_read(project_id)
    except FileNotFoundError:
        raise HTTPException(404, "Project not found")

@app.get("/api/projects/{project_id}/backlog/migration-preview")
def backlog_migration_preview(project_id: str, authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return store.backlog_migration_preview(project_id)
    except FileNotFoundError:
        raise HTTPException(404, "Project not found")

@app.post("/api/projects/{project_id}/backlog/migration-apply")
def backlog_migration_apply(project_id: str, data: MigrationApplyIn, authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return store.apply_backlog_migration(project_id, data.expected_sha256, data.approved)
    except FileNotFoundError:
        raise HTTPException(404, "Project not found")
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(409, str(exc))

@app.post("/api/projects/{project_id}/summary")
def generate_project_summary(project_id: str, authorization: str | None = Header(default=None)):
    _auth(authorization)
    if not config.LLM_CONFIGURED:
        raise HTTPException(503, "Cloud LLM is not configured; summary was not generated")
    from .telemetry import source_fingerprint, save_summary
    from .llm_gateway import LLMConfig, OpenAICompatibleGateway, LLMError
    try:
        card = __import__("csasf.telemetry", fromlist=["project_card"]).project_card(store, project_id)
        signature = source_fingerprint(store, project_id)
        prompt = {"project": card["name"], "category": card["category"], "status": card["status"],
                  "next_task": card["next_task"], "last_change": card["last_change"],
                  "progress": card["progress"], "backlog": card["backlog"]}
        gateway = OpenAICompatibleGateway(LLMConfig(base_url=config.LLM_BASE_URL, api_key=None,
            model=config.LLM_MODEL, timeout_seconds=min(config.LLM_TIMEOUT, 45), max_output_tokens=180))
        message = gateway.complete([{"role": "system", "content": "Составь точную сводку проекта на русском в 1-2 предложениях. Не добавляй фактов, которых нет во входных данных. Если данных мало, так и скажи."},
                                    {"role": "user", "content": __import__("json").dumps(prompt, ensure_ascii=False)}], [])
        content = message.get("content")
        if not isinstance(content, str) or not content.strip():
            raise LLMError("LLM returned an empty summary")
        return save_summary(store, project_id, content, signature)
    except FileNotFoundError:
        raise HTTPException(404, "Project not found")
    except LLMError as exc:
        raise HTTPException(502, str(exc))
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(409, str(exc))

@app.get("/api/projects/{project_id}/dashboard")
def project_dashboard(project_id: str, background_tasks: BackgroundTasks,
                      authorization: str | None = Header(default=None)):
    _auth(authorization)
    from .telemetry import project_card, schedule_summary
    try:
        card = project_card(store, project_id)
        if config.LLM_CONFIGURED:
            schedule_summary(store, project_id, background_tasks=background_tasks)
        return card
    except FileNotFoundError:
        raise HTTPException(404, "Project not found")




@app.get("/api/scheduled-agent/status")
def scheduled_agent_status(authorization: str | None = Header(default=None)):
    _auth(authorization)
    from .scheduled_agent import ScheduledPrepareAgent
    return ScheduledPrepareAgent(store, planner=None, max_tasks_per_run=config.SCHEDULED_AGENT_MAX_TASKS).latest_runs()

@app.post("/api/scheduled-agent/prepare")
def scheduled_agent_prepare(data: ScheduledPrepareIn = ScheduledPrepareIn(),
                           authorization: str | None = Header(default=None)):
    _auth(authorization)
    from .scheduled_agent import ScheduledPrepareAgent
    if not config.LLM_CONFIGURED:
        raise HTTPException(503, "Cloud LLM is not configured; provision the systemd credential llm_api_key")
    from .llm_gateway import LLMConfig, OpenAICompatibleGateway, LLMError
    from .task_planning import TaskPlanner
    try:
        gateway = OpenAICompatibleGateway(LLMConfig(base_url=config.LLM_BASE_URL, api_key=None,
            model=config.LLM_MODEL, timeout_seconds=config.LLM_TIMEOUT))
        agent = ScheduledPrepareAgent(store, TaskPlanner(store, gateway), max_tasks_per_run=data.max_tasks)
        return agent.run_once()
    except LLMError as exc:
        raise HTTPException(502, str(exc))
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(422, str(exc))

@app.post("/api/projects/{project_id}/tasks/{task_id}/plan")
def create_project_task_plan(project_id: str, task_id: str, authorization: str | None = Header(default=None)):
    _auth(authorization)
    if not config.LLM_CONFIGURED:
        raise HTTPException(503, "Cloud LLM is not configured; provision the systemd credential llm_api_key")
    from .llm_gateway import LLMConfig, OpenAICompatibleGateway, LLMError
    from .task_planning import TaskPlanner
    try:
        gateway = OpenAICompatibleGateway(LLMConfig(base_url=config.LLM_BASE_URL, api_key=None,
            model=config.LLM_MODEL, timeout_seconds=config.LLM_TIMEOUT))
        return TaskPlanner(store, gateway).create_plan(project_id, task_id)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except LLMError as exc:
        raise HTTPException(502, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))

@app.post("/api/projects/{project_id}/tasks/{task_id}/execute")
def execute_project_task_workers(project_id: str, task_id: str, authorization: str | None = Header(default=None)):
    _auth(authorization)
    if not config.LLM_CONFIGURED:
        raise HTTPException(503, "Cloud LLM is not configured; provision the systemd credential llm_api_key")
    from .llm_gateway import LLMConfig, OpenAICompatibleGateway, LLMError
    from .worker_execution import WorkerExecutor
    try:
        def gateway_factory():
            return OpenAICompatibleGateway(LLMConfig(base_url=config.LLM_BASE_URL,
                api_key=None, model=config.WORKER_LLM_MODEL,
                timeout_seconds=config.LLM_TIMEOUT, max_output_tokens=8000))
        executor = WorkerExecutor(store, gateway_factory,
            max_parallel_workers=config.WORKER_MAX_PARALLEL,
            model=config.WORKER_LLM_MODEL)
        return executor.execute(project_id, task_id)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    except LLMError as exc:
        raise HTTPException(502, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))

@app.post("/api/projects/{project_id}/tasks/{task_id}/review")
def review_project_task_workers(project_id: str, task_id: str, data: TaskReviewIn,
                                authorization: str | None = Header(default=None)):
    _auth(authorization)
    if not config.LLM_CONFIGURED:
        raise HTTPException(503, "Cloud LLM is not configured; provision the systemd credential llm_api_key")
    _require_independent_reviewer_model()
    from .llm_gateway import LLMConfig, OpenAICompatibleGateway, LLMError
    from .review_panel import ReviewPanel
    try:
        def gateway_factory():
            return OpenAICompatibleGateway(LLMConfig(base_url=config.LLM_BASE_URL,
                api_key=None, model=config.REVIEW_LLM_MODEL,
                timeout_seconds=config.LLM_TIMEOUT, max_output_tokens=5000))
        return ReviewPanel(store, gateway_factory).review(project_id, task_id, data.workflow_run_id)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except LLMError as exc:
        raise HTTPException(502, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))

@app.get("/api/projects/{project_id}/tasks/{task_id}/reviews")
def get_project_task_reviews(project_id: str, task_id: str, authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        if not any(item["task_id"] == task_id for item in store.list_tasks(project_id)):
            raise FileNotFoundError(task_id)
        return store.list_reviews(project_id, task_id)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))

@app.post("/api/projects/{project_id}/tasks/{task_id}/factory-run")
def run_factory_workflow(project_id: str, task_id: str, data: FactoryRunIn,
                         authorization: str | None = Header(default=None)):
    _auth(authorization)
    if not config.LLM_CONFIGURED:
        raise HTTPException(503, "Cloud LLM is not configured; provision the systemd credential llm_api_key")
    _require_independent_reviewer_model()
    from .llm_gateway import LLMConfig, OpenAICompatibleGateway, LLMError
    from .worker_execution import WorkerExecutor
    from .factory_workflow import FactoryWorkflow
    try:
        def worker_gateway_factory():
            return OpenAICompatibleGateway(LLMConfig(base_url=config.LLM_BASE_URL,
                api_key=None, model=config.WORKER_LLM_MODEL,
                timeout_seconds=config.LLM_TIMEOUT, max_output_tokens=8000))
        def review_gateway_factory():
            return OpenAICompatibleGateway(LLMConfig(base_url=config.LLM_BASE_URL,
                api_key=None, model=config.REVIEW_LLM_MODEL,
                timeout_seconds=config.LLM_TIMEOUT, max_output_tokens=5000))
        service = FactoryWorkflow(store, lambda: WorkerExecutor(store, worker_gateway_factory,
            max_parallel_workers=config.WORKER_MAX_PARALLEL, model=config.WORKER_LLM_MODEL),
            review_gateway_factory)
        return service.run(project_id, task_id, max_revision_cycles=data.max_revision_cycles)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    except LLMError as exc:
        raise HTTPException(502, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))

@app.post("/api/projects/{project_id}/tasks/{task_id}/factory-preview")
def preview_factory_integration(project_id: str, task_id: str, data: TaskFactoryRunLookupIn,
                                authorization: str | None = Header(default=None)):
    _auth(authorization)
    _require_independent_reviewer_model()
    from .llm_gateway import LLMConfig, OpenAICompatibleGateway
    from .factory_workflow import FactoryWorkflow
    def review_gateway_factory():
        return OpenAICompatibleGateway(LLMConfig(base_url=config.LLM_BASE_URL,
            api_key=None, model=config.REVIEW_LLM_MODEL,
            timeout_seconds=config.LLM_TIMEOUT, max_output_tokens=5000))
    try:
        return FactoryWorkflow(store, lambda: None, review_gateway_factory).preview_integration(
            project_id, task_id, data.factory_run_id)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))

@app.post("/api/projects/{project_id}/tasks/{task_id}/factory-integrate")
def apply_factory_integration(project_id: str, task_id: str, data: FactoryIntegrationIn,
                              authorization: str | None = Header(default=None)):
    _auth(authorization)
    _require_independent_reviewer_model()
    if not data.approved:
        raise HTTPException(403, "Explicit approved=true is required")
    from .llm_gateway import LLMConfig, OpenAICompatibleGateway
    from .factory_workflow import FactoryWorkflow
    def review_gateway_factory():
        return OpenAICompatibleGateway(LLMConfig(base_url=config.LLM_BASE_URL,
            api_key=None, model=config.REVIEW_LLM_MODEL,
            timeout_seconds=config.LLM_TIMEOUT, max_output_tokens=5000))
    try:
        return FactoryWorkflow(store, lambda: None, review_gateway_factory).apply_integration(
            project_id, task_id, data.factory_run_id, data.expected_preview_sha256, approved=data.approved)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))






@app.get("/api/projects/{project_id}/linked-items/snapshot")
def linked_items_snapshot(project_id: str, authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return store.linked_item_snapshot(project_id)
    except FileNotFoundError:
        raise HTTPException(404, "Project not found")

@app.post("/api/projects/{project_id}/linked-items")
def create_linked_item(project_id: str, data: LinkedItemIn, authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return store.create_linked_item(project_id, data.title, data.detail,
            data.expected_backlog_sha256, data.expected_memory_sha256, data.approved)
    except FileNotFoundError:
        raise HTTPException(404, "Project not found")
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(409 if "conflict" in str(exc).lower() else 422, str(exc))

@app.get("/api/projects/deduplication/preview")
def project_deduplication_preview(threshold: float = 0.86, authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return store.project_deduplication_preview(threshold)
    except ValueError as exc:
        raise HTTPException(422, str(exc))

@app.get("/api/projects")
def projects(authorization: str | None = Header(default=None)):
    _auth(authorization)
    return store.list_projects()

@app.post("/api/projects")
def create_project(data: ProjectIn, authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return store.create_project(data.name, data.description, data.category)
    except ValueError as exc:
        raise HTTPException(422, str(exc))



@app.post("/api/projects/{project_id}/sessions")
def create_session(project_id: str, authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return store.create_session(project_id)
    except FileNotFoundError:
        raise HTTPException(404, "Project not found")

from .api_routes.project_files import (
    router as project_files_router,
    list_files,
    read_file,
    write_file,
)
app.include_router(project_files_router)


from .api_routes.state import (
    router as state_router,
    state_integrity,
    state_recovery,
    create_state_backup,
    restore_state_backup,
)
app.include_router(state_router)


@app.post("/api/projects/{project_id}/orchestrator/run")
def run_orchestrator(project_id: str, data: OrchestratorIn, authorization: str | None = Header(default=None)):
    _auth(authorization)
    if not config.LLM_CONFIGURED:
        raise HTTPException(503, "Cloud LLM is not configured; provision the systemd credential llm_api_key")
    from .llm_gateway import LLMConfig, OpenAICompatibleGateway, LLMError
    from .orchestrator import Orchestrator
    try:
        gateway = OpenAICompatibleGateway(LLMConfig(
            base_url=config.LLM_BASE_URL, api_key=None, model=config.LLM_MODEL,
            timeout_seconds=config.LLM_TIMEOUT))
        orchestrator = Orchestrator(
            store, gateway, max_iterations=config.ORCHESTRATOR_MAX_ITERATIONS,
            max_tool_calls=config.ORCHESTRATOR_MAX_TOOL_CALLS,
            max_wall_seconds=config.ORCHESTRATOR_MAX_WALL_SECONDS,
            max_total_tokens=config.ORCHESTRATOR_MAX_TOTAL_TOKENS,
            max_cost_usd=config.ORCHESTRATOR_MAX_COST_USD,
            input_usd_per_1m=float(config.LLM_INPUT_USD_PER_1M) if config.LLM_INPUT_USD_PER_1M else None,
            output_usd_per_1m=float(config.LLM_OUTPUT_USD_PER_1M) if config.LLM_OUTPUT_USD_PER_1M else None,
            allow_mutations=data.allow_mutations)
        return orchestrator.run(project_id, data.task)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except LLMError as exc:
        raise HTTPException(502, str(exc))
    except TimeoutError as exc:
        raise HTTPException(504, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except RuntimeError as exc:
        if "Rulebook" in str(exc):
            raise HTTPException(409, str(exc))
        raise HTTPException(502, str(exc))


@app.post("/api/projects/{project_id}/rulebooks/preview")
def preview_rulebook(project_id: str, data: RulebookPreviewIn, authorization: str | None = Header(default=None)):
    _auth(authorization)
    from .rulebooks import preview_rulebook_update
    try:
        target = store.home / "GLOBAL_RULEBOOK.md" if data.scope == "global" else store._project_file(project_id, "PROJECT_RULEBOOK.md")
        if not store.project_dir(project_id).is_dir():
            raise FileNotFoundError(project_id)
        return preview_rulebook_update(target, data.content)
    except FileNotFoundError:
        raise HTTPException(404, "Project or Rulebook not found")
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))

@app.post("/api/projects/{project_id}/rulebooks/apply")
def apply_rulebook(project_id: str, data: RulebookApplyIn, authorization: str | None = Header(default=None)):
    _auth(authorization)
    from .rulebooks import apply_rulebook_update
    try:
        target = store.home / "GLOBAL_RULEBOOK.md" if data.scope == "global" else store._project_file(project_id, "PROJECT_RULEBOOK.md")
        if not store.project_dir(project_id).is_dir():
            raise FileNotFoundError(project_id)
        return apply_rulebook_update(target, data.content, data.expected_sha256, approved=data.approved,
                                     history_dir=store.home / "rulebook-history")
    except FileNotFoundError:
        raise HTTPException(404, "Project or Rulebook not found")
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))

@app.get("/api/projects/{project_id}/git/compliance")
def git_compliance_status(project_id: str, authorization: str | None = Header(default=None)):
    _auth(authorization)
    from .git_compliance import GitComplianceError, repository_status
    try:
        return repository_status(store.project_dir(project_id))
    except FileNotFoundError:
        raise HTTPException(404, "Project not found")
    except GitComplianceError as exc:
        raise HTTPException(409, str(exc))


@app.post("/api/projects/{project_id}/git/compliance/install-hooks")
def git_compliance_install_hooks(project_id: str, authorization: str | None = Header(default=None)):
    _auth(authorization)
    from .git_compliance import GitComplianceError, install_local_hooks
    try:
        return install_local_hooks(store.project_dir(project_id))
    except FileNotFoundError:
        raise HTTPException(404, "Project not found")
    except GitComplianceError as exc:
        raise HTTPException(409, str(exc))


@app.post("/api/projects/{project_id}/git/compliance/check-head")
def git_compliance_check_head(project_id: str, authorization: str | None = Header(default=None)):
    _auth(authorization)
    from .git_compliance import GitComplianceError, repository_root, validate_commit
    try:
        root = repository_root(store.project_dir(project_id))
        return validate_commit(root, "HEAD")
    except FileNotFoundError:
        raise HTTPException(404, "Project not found")
    except GitComplianceError as exc:
        raise HTTPException(409, str(exc))


@app.get("/api/worker/status")
def worker_status(authorization: str | None = Header(default=None)):
    _auth(authorization)
    from .worker_sandbox import SandboxConfig, WorkerSandbox
    sandbox = WorkerSandbox(config.WORKER_ARTIFACTS_HOME, SandboxConfig(
        runtime=config.WORKER_RUNTIME, image=config.WORKER_IMAGE,
        timeout_seconds=config.WORKER_TIMEOUT, memory_limit=config.WORKER_MEMORY,
        cpu_limit=config.WORKER_CPUS, pids_limit=config.WORKER_PIDS_LIMIT,
        seccomp_profile=config.WORKER_SECCOMP_PROFILE,
        secret_canaries=config.WORKER_SECRET_CANARIES))
    from .worker_execution_adapter import WorkerExecutionAdapter
    return WorkerExecutionAdapter.container_status(sandbox)

@app.post("/api/projects/{project_id}/worker/run")
def run_worker(project_id: str, data: WorkerRunIn, authorization: str | None = Header(default=None)):
    _auth(authorization)
    from .worker_sandbox import SandboxConfig, WorkerSandbox, SandboxError
    from .worker_execution_adapter import WorkerLaunchError
    try:
        project_root = store.project_dir(project_id)
        sandbox = WorkerSandbox(config.WORKER_ARTIFACTS_HOME, SandboxConfig(
            runtime=config.WORKER_RUNTIME, image=config.WORKER_IMAGE,
            timeout_seconds=config.WORKER_TIMEOUT, memory_limit=config.WORKER_MEMORY,
            cpu_limit=config.WORKER_CPUS, pids_limit=config.WORKER_PIDS_LIMIT,
        seccomp_profile=config.WORKER_SECCOMP_PROFILE,
        secret_canaries=config.WORKER_SECRET_CANARIES))
        from .worker_execution_adapter import WorkerExecutionAdapter
        return WorkerExecutionAdapter.run_container(sandbox, project_root, data.command, task=data.task)
    except FileNotFoundError:
        raise HTTPException(404, "Project not found")
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except (SandboxError, WorkerLaunchError) as exc:
        raise HTTPException(503, str(exc))


# Session Bridge is bound to the active Store instance. Tests and embedded deployments
# may replace the Store, so rebuild the bridge when that happens.
_session_bridge = None
_session_bridge_store = None

def _get_session_bridge():
    global _session_bridge, _session_bridge_store
    if _session_bridge is None or _session_bridge_store is not store:
        from .session_bridge import SessionBridge
        _session_bridge = SessionBridge(store, config.AGENT_COMMAND,
                                        config.AGENT_RESUME_COMMAND,
                                        config.SESSION_SHUTDOWN_GRACE, agent_launcher=config.AGENT_LAUNCHER or None,
                                        require_agent_isolation=config.REQUIRE_AGENT_ISOLATION,
                                        workspaces_root=config.WORKSPACES_HOME)
        _session_bridge_store = store
    return _session_bridge

@app.post("/api/projects/{project_id}/sessions/start")
def start_agent_session(project_id: str, data: SessionStartIn, authorization: str | None = Header(default=None)):
    _auth(authorization)
    from .session_bridge import SessionBridgeError
    try:
        return _get_session_bridge().start(project_id, data.prompt, data.task_id, data.step_id)
    except FileNotFoundError:
        raise HTTPException(404, "Project not found")
    except (SessionBridgeError, RuntimeError) as exc:
        raise HTTPException(503, str(exc))

@app.get("/api/sessions")
def list_agent_sessions(project_id: str | None = None, authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return _get_session_bridge().list(project_id)
    except ValueError as exc:
        raise HTTPException(400, str(exc))

@app.get("/api/sessions/{session_id}")
def get_agent_session(session_id: str, authorization: str | None = Header(default=None)):
    _auth(authorization)
    from .session_bridge import SessionBridgeError
    try:
        return _get_session_bridge().status(session_id)
    except FileNotFoundError:
        raise HTTPException(404, "Session not found")
    except SessionBridgeError as exc:
        raise HTTPException(400, str(exc))

@app.post("/api/sessions/{session_id}/input")
def input_agent_session(session_id: str, data: SessionInputIn, authorization: str | None = Header(default=None)):
    _auth(authorization)
    from .session_bridge import SessionBridgeError
    try:
        return _get_session_bridge().send_input(session_id, data.text)
    except FileNotFoundError:
        raise HTTPException(404, "Session not found")
    except (SessionBridgeError, ValueError) as exc:
        raise HTTPException(409, str(exc))

@app.post("/api/sessions/{session_id}/stop")
def stop_agent_session(session_id: str, authorization: str | None = Header(default=None)):
    _auth(authorization)
    from .session_bridge import SessionBridgeError
    try:
        return _get_session_bridge().stop(session_id)
    except FileNotFoundError:
        raise HTTPException(404, "Session not found")
    except SessionBridgeError as exc:
        raise HTTPException(409, str(exc))

@app.post("/api/sessions/{session_id}/review")
def review_agent_session(session_id: str, authorization: str | None = Header(default=None)):
    _auth(authorization)
    if not config.LLM_CONFIGURED:
        raise HTTPException(503, "Cloud LLM is not configured; provision the systemd credential llm_api_key")
    _require_independent_reviewer_model()
    from .llm_gateway import LLMConfig, OpenAICompatibleGateway, LLMError
    from .session_bridge import SessionBridgeError
    try:
        def gateway_factory():
            return OpenAICompatibleGateway(LLMConfig(base_url=config.LLM_BASE_URL,
                api_key=None, model=config.REVIEW_LLM_MODEL,
                timeout_seconds=config.LLM_TIMEOUT, max_output_tokens=5000))
        return _get_session_bridge().review(session_id, gateway_factory)
    except FileNotFoundError:
        raise HTTPException(404, "Session or task not found")
    except LLMError as exc:
        raise HTTPException(502, str(exc))
    except SessionBridgeError as exc:
        raise HTTPException(409, str(exc))


@app.post("/api/sessions/{session_id}/integrate")
def integrate_agent_session(session_id: str, data: SessionIntegrateIn,
                            authorization: str | None = Header(default=None)):
    _auth(authorization)
    from .session_bridge import SessionBridgeError
    try:
        return _get_session_bridge().integrate(session_id, approved=data.confirm)
    except FileNotFoundError:
        raise HTTPException(404, "Session or task not found")
    except SessionBridgeError as exc:
        raise HTTPException(409, str(exc))

@app.post("/api/sessions/{session_id}/resume")
def resume_agent_session(session_id: str, data: SessionStartIn, authorization: str | None = Header(default=None)):
    _auth(authorization)
    from .session_bridge import SessionBridgeError
    try:
        return _get_session_bridge().resume(session_id, data.prompt)
    except FileNotFoundError:
        raise HTTPException(404, "Session not found")
    except SessionBridgeError as exc:
        raise HTTPException(409, str(exc))

@app.post("/api/sessions/reconcile")
def reconcile_agent_sessions(authorization: str | None = Header(default=None)):
    _auth(authorization)
    return _get_session_bridge().reconcile()


# Browser API routes are owned by browser_routes; keep this include at the same
# registration position to preserve route ordering and OpenAPI behavior.
from .api_routes.oicp import router as oicp_router
app.include_router(oicp_router)

app.include_router(browser_router)
