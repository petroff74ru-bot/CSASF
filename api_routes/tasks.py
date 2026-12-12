"""Task and backlog API routes. Dependencies are resolved from csasf.main at request time.

This keeps the historic Control Plane store/auth handles stable while route
ownership is separated by domain.
"""
from fastapi import APIRouter, Header, HTTPException
from ..api_models import TaskTransitionIn, TaskPlanApprovalIn, BacklogMoveIn, TaskIn

router = APIRouter()

@router.get('/api/projects/{project_id}/tasks')
def list_project_tasks(project_id: str, authorization: str | None=Header(default=None)):
    from .. import main as ctx
    ctx._auth(authorization)
    try:
        return {'project_id': project_id, 'tasks': ctx.store.list_tasks(project_id)}
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))

@router.get('/api/projects/{project_id}/tasks/{task_id}/lifecycle')
def get_task_lifecycle(project_id: str, task_id: str, authorization: str | None=Header(default=None)):
    from .. import main as ctx
    ctx._auth(authorization)
    try:
        return ctx.store.get_task_lifecycle(project_id, task_id)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))

@router.post('/api/projects/{project_id}/tasks/{task_id}/transition')
def transition_project_task(project_id: str, task_id: str, data: TaskTransitionIn, authorization: str | None=Header(default=None)):
    from .. import main as ctx
    ctx._auth(authorization)
    try:
        return ctx.store.transition_task(project_id, task_id, data.status, data.reason, data.expected_version)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))

@router.get('/api/projects/{project_id}/tasks/{task_id}/factory-runs')
def get_factory_workflows(project_id: str, task_id: str, authorization: str | None=Header(default=None)):
    from .. import main as ctx
    ctx._auth(authorization)
    try:
        if not any((item['task_id'] == task_id for item in ctx.store.list_tasks(project_id))):
            raise FileNotFoundError(task_id)
        return ctx.store.list_factory_workflows(project_id, task_id)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))

@router.get('/api/projects/{project_id}/tasks/{task_id}/worker-runs')
def get_project_task_worker_runs(project_id: str, task_id: str, authorization: str | None=Header(default=None)):
    from .. import main as ctx
    ctx._auth(authorization)
    try:
        if not any((item['task_id'] == task_id for item in ctx.store.list_tasks(project_id))):
            raise FileNotFoundError(task_id)
        return ctx.store.list_worker_runs(project_id, task_id)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))

@router.get('/api/projects/{project_id}/tasks/{task_id}/plan')
def get_project_task_plan(project_id: str, task_id: str, authorization: str | None=Header(default=None)):
    from .. import main as ctx
    ctx._auth(authorization)
    try:
        return ctx.store.get_task_plan(project_id, task_id)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))

@router.post('/api/projects/{project_id}/tasks/{task_id}/plan/approve')
def approve_project_task_plan(project_id: str, task_id: str, data: TaskPlanApprovalIn, authorization: str | None=Header(default=None)):
    from .. import main as ctx
    ctx._auth(authorization)
    try:
        return ctx.store.approve_task_plan(project_id, task_id, data.expected_revision, data.expected_task_version)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(409, str(exc))

@router.patch('/api/projects/{project_id}/backlog/tasks/{task_id}')
def move_backlog_task(project_id: str, task_id: str, data: BacklogMoveIn, authorization: str | None=Header(default=None)):
    from .. import main as ctx
    ctx._auth(authorization)
    try:
        return ctx.store.move_backlog_task(project_id, task_id, data.section)
    except FileNotFoundError:
        raise HTTPException(404, 'Project or task not found')
    except ValueError as exc:
        raise HTTPException(422, str(exc))

@router.get('/api/projects/{project_id}/backlog')
def get_backlog(project_id: str, authorization: str | None=Header(default=None)):
    from .. import main as ctx
    ctx._auth(authorization)
    try:
        return {'content': ctx.store.backlog(project_id)}
    except FileNotFoundError:
        raise HTTPException(404, 'Project not found')

@router.post('/api/projects/{project_id}/tasks')
def add_task(project_id: str, data: TaskIn, authorization: str | None=Header(default=None)):
    from .. import main as ctx
    ctx._auth(authorization)
    try:
        return ctx.store.add_task(project_id, data.description)
    except FileNotFoundError:
        raise HTTPException(404, 'Project not found')
    except ValueError as exc:
        raise HTTPException(422, str(exc))
