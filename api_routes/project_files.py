"""Project file browsing and read/write API routes.

Control Plane state and authorization are resolved from csasf.main at request
execution time to preserve existing integration/test patch points.
"""
from fastapi import APIRouter, Header, HTTPException
from ..api_models import FileWriteIn

router = APIRouter()

@router.get("/api/projects/{project_id}/files")
def list_files(project_id: str, path: str = ".", authorization: str | None = Header(default=None)):
    from .. import main as ctx
    ctx._auth(authorization)
    try:
        root = ctx.store.project_dir(project_id)
        folder = (root / path).resolve()
        if folder != root and root not in folder.parents:
            raise ValueError("Path escapes project root")
        if not folder.is_dir():
            raise FileNotFoundError(path)
        return [{"name": p.name, "type": "directory" if p.is_dir() else "file"}
                for p in sorted(folder.iterdir()) if p.name != ".git"]
    except FileNotFoundError:
        raise HTTPException(404, "Directory or project not found")
    except ValueError as exc:
        raise HTTPException(400, str(exc))

@router.get("/api/projects/{project_id}/file")
def read_file(project_id: str, path: str, authorization: str | None = Header(default=None)):
    from .. import main as ctx
    ctx._auth(authorization)
    try:
        return {"path": path, "content": ctx.store.read_project_file(project_id, path)}
    except FileNotFoundError:
        raise HTTPException(404, "File or project not found")
    except ValueError as exc:
        raise HTTPException(400, str(exc))

@router.put("/api/projects/{project_id}/file")
def write_file(project_id: str, data: FileWriteIn, authorization: str | None = Header(default=None)):
    from .. import main as ctx
    ctx._auth(authorization)
    try:
        return ctx.store.write_project_file(project_id, data.path, data.content)
    except FileNotFoundError:
        raise HTTPException(404, "Project not found")
    except ValueError as exc:
        raise HTTPException(400, str(exc))

