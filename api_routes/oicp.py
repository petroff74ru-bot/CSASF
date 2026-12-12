from fastapi import APIRouter, Header, HTTPException

from ..api_schemas.oicp import OICPDropzoneIngestIn

router = APIRouter()


@router.get("/api/oicp/dropzone/scan")
def scan_oicp_dropzone(authorization: str | None = Header(default=None)):
    from .. import main as ctx
    ctx._auth(authorization)
    from ..oicp_runtime import OICPIngestionRuntime
    try:
        return OICPIngestionRuntime().scan_dropzone()
    except Exception as exc:
        raise HTTPException(503, f"OICP Dropzone scan is unavailable: {type(exc).__name__}: {exc}")


@router.post("/api/oicp/dropzone/ingest")
def ingest_oicp_dropzone_item(data: OICPDropzoneIngestIn, authorization: str | None = Header(default=None)):
    from .. import main as ctx
    ctx._auth(authorization)
    from ..oicp_runtime import OICPIngestionRuntime
    from ..oicp_ingestion import OICPIngestionError, RawVaultIntegrityError
    try:
        return OICPIngestionRuntime().ingest_dropzone_item(
            data.relative_path, selection_token=data.selection_token,
            trust_tier=data.trust_tier, author=data.author)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except (OICPIngestionError, RawVaultIntegrityError) as exc:
        raise HTTPException(409, str(exc))
    except Exception as exc:
        raise HTTPException(503, f"OICP Dropzone ingest is unavailable: {type(exc).__name__}: {exc}")


@router.post("/api/oicp/sources/{source_id}/normalize")
def normalize_oicp_source(source_id: str, authorization: str | None = Header(default=None)):
    from .. import main as ctx
    ctx._auth(authorization)
    from ..oicp_runtime import OICPStage3Error, OICPStage3Runtime
    try:
        return OICPStage3Runtime().normalize_source(source_id)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except OICPStage3Error as exc:
        raise HTTPException(409, str(exc))
    except Exception as exc:
        raise HTTPException(503, f"OICP Stage 3 is unavailable: {type(exc).__name__}: {exc}")
