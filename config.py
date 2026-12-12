import os
from pathlib import Path

CSASF_HOME = Path(os.getenv("CSASF_HOME", "~/.csasf")).expanduser().resolve()
PROJECTS_HOME = Path(os.getenv("CSASF_PROJECTS", "~/projects")).expanduser().resolve()
WORKSPACES_HOME = Path(os.getenv("CSASF_WORKSPACES_HOME", str(CSASF_HOME / "worker-workspaces"))).expanduser().resolve()
API_TOKEN = os.getenv("CSASF_API_TOKEN", "")

LLM_BASE_URL = os.getenv("CSASF_LLM_BASE_URL", "https://api.openai.com/v1")
from .credentials import credential_available
LLM_CONFIGURED = credential_available()
LLM_MODEL = os.getenv("CSASF_LLM_MODEL", "gpt-4o-mini")
WORKER_LLM_MODEL = os.getenv("CSASF_WORKER_LLM_MODEL", LLM_MODEL)
REVIEW_LLM_MODEL = os.getenv("CSASF_REVIEW_LLM_MODEL", "").strip()
WORKER_MAX_PARALLEL = int(os.getenv("CSASF_WORKER_MAX_PARALLEL", "2"))
LLM_TIMEOUT = float(os.getenv("CSASF_LLM_TIMEOUT", "45"))
RUNTIME_DB = Path(os.getenv("CSASF_RUNTIME_DB", str(CSASF_HOME / "runtime.sqlite3"))).expanduser().resolve()
DAILY_TOKEN_LIMIT = int(os.getenv("CSASF_DAILY_TOKEN_LIMIT", "150000"))
ORCHESTRATOR_MAX_ITERATIONS = int(os.getenv("CSASF_ORCH_MAX_ITERATIONS", "5"))
ORCHESTRATOR_MAX_TOOL_CALLS = int(os.getenv("CSASF_ORCH_MAX_TOOL_CALLS", "8"))
ORCHESTRATOR_MAX_WALL_SECONDS = float(os.getenv("CSASF_ORCH_MAX_WALL_SECONDS", "90"))
ORCHESTRATOR_MAX_TOTAL_TOKENS = int(os.getenv("CSASF_ORCH_MAX_TOTAL_TOKENS", "12000"))
ORCHESTRATOR_MAX_COST_USD = float(os.getenv("CSASF_ORCH_MAX_COST_USD", "0.25"))
LLM_INPUT_USD_PER_1M = os.getenv("CSASF_LLM_INPUT_USD_PER_1M", "")
LLM_OUTPUT_USD_PER_1M = os.getenv("CSASF_LLM_OUTPUT_USD_PER_1M", "")

WORKER_RUNTIME = os.getenv("CSASF_WORKER_RUNTIME", "podman")
WORKER_IMAGE = os.getenv("CSASF_WORKER_IMAGE", "")
WORKER_SECCOMP_PROFILE = os.getenv("CSASF_WORKER_SECCOMP_PROFILE", "")
WORKER_SECRET_CANARIES = tuple(x for x in os.getenv("CSASF_WORKER_SECRET_CANARIES", "").split(",") if x)
WORKER_TIMEOUT = int(os.getenv("CSASF_WORKER_TIMEOUT", "600"))
WORKER_MEMORY = os.getenv("CSASF_WORKER_MEMORY", "1g")
WORKER_CPUS = os.getenv("CSASF_WORKER_CPUS", "1.0")
WORKER_PIDS_LIMIT = int(os.getenv("CSASF_WORKER_PIDS_LIMIT", "128"))
WORKER_ARTIFACTS_HOME = CSASF_HOME / "worker-runs"

# Agent commands are JSON argv arrays, never shell strings. Placeholders:
# {project_dir}, {session_id}, {prompt}.
import json as _json

def _argv_env(name: str) -> list[str]:
    raw = os.getenv(name, "")
    if not raw:
        return []
    try:
        value = _json.loads(raw)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be a JSON array of strings") from exc
    if not isinstance(value, list) or not value or not all(isinstance(x, str) and x for x in value):
        raise RuntimeError(f"{name} must be a non-empty JSON array of non-empty strings")
    return value

AGENT_COMMAND = _argv_env("CSASF_AGENT_COMMAND")
AGENT_RESUME_COMMAND = _argv_env("CSASF_AGENT_RESUME_COMMAND")
SESSION_SHUTDOWN_GRACE = float(os.getenv("CSASF_SESSION_SHUTDOWN_GRACE", "5"))

# Optional Linux setuid-root launcher that drops Agent sessions to a dedicated OS account.
AGENT_LAUNCHER = os.getenv("CSASF_AGENT_LAUNCHER", "")
REQUIRE_AGENT_ISOLATION = os.getenv("CSASF_REQUIRE_AGENT_ISOLATION", "true").strip().lower() in {"1", "true", "yes", "on"}

# Scheduled Prepare-Only Agent. Disabled unless explicitly enabled by the operator.
SCHEDULED_AGENT_ENABLED = os.getenv("CSASF_SCHEDULED_AGENT_ENABLED", "false").strip().lower() in {"1", "true", "yes", "on"}
SCHEDULED_AGENT_MAX_TASKS = int(os.getenv("CSASF_SCHEDULED_AGENT_MAX_TASKS", "3"))
if not 1 <= SCHEDULED_AGENT_MAX_TASKS <= 20:
    raise RuntimeError("CSASF_SCHEDULED_AGENT_MAX_TASKS must be between 1 and 20")


# Browser Actuation 1.1.0. Headless browser is optional and fails closed when
# Playwright/Chromium is unavailable. Allowlisting does not override systemd egress denial for private/local ranges.
BROWSER_ALLOWED_HOSTS = tuple(x.strip().lower() for x in os.getenv("CSASF_BROWSER_ALLOWED_HOSTS", "").split(",") if x.strip())
BROWSER_HEADLESS = os.getenv("CSASF_BROWSER_HEADLESS", "true").strip().lower() in {"1", "true", "yes", "on"}
BROWSER_NAVIGATION_TIMEOUT_MS = int(os.getenv("CSASF_BROWSER_NAVIGATION_TIMEOUT_MS", "30000"))

# Isolated Browser Runtime process and private Unix-socket IPC.
BROWSER_RUNTIME_HOME = Path(os.getenv("CSASF_BROWSER_RUNTIME_HOME", "/var/lib/csasf-browser")).expanduser().resolve()
BROWSER_RUNTIME_SOCKET = Path(os.getenv("CSASF_BROWSER_RUNTIME_SOCKET", "/run/csasf-browser/runtime.sock")).expanduser().resolve()

# OICP Stage 3 dedicated Normalizer service and Control Plane handoff.
NORMALIZER_HOME = Path(os.getenv("CSASF_NORMALIZER_HOME", "/var/lib/csasf-normalizer")).expanduser().resolve()
NORMALIZER_EXCHANGE = Path(os.getenv("CSASF_NORMALIZER_EXCHANGE", "/var/lib/csasf-normalizer/exchange")).expanduser().resolve()
NORMALIZER_SOCKET = Path(os.getenv("CSASF_NORMALIZER_SOCKET", "/run/csasf-normalizer/normalizer.sock")).expanduser().resolve()
NORMALIZER_IMAGE = os.getenv("CSASF_NORMALIZER_IMAGE", "").strip()
NORMALIZER_RUNTIME = os.getenv("CSASF_NORMALIZER_RUNTIME", "podman").strip() or "podman"
NORMALIZER_TIMEOUT_SECONDS = int(os.getenv("CSASF_NORMALIZER_TIMEOUT_SECONDS", "600"))
NORMALIZER_MEMORY = os.getenv("CSASF_NORMALIZER_MEMORY", "1g")
NORMALIZER_CPUS = os.getenv("CSASF_NORMALIZER_CPUS", "1.0")
NORMALIZER_PIDS_LIMIT = int(os.getenv("CSASF_NORMALIZER_PIDS_LIMIT", "128"))
NORMALIZER_MAX_DOCUMENT_BYTES = int(os.getenv("CSASF_NORMALIZER_MAX_DOCUMENT_BYTES", "100000000"))
NORMALIZER_MAX_OUTPUT_BYTES = int(os.getenv("CSASF_NORMALIZER_MAX_OUTPUT_BYTES", "150000000"))
OICP_HOME = Path(os.getenv("CSASF_OICP_HOME", str(CSASF_HOME / "oicp"))).expanduser().resolve()
OICP_DROPZONE_HOME = Path(os.getenv("CSASF_OICP_DROPZONE_HOME", str(OICP_HOME / "dropzone"))).expanduser()
OICP_RAW_HOME = Path(os.getenv("CSASF_OICP_RAW_HOME", str(OICP_HOME / "raw"))).expanduser().resolve()
OICP_STATE_HOME = Path(os.getenv("CSASF_OICP_STATE_HOME", str(OICP_HOME / "state"))).expanduser().resolve()
OICP_NORMALIZED_HOME = Path(os.getenv("CSASF_OICP_NORMALIZED_HOME", str(OICP_HOME / "normalized"))).expanduser().resolve()
OICP_IMPORT_EXCHANGE_HOME = Path(os.getenv("CSASF_OICP_IMPORT_EXCHANGE_HOME", str(OICP_HOME / "import-exchange"))).expanduser().resolve()
