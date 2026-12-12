from pydantic import BaseModel, Field


class OrchestratorIn(BaseModel):
    task: str = Field(min_length=1, max_length=6000)
    allow_mutations: bool = False


class WorkerRunIn(BaseModel):
    command: list[str] = Field(min_length=1, max_length=64)
    task: str = Field(default="", max_length=2000)


class SessionStartIn(BaseModel):
    prompt: str = Field(default="", max_length=6000)
    task_id: str | None = Field(default=None, max_length=128)
    step_id: str | None = Field(default=None, max_length=128)


class SessionInputIn(BaseModel):
    text: str = Field(min_length=1, max_length=12000)


class SessionIntegrateIn(BaseModel):
    confirm: bool = Field(...)
