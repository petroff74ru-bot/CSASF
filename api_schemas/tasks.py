from pydantic import BaseModel, Field


class TaskIn(BaseModel):
    description: str = Field(min_length=1, max_length=2000)


class BacklogMoveIn(BaseModel):
    section: str = Field(min_length=1, max_length=40)


class TaskTransitionIn(BaseModel):
    status: str = Field(min_length=1, max_length=40)
    reason: str = Field(min_length=1, max_length=2000)
    expected_version: int = Field(ge=0)


class TaskReviewIn(BaseModel):
    workflow_run_id: str = Field(pattern="^wf_[a-f0-9]{16}$")


class FactoryRunIn(BaseModel):
    max_revision_cycles: int = Field(default=1, ge=0, le=2)


class TaskFactoryRunLookupIn(BaseModel):
    factory_run_id: str = Field(pattern="^factory_[a-f0-9]{16}$")


class FactoryIntegrationIn(BaseModel):
    factory_run_id: str = Field(pattern="^factory_[a-f0-9]{16}$")
    expected_preview_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    approved: bool = False


class TaskPlanApprovalIn(BaseModel):
    expected_revision: int = Field(ge=1)
    expected_task_version: int = Field(ge=1)


class ScheduledPrepareIn(BaseModel):
    max_tasks: int = Field(default=3, ge=1, le=20)
