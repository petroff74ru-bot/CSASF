from pydantic import BaseModel, Field


class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: str = Field(default="", max_length=4000)
    category: str = "Инженер"


class CategoryIn(BaseModel):
    category: str = Field(min_length=1, max_length=80)


class MigrationApplyIn(BaseModel):
    expected_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    approved: bool = False


class LinkedItemIn(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    detail: str = Field(default="", max_length=4000)
    expected_backlog_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    expected_memory_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    approved: bool = False


class FileWriteIn(BaseModel):
    path: str = Field(min_length=1, max_length=500)
    content: str = Field(max_length=200000)


class RestoreIn(BaseModel):
    backup: str = Field(min_length=1, max_length=100)


class RulebookPreviewIn(BaseModel):
    scope: str = Field(pattern="^(global|project)$")
    content: str = Field(max_length=100000)


class RulebookApplyIn(RulebookPreviewIn):
    expected_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    approved: bool = False
