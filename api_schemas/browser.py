from pydantic import BaseModel, Field


class BrowserProfileIn(BaseModel):
    account_label: str = Field(min_length=1, max_length=100)
    profile_id: str | None = Field(default=None, pattern="^[a-z0-9][a-z0-9_-]{0,62}$")
    mode: str = Field(default="headless", pattern="^(headless|gui_extension)$")


class BrowserSessionOpenIn(BaseModel):
    profile_id: str = Field(pattern="^[a-z0-9][a-z0-9_-]{0,62}$")
    headless: bool | None = None
    record_video: bool = False


class BrowserNavigateIn(BaseModel):
    url: str = Field(min_length=8, max_length=4096)


class BrowserActionPreviewIn(BaseModel):
    session_id: str = Field(pattern="^bs_[a-f0-9]{16}$")
    action: str = Field(pattern="^(click|fill|press|select_option|check|uncheck)$")
    selector: str = Field(min_length=1, max_length=1000)
    value: str = Field(default="", max_length=10000)


class BrowserApprovalIn(BaseModel):
    approved: bool = False


class BrowserGuiCommandIn(BaseModel):
    profile_id: str = Field(pattern="^[a-z0-9][a-z0-9_-]{0,62}$")
    expected_origin: str = Field(min_length=8, max_length=2048)
    action: str = Field(pattern="^(click|fill|press|select_option|check|uncheck)$")
    selector: str = Field(min_length=1, max_length=1000)
    value: str = Field(default="", max_length=10000)


class BrowserGuiCompleteIn(BaseModel):
    profile_id: str = Field(pattern="^[a-z0-9][a-z0-9_-]{0,62}$")
    success: bool
    detail: str = Field(default="", max_length=2000)


class BrowserObservationIn(BaseModel):
    profile_id: str = Field(pattern="^[a-z0-9][a-z0-9_-]{0,62}$")
    url: str = Field(min_length=8, max_length=4096)
    title: str = Field(default="", max_length=500)
    summary: str = Field(default="", max_length=12000)
    screenshot_data_url: str = Field(default="", max_length=5500000)
