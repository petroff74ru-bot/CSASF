from pydantic import BaseModel, Field


class OICPDropzoneIngestIn(BaseModel):
    relative_path: str = Field(min_length=1, max_length=1024)
    selection_token: str = Field(pattern=r"^[a-f0-9]{64}$")
    # Deliberately required: OICP has no default trust-tier mapping.
    trust_tier: str = Field(min_length=1, max_length=256)
    author: str = Field(default="", max_length=4096)
