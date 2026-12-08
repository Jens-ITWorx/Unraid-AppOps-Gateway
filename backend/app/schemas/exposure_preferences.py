from pydantic import BaseModel, ConfigDict


class ExposurePreferences(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    nginxAccessListChecksEnabled: bool = True


class ExposurePreferencesUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    nginxAccessListChecksEnabled: bool
