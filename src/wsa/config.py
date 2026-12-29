"""The optional settings file."""

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError


class ConfigError(ValueError):
    """The settings file cannot be used."""


class Features(BaseModel):
    """What the site does. Used only to choose relevant checklist questions."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    login: bool = False
    admin: bool = False
    file_upload: bool = False
    payments: bool = False
    ai_chat: bool = False


class Config(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    target: str | None = None
    max_pages: int = Field(default=10, ge=1, le=200)
    requests_per_second: float = Field(default=1, gt=0, le=10)
    exclude_paths: tuple[str, ...] = ()
    active_scan_minutes: int = Field(default=10, ge=1, le=120)
    features: Features | None = None


def load_yaml[Model: BaseModel](path: Path, model: type[Model]) -> Model:
    """Read a YAML file and check it, with an error message a person can act on."""
    try:
        content = yaml.safe_load(path.read_text(encoding="utf-8"))
        return model.model_validate(content if content is not None else {})
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as error:
        raise ConfigError(f"Cannot read {path}: {error}") from error
    except ValidationError as error:
        problems = "; ".join(
            f"{'.'.join(map(str, item['loc'])) or 'file'}: {item['msg']}"
            for item in error.errors(include_input=False)
        )
        raise ConfigError(f"{path} is not valid. {problems}") from error
