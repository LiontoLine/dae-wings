"""Pydantic v1 / v2 compatibility helpers so FastAPI runs identically on Desktop (v2)
and embedded Android Chaquopy (pure-Python pydantic 1.10.x).
"""

from __future__ import annotations

from typing import Any

import pydantic
from pydantic import BaseModel, Field

PYDANTIC_V2 = str(getattr(pydantic, "__version__", "")).startswith("2.")


if PYDANTIC_V2:
    from pydantic import ConfigDict

    class StrictModel(BaseModel):
        model_config = ConfigDict(extra="forbid")

else:

    class StrictModel(BaseModel):
        class Config:
            extra = "forbid"


def dump_model(model: BaseModel, **kwargs: Any) -> dict[str, Any]:
    if hasattr(model, "model_dump"):
        return model.model_dump(**kwargs)  # type: ignore[no-any-return]
    return model.dict(**kwargs)  # type: ignore[no-any-return]


def pattern_field(regex: str, **kwargs: Any) -> Any:
    if PYDANTIC_V2:
        return Field(pattern=regex, **kwargs)
    return Field(regex=regex, **kwargs)


def list_field(
    *,
    min_items: int | None = None,
    max_items: int | None = None,
    **kwargs: Any,
) -> Any:
    if PYDANTIC_V2:
        if min_items is not None:
            kwargs["min_length"] = min_items
        if max_items is not None:
            kwargs["max_length"] = max_items
    else:
        if min_items is not None:
            kwargs["min_items"] = min_items
        if max_items is not None:
            kwargs["max_items"] = max_items
    return Field(**kwargs)
