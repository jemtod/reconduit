"""Dataclass yang mengikuti field dan tipe JSON di engine/internal/types.go."""

from collections.abc import Mapping
from dataclasses import asdict, dataclass, fields
from functools import cache
from typing import Self, get_type_hints


@cache
def _schema(cls: type) -> dict[str, type]:
    hints = get_type_hints(cls)
    return {field.name: hints[field.name] for field in fields(cls)}


class _JSONModel:
    __slots__ = ()

    def __post_init__(self) -> None:
        for name, expected in _schema(type(self)).items():
            value = getattr(self, name)
            # bool adalah subclass int di Python, tetapi tipe JSON-nya berbeda.
            if type(value) is not expected:
                raise TypeError(f"{type(self).__name__}.{name} harus bertipe {expected.__name__}")

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Self:
        if not isinstance(data, Mapping) or any(type(key) is not str for key in data):
            raise TypeError(f"{cls.__name__} harus berupa objek dengan nama field string")
        expected = set(_schema(cls))
        missing = expected - data.keys()
        extra = data.keys() - expected
        if missing or extra:
            raise ValueError(
                f"{cls.__name__}: field kurang={sorted(missing)}, tidak dikenal={sorted(extra)}"
            )
        return cls(**data)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class Subdomain(_JSONModel):
    domain: str


@dataclass(frozen=True, slots=True)
class HostResult(_JSONModel):
    domain: str
    ip: str
    resolved: bool


@dataclass(frozen=True, slots=True)
class PortResult(_JSONModel):
    ip: str
    port: int
    open: bool = False


@dataclass(frozen=True, slots=True)
class HttpResult(_JSONModel):
    url: str
    status_code: int
    title: str
    server_header: str
