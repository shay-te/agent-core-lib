"""Reasoning effort in one vocabulary for every model vendor."""

from __future__ import annotations

from collections.abc import Iterable
from enum import Enum


class AgentEffort(str, Enum):
    """Every level any vendor offers, lowest first."""

    NONE = 'none'
    MINIMAL = 'minimal'
    LOW = 'low'
    MEDIUM = 'medium'
    HIGH = 'high'
    XHIGH = 'xhigh'
    MAX = 'max'


_ORDER = [effort.value for effort in AgentEffort]


def parse_effort(value: object) -> str:
    """``value`` as a level, or '' when it names none."""
    text = str(value or '').strip().lower()
    return text if text in _ORDER else ''


def closest_effort(value: object, supported: Iterable[str]) -> str:
    """The level of ``supported`` nearest to ``value``; a tie goes higher.
    '' when ``value`` is no level or the vendor offers none."""
    wanted = parse_effort(value)
    offered = [level for level in supported if level in _ORDER]
    if not wanted or not offered:
        return ''
    rank = _ORDER.index(wanted)
    return min(offered, key=lambda level: (abs(_ORDER.index(level) - rank), -_ORDER.index(level)))
