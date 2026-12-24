"""AEGIS Multi-Source SOC Alert Correlation & Attack-Path Reconstruction package."""

from aegis.correlation.engine import CorrelationEngine
from aegis.correlation.normalizer import detect_log_source, normalize_event, normalize_events
from aegis.correlation.mitre_tagger import get_mitre_catalog_summary, tag_event_with_mitre
from aegis.correlation.schemas import (
    CorrelatedIncident,
    CorrelationMetrics,
    CorrelationRunResponse,
    NormalizedEvent,
)

__all__ = [
    "CorrelationEngine",
    "detect_log_source",
    "normalize_event",
    "normalize_events",
    "tag_event_with_mitre",
    "get_mitre_catalog_summary",
    "NormalizedEvent",
    "CorrelatedIncident",
    "CorrelationMetrics",
    "CorrelationRunResponse",
]
