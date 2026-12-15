"""alertdigest: group raw security alerts into ranked incidents with analyst summaries."""

from .models import Alert, Incident
from .normalize import load_alerts, normalize
from .correlate import correlate
from .score import score_incident
from .summarize import template_summary, summarize

__all__ = [
    "Alert",
    "Incident",
    "load_alerts",
    "normalize",
    "correlate",
    "score_incident",
    "template_summary",
    "summarize",
]
__version__ = "0.1.0"
