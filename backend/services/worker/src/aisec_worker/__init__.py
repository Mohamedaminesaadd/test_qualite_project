"""AI reasoning plane of the AI-Assisted API Security Testing Platform."""

from aisec_worker._bootstrap import apply_privacy_defaults

# Must run before any module imports crewai.
apply_privacy_defaults()

__version__ = "0.1.0"
