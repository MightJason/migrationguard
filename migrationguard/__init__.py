"""MigrationGuard: catch risky PostgreSQL migrations before they hit production."""

from .analyzer import Finding, Report, analyze

__all__ = ["Finding", "Report", "analyze"]
__version__ = "0.1.0"
