class KerbForgeError(Exception):
    """Base exception for expected framework errors."""

class ConfigurationError(KerbForgeError):
    """Invalid or incomplete configuration."""

class DiscoveryError(KerbForgeError):
    """Domain or domain-controller discovery failed."""

class ProtocolError(KerbForgeError):
    """A protocol operation failed."""

class AssessmentError(KerbForgeError):
    """An assessment could not be completed."""
