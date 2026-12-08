"""Domain error hierarchy. Adapters translate low-level failures into these."""

from __future__ import annotations


class D3xError(Exception):
    """Base class for all d3x errors."""

    code: str = "d3x_error"

    def __init__(self, message: str, *, detail: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.detail = detail


class InvalidPackageError(D3xError):
    code = "invalid_package"


class ToolNotFoundError(D3xError):
    code = "tool_not_found"


class ExtractionError(D3xError):
    code = "extraction_failed"


class JobNotFoundError(D3xError):
    code = "job_not_found"


class LLMError(D3xError):
    code = "llm_error"


class LLMAuthError(LLMError):
    code = "llm_auth"


class LLMRateLimitError(LLMError):
    code = "llm_rate_limited"

    def __init__(self, message: str, *, retry_after: float | None = None, detail: str | None = None) -> None:
        super().__init__(message, detail=detail)
        self.retry_after = retry_after


class LLMTimeoutError(LLMError):
    code = "llm_timeout"


class LLMResponseError(LLMError):
    code = "llm_bad_response"
