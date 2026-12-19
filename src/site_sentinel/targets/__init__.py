"""Projects and targets, including the verification state machine."""

from site_sentinel.targets.service import (
    TargetNotFoundError,
    TargetNotVerifiedError,
    TargetService,
    VerificationFailedError,
)

__all__ = [
    "TargetNotFoundError",
    "TargetNotVerifiedError",
    "TargetService",
    "VerificationFailedError",
]
