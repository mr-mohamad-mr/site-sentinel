"""Domain ownership verification (DNS TXT record or a well-known file)."""

from site_sentinel.verification.service import (
    DNS_RECORD_PREFIX,
    TXT_VALUE_PREFIX,
    OwnershipVerifier,
    VerificationResult,
    dns_record_name,
    dns_txt_value,
    generate_token,
    is_local_dev_host,
    well_known_path,
)

__all__ = [
    "DNS_RECORD_PREFIX",
    "TXT_VALUE_PREFIX",
    "OwnershipVerifier",
    "VerificationResult",
    "dns_record_name",
    "dns_txt_value",
    "generate_token",
    "is_local_dev_host",
    "well_known_path",
]
