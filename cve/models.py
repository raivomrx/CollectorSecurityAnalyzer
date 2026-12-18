"""CVE Intelligence Engine data models."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any

from software.models import SoftwareProduct


class CpeMatchStatus(str, Enum):
    """Status of a CPE match candidate."""

    EXACT = "EXACT"
    ALIAS = "ALIAS"
    FUZZY = "FUZZY"
    AMBIGUOUS = "AMBIGUOUS"
    NOT_FOUND = "NOT_FOUND"


class ApplicabilityStatus(str, Enum):
    """Version-aware applicability assessment status."""

    AFFECTED = "AFFECTED"
    NOT_AFFECTED = "NOT_AFFECTED"
    POSSIBLY_AFFECTED = "POSSIBLY_AFFECTED"
    NOT_EVALUATED = "NOT_EVALUATED"


class CveDataQuality(str, Enum):
    """NVD CVE data quality level."""

    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    UNENRICHED = "UNENRICHED"
    UNKNOWN = "UNKNOWN"


class CveTerminalReason(str, Enum):
    """Stable reason codes for product-level CVE pipeline outcomes."""
    PRODUCT_DEADLINE_EXCEEDED = "PRODUCT_DEADLINE_EXCEEDED"
    ANALYSIS_CANCELLED = "ANALYSIS_CANCELLED"

    UNSUPPORTED_COMPONENT = "UNSUPPORTED_COMPONENT"
    CUSTOM_OR_INTERNAL_SOFTWARE = "CUSTOM_OR_INTERNAL_SOFTWARE"
    NO_AUTHORITATIVE_MAPPING = "NO_AUTHORITATIVE_MAPPING"
    AMBIGUOUS_IDENTITY = "AMBIGUOUS_IDENTITY"
    VERSION_UNAVAILABLE = "VERSION_UNAVAILABLE"
    VERSION_NOT_COMPARABLE = "VERSION_NOT_COMPARABLE"
    VERSION_INCOMPARABLE = "VERSION_INCOMPARABLE"
    VERSION_SCHEME_UNSUPPORTED = "VERSION_SCHEME_UNSUPPORTED"
    VERSION_SOURCE_CONFLICT = "VERSION_SOURCE_CONFLICT"
    MISSING_AUTHORITATIVE_PRODUCT_MAPPING = "MISSING_AUTHORITATIVE_PRODUCT_MAPPING"
    PLATFORM_UNKNOWN = "PLATFORM_UNKNOWN"
    PLATFORM_MISMATCH_CONFIRMED = "PLATFORM_MISMATCH_CONFIRMED"
    ARCH_UNKNOWN = "ARCH_UNKNOWN"
    ARCH_MISMATCH_CONFIRMED = "ARCH_MISMATCH_CONFIRMED"
    NO_CVE_ROWS = "NO_CVE_ROWS"
    EDITION_UNKNOWN = "EDITION_UNKNOWN"
    CPE_VERSION_NA = "CPE_VERSION_NA"
    APPLICABILITY_INCOMPLETE = "APPLICABILITY_INCOMPLETE"
    PROVIDER_ERROR = "PROVIDER_ERROR"
    PROVIDER_RATE_LIMIT = "PROVIDER_RATE_LIMIT"
    PROVIDER_STALE = "PROVIDER_STALE"
    EVALUATION_COMPLETED = "EVALUATION_COMPLETED"


@dataclass(slots=True)
class CpeCandidate:
    """Represent a resolved CPE candidate for software."""

    cpe_name: str
    title: str
    vendor: str
    product: str
    version: str | None
    deprecated: bool
    confidence: int
    match_status: CpeMatchStatus
    source: str


@dataclass(slots=True)
class CveRecord:
    """Represent a normalized NVD CVE record."""

    cve_id: str
    description: str
    published: datetime | None
    last_modified: datetime | None
    cvss_version: str | None
    cvss_score: float | None
    severity: str
    vector: str | None
    cwes: list[str]
    references: list[str]
    configurations: list[dict[str, Any]]
    source_identifier: str | None
    vuln_status: str | None
    data_quality: CveDataQuality
    vendor_advisory_urls: list[str] = field(default_factory=list)
    affected: list[dict[str, Any]] = field(default_factory=list)


@dataclass(slots=True)
class CveAssessment:
    """Represent one CVE applicability assessment for software."""

    software: SoftwareProduct
    cpe: CpeCandidate | None
    cve: CveRecord
    applicability: ApplicabilityStatus
    reason: str
    confidence: int
    matched_criteria: list[str] = field(default_factory=list)
    reason_code: str | None = None
    operating_system: str | None = None
    discovery_evidence: list[dict[str, Any]] = field(default_factory=list)
    version_constraints: tuple[dict[str, Any], ...] = ()


@dataclass(slots=True)
class CveScanError:
    """Represent a non-fatal CVE scan error."""

    product_key: str | None
    stage: str
    message: str
    retryable: bool


@dataclass(slots=True)
class CveProductEvaluation:
    """Describe each auditable stage of one software CVE evaluation."""

    product_key: str
    display_name: str
    version: str
    normalization_status: str
    normalization_confidence: int
    eligibility_status: str
    provider: str = "NVD"
    product_mapping_status: str = "NOT_RUN"
    mapping_source: str | None = None
    cpe_candidate_count: int = 0
    cpe: str | None = None
    provider_query_status: str = "NOT_RUN"
    provider_reason: str | None = None
    version_evaluation_status: str = "NOT_RUN"
    cve_result_status: str = "NOT_EVALUATED"
    records_received: int = 0
    confirmed_cves: int = 0
    possible_cves: int = 0
    not_affected_cves: int = 0
    terminal_status: str = "PENDING"
    terminal_reason_code: str | None = None
    failure_stage: str | None = None
    failure_reason: str | None = None
    retryable: bool = False
    discovery_trace: dict[str, Any] = field(default_factory=dict)
    applicability_reason_counts: dict[str, int] = field(default_factory=dict)


@dataclass(slots=True)
class CveScanSummary:
    """Represent a CVE inventory scan summary."""

    scanned_products: int
    unique_products: int
    eligible_products: int
    evaluated_products: int
    coverage_percent: float
    coverage_complete: bool
    products_with_cpe: int
    products_without_cpe: int
    ambiguous_cpe_matches: int
    confirmed_vulnerabilities: int
    possible_vulnerabilities: int
    not_evaluated: int
    api_errors: int
    assessments: list[CveAssessment]
    errors: list[CveScanError]
    scan_complete: bool
    product_evaluations: list[CveProductEvaluation] = field(
        default_factory=list
    )
    telemetry: dict[str, Any] = field(default_factory=dict)
