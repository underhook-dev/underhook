"""Underhook: Rust-backed bot defense, rate limiting, and concurrency admission control."""

from ._engine import (
    AdmissionPool,
    BucketKeySpec,
    ClientKind,
    Conclusion,
    Decision,
    Mode,
    Preset,
    SitemapProtectionConfig,
    SitemapProtectionMode,
    TrafficCategory,
    Underhook,
    hash_bucket_key,
)
from ._version import PROTOCOL_VERSION, SDK_NAME, SDK_VERSION
from .asgi import UnderhookMiddleware
from .cloud import (
    CloudEventBatcher,
    TelemetryFlushResult,
    UnderhookCloudClient,
    UnderhookCloudConfig,
)
from .fastapi import (
    UnderhookHTTPException,
    get_underhook_decision,
    get_underhook_ref_id,
    underhook_dependency,
)
from .valkey import BucketOutcome, BucketSpec, DualBucketSpec, ValkeyDualBucketStore

__version__ = SDK_VERSION

__all__ = [
    "PROTOCOL_VERSION",
    "SDK_NAME",
    "SDK_VERSION",
    "AdmissionPool",
    "BucketKeySpec",
    "BucketOutcome",
    "BucketSpec",
    "ClientKind",
    "CloudEventBatcher",
    "Conclusion",
    "Decision",
    "DualBucketSpec",
    "Mode",
    "Preset",
    "SitemapProtectionConfig",
    "SitemapProtectionMode",
    "TelemetryFlushResult",
    "TrafficCategory",
    "Underhook",
    "UnderhookCloudClient",
    "UnderhookCloudConfig",
    "UnderhookHTTPException",
    "UnderhookMiddleware",
    "ValkeyDualBucketStore",
    "__version__",
    "get_underhook_decision",
    "get_underhook_ref_id",
    "hash_bucket_key",
    "underhook_dependency",
]
