"""Application settings and configuration using Pydantic Settings."""

from functools import lru_cache
import ipaddress
import re
from typing import Dict, List, Literal, Optional, Union
from urllib.parse import urlparse
from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


_DEVELOPMENT_ONLY_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "testserver"})
_PROVIDER_API_HOSTS = {
    "GEMINI_BASE_URL": "generativelanguage.googleapis.com",
    "GROQ_BASE_URL": "api.groq.com",
    "NVIDIA_BASE_URL": "integrate.api.nvidia.com",
    "HUGGINGFACE_BASE_URL": "router.huggingface.co",
    "CLOUDFLARE_BASE_URL": "api.cloudflare.com",
    "MISTRAL_BASE_URL": "api.mistral.ai",
    "COHERE_BASE_URL": "api.cohere.com",
    "OPENROUTER_BASE_URL": "openrouter.ai",
}
_KNOWN_PUBLIC_SUFFIXES = frozenset({
    "com", "org", "net", "edu", "gov", "mil", "int", "io", "dev", "app",
    "uk", "co.uk", "org.uk", "ac.uk", "gov.uk", "au", "com.au", "net.au",
    "org.au", "edu.au", "nz", "co.nz", "org.nz", "jp", "co.jp", "br",
    "com.br", "in", "co.in", "org.in", "ca", "de", "fr", "ch", "nl",
})


def _normalized_host(value: str) -> str:
    try:
        return (urlparse(f"//{value.strip()}").hostname or value).rstrip(".").casefold()
    except ValueError:
        return value.casefold()


def validate_production_cors_origin(origin: str) -> str:
    """Validate a production CORS origin and return its normalized hostname.

    Error messages intentionally omit the supplied URL: malformed origins may
    contain credentials, which must not be copied into startup diagnostics.
    """
    invalid_origin = "Invalid production CORS origin."
    if not isinstance(origin, str) or origin != origin.strip() or any(
        character.isspace() or ord(character) < 0x20 or ord(character) == 0x7F
        for character in origin
    ):
        raise ValueError(invalid_origin)
    try:
        parsed = urlparse(origin)
        hostname = parsed.hostname
        port = parsed.port
    except (TypeError, ValueError):
        raise ValueError(invalid_origin) from None

    authority = parsed.netloc.rsplit("@", 1)[-1]
    if (
        parsed.scheme.casefold() not in {"http", "https"}
        or not parsed.netloc
        or hostname is None
        or parsed.username is not None
        or parsed.password is not None
        or "*" in hostname
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or "?" in origin
        or "#" in origin
        or authority.endswith(":")
        or (port is not None and not 1 <= port <= 65_535)
    ):
        raise ValueError(invalid_origin)

    normalized_host = _normalized_host(hostname)
    if parsed.scheme.casefold() != "https" and normalized_host not in _DEVELOPMENT_ONLY_HOSTS:
        raise ValueError(invalid_origin)
    return normalized_host


def _validate_cookie_domain(value: str | None, *, field_name: str, production: bool) -> None:
    if value is None or not value:
        return
    if value != value.strip() or any(character in value for character in "/:@?#*\\"):
        raise ValueError(f"{field_name} must be a DNS cookie domain, not a URL or path.")
    host = value[1:] if value.startswith(".") else value
    if host.endswith(".") or host.startswith("."):
        raise ValueError(f"{field_name} must not contain empty DNS labels.")
    host = host.casefold()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError(f"{field_name} must not be an IP address.")
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"{field_name} is not a valid DNS domain.") from exc
    labels = ascii_host.split(".")
    if (
        len(labels) < 2
        or len(ascii_host) > 253
        or any(
            not label
            or len(label) > 63
            or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
            for label in labels
        )
    ):
        raise ValueError(f"{field_name} must be a valid multi-label DNS domain.")
    if production and (host in _DEVELOPMENT_ONLY_HOSTS or ascii_host in _KNOWN_PUBLIC_SUFFIXES):
        raise ValueError(f"{field_name} must be a registrable production domain, not a public suffix.")


class Settings(BaseSettings):
    """Application settings class supporting .env loading and environment overrides."""

    PROJECT_NAME: str = "RepoLens"
    VERSION: str = "1.0.1"
    API_V1_STR: str = "/api/v1"
    ENVIRONMENT: str = "development"

    # Database connection string (defaults to SQLite, portable to PostgreSQL)
    DATABASE_URL: str = "sqlite:///./repolens.db"
    DATABASE_POOL_SIZE: int = Field(default=10, ge=1, le=100)
    DATABASE_MAX_OVERFLOW: int = Field(default=20, ge=0, le=200)
    DATABASE_POOL_TIMEOUT_SECONDS: float = Field(default=5.0, gt=0, le=60)
    DATABASE_STATEMENT_TIMEOUT_MS: int = Field(default=15_000, ge=100, le=300_000)
    DATABASE_LOCK_TIMEOUT_MS: int = Field(default=2_000, ge=100, le=60_000)

    # Server configuration
    BACKEND_HOST: str = "0.0.0.0"
    BACKEND_PORT: int = 8000

    # CORS Configuration
    CORS_ORIGINS: Union[List[str], str] = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]

    # LLM Provider API Keys
    GEMINI_API_KEY: str = ""
    GROQ_API_KEY: str = ""
    NVIDIA_API_KEY: str = ""
    HUGGINGFACE_API_KEY: str = ""
    CLOUDFLARE_API_TOKEN: str = ""
    CLOUDFLARE_ACCOUNT_ID: str = ""
    MISTRAL_API_KEY: str = ""
    COHERE_API_KEY: str = ""
    OPENROUTER_API_KEY: str = ""

    # LLM Provider Base URLs
    GEMINI_BASE_URL: str = "https://generativelanguage.googleapis.com/v1beta"
    GROQ_BASE_URL: str = "https://api.groq.com/openai/v1"
    NVIDIA_BASE_URL: str = "https://integrate.api.nvidia.com/v1"
    HUGGINGFACE_BASE_URL: str = "https://router.huggingface.co/v1"
    CLOUDFLARE_BASE_URL: str = "https://api.cloudflare.com/client/v4"
    MISTRAL_BASE_URL: str = "https://api.mistral.ai/v1"
    COHERE_BASE_URL: str = "https://api.cohere.com/v1"
    OPENROUTER_BASE_URL: str = "https://openrouter.ai/api/v1"

    # Optional operator-managed, loopback-only local generation
    # Optional server-owned read-only adaptive registry mount. Empty disables it.
    ADAPTIVE_REGISTRY_DIRECTORY: str = ""
    # Separately managed read-only authority checkpoints; required for new
    # adaptive evaluation in production when the registry is enabled.
    ADAPTIVE_CHECKPOINT_DIRECTORY: str = ""
    # Observation-only profile while a signed disabled version is current.
    ADAPTIVE_COLLECTION_VOCABULARY: str = ""
    # Requires an independently provisioned checkpoint and signed portfolio.
    ADAPTIVE_MULTILINGUAL_PORTFOLIO_ENABLED: bool = False
    ADAPTIVE_SEMANTIC_CACHE_ENABLED: bool = False
    AI_EXECUTION_MODE: Literal["HYBRID", "LOCAL_ONLY", "DETERMINISTIC"] = "DETERMINISTIC"
    LOCAL_LLM_ENABLED: bool = False
    OLLAMA_BASE_URL: str = "http://127.0.0.1:11434"
    OLLAMA_MODEL: str = "qwen2.5:3b"
    OLLAMA_TIMEOUT: float = 10.0
    OLLAMA_FAILURE_COOLDOWN_SECONDS: float = 30.0
    OLLAMA_CONTEXT_WINDOW_TOKENS: int = 8192
    OLLAMA_MAX_OUTPUT_TOKENS: int = 2048

    # Canonical Policy Model IDs
    MODEL_ARCHITECTURE: str = "gemini-3.8-flash"
    MODEL_INTEGRATION_CODE: str = "Qwen/Qwen3-Coder-Next"
    MODEL_BUG_REASONING: str = "poolside/laguna-xs-2.1"
    MODEL_SECURITY_REASONING: str = "openai/gpt-oss-120b"
    MODEL_LIGHTWEIGHT_CLASSIFICATION: str = "openai/gpt-oss-20b"
    MODEL_VERIFICATION: str = "nvidia/nemotron-3-ultra-550b-a55b"

    # Task-Aware Multi-Provider Model Defaults
    CLOUDFLARE_DEFAULT_MODEL: str = "@cf/meta/llama-3.1-8b-instruct"
    MISTRAL_DEFAULT_MODEL: str = "mistral-small-latest"
    COHERE_EMBEDDING_MODEL: str = "embed-english-v3.0"
    COHERE_RERANK_MODEL: str = "rerank-v3.5"
    OPENROUTER_DEFAULT_MODEL: str = "meta-llama/llama-3.2-3b-instruct:free"

    # Routing & Reranking Optimization Thresholds
    ROUTER_RERANK_MIN_CANDIDATES: int = 3
    ROUTER_COMPLEXITY_CONTEXT_THRESHOLD: int = 2000

    # LLM Gateway Execution Settings
    LLM_DEFAULT_TIMEOUT: float = 30.0
    LLM_MAX_RETRIES: int = 2

    # Optional vendor-neutral distributed tracing. Disabled by default and
    # content-free even when enabled. OTLP headers are exporter-only secrets.
    OTEL_ENABLED: bool = False
    OTEL_METRICS_ENABLED: bool = False
    OTEL_SERVICE_NAME: str = Field(default="repolens", min_length=1, max_length=128)
    OTEL_SAMPLE_RATIO: float = Field(default=1.0, ge=0.0, le=1.0)
    OTEL_EXPORTER_OTLP_ENDPOINT: str = ""
    OTEL_EXPORTER_OTLP_METRICS_ENDPOINT: str = ""
    OTEL_EXPORTER_OTLP_HEADERS: str = ""

    # SQL-authoritative SLO evaluation. Objectives are intentionally empty by
    # default: deployments must set explicit targets before ENFORCED mode.
    AGENT_SLO_MODE: Literal["OBSERVE", "ENFORCED"] = "OBSERVE"
    AGENT_SLO_OBJECTIVES: Dict[str, float] = Field(default_factory=dict)
    AGENT_SLO_MIN_SAMPLES: int = Field(default=20, ge=1, le=100_000)
    AGENT_SLO_BURN_RATE_THRESHOLD: Optional[float] = Field(default=None, gt=0, le=10_000)

    # Shared workflow cloud-use governor.  Local Ollama, cache hits, and
    # deterministic work never consume these limits.
    AI_ECONOMY_MODE: Literal["auto", "strict", "quality"] = "auto"
    AI_ECONOMY_STRICT_MAX_CLOUD_CALLS: int = 3
    AI_ECONOMY_STRICT_MAX_CLOUD_TOKENS: int = 12_000
    AI_ECONOMY_AUTO_MAX_CLOUD_CALLS: int = 8
    AI_ECONOMY_AUTO_MAX_CLOUD_TOKENS: int = 40_000
    AI_ECONOMY_QUALITY_MAX_CLOUD_CALLS: int = 16
    AI_ECONOMY_QUALITY_MAX_CLOUD_TOKENS: int = 100_000

    # Deterministic DeepResolve causal investigation & source proof replay enabled by default.
    # Production remains fail-closed on deterministic execution + verified Linux host isolation.
    DEEPRESOLVE_PREVIEW_ENABLED: bool = True
    AGENT_INVESTIGATOR_ENABLED: bool = False
    AGENT_INVESTIGATOR_MAX_TARGETS: int = Field(default=4, ge=1, le=4)
    AGENT_INVESTIGATOR_MAX_STEPS: int = Field(default=6, ge=1, le=6)
    AGENT_INVESTIGATOR_MAX_TOOL_CALLS: int = Field(default=5, ge=1, le=5)
    AGENT_INVESTIGATOR_CONTEXT_TOKENS: int = Field(default=5_000, ge=1_500, le=12_000)
    AGENT_INVESTIGATOR_RECENT_OBSERVATIONS: int = Field(default=2, ge=1, le=2)
    AGENT_INVESTIGATOR_MODEL_TIMEOUT_SECONDS: float = Field(default=30.0, ge=1.0, le=60.0)
    AGENT_INVESTIGATOR_TOOL_TIMEOUT_SECONDS: float = Field(default=10.0, ge=1.0, le=30.0)

    # Repository Ingestion Limits
    CLONE_TIMEOUT_SECONDS: int = 120
    MAX_GIT_OBJECT_BYTES: int = Field(default=536_870_912, ge=1_048_576, le=536_870_912)
    # Acquisition limits are independent of bounded source readers.
    MAX_ACQUIRED_BLOB_BYTES: int = Field(default=104_857_600, ge=1, le=104_857_600)
    MAX_ACQUIRED_REPOSITORY_BYTES: int = Field(default=1_073_741_824, ge=1, le=1_073_741_824)
    MAX_REPO_FILES: int = 5000
    MAX_FILE_SIZE_BYTES: int = 1_048_576  # 1 MB
    MAX_TOTAL_SOURCE_BYTES: int = 52_428_800  # 50 MB global source budget
    MAX_JSON_REQUEST_BYTES: int = Field(default=1_048_576, ge=1024, le=5_242_880)
    # Repository indexing and evidence-verified reasoning share this hard wall-clock
    # budget. Five minutes was insufficient for ordinary mid-sized repositories and
    # caused valid scans to be cancelled after indexing had already succeeded.
    MAX_SCAN_DURATION_SECONDS: int = 900
    INDEX_MAX_DATABASE_BYTES: int = Field(default=2_147_483_648, ge=16_777_216)
    INDEX_RETENTION_SECONDS: int = Field(default=604_800, ge=86_400)
    INDEX_GC_ROWS: int = Field(default=256, ge=1, le=1024)
    ALLOWED_EXTENSIONS: str = ".py,.js,.ts,.tsx,.jsx,.json,.yaml,.yml,.toml,.md,.txt,.cfg,.ini,.html,.css,.sql,.sh,.dockerfile,.env.example"

    # Deterministic Scanner Settings
    SEMGREP_PATH: str = "semgrep"
    SEMGREP_CONFIG_PATH: str = ""
    TRIVY_PATH: str = "trivy"
    OSV_SCANNER_PATH: str = "osv-scanner"
    # Explicit operator-owned local caches; no implicit database refresh in offline qualification.
    SCANNER_OFFLINE: bool = False
    TRIVY_CACHE_DIR: str = ""
    OSV_OFFLINE_CACHE_DIR: str = ""
    INDEPENDENT_ADVISORY_CATALOG_PATH: str = ""
    INDEPENDENT_ADVISORY_CATALOG_SHA256: str = ""
    SCANNER_TIMEOUT_SECONDS: int = 60
    # Only the authenticated, user-initiated narrative path may invoke an LLM.
    # Deterministic ChainBrain risk detection is always model-independent.
    CHAINBRAIN_AI_EXPLANATIONS_ENABLED: bool = False
    MAX_DAILY_CHAINBRAIN_AI_EXPLANATIONS_PER_USER: int = Field(default=10, ge=1, le=100)
    SEMGREP_ENABLED: bool = True
    TRIVY_ENABLED: bool = True
    OSV_SCANNER_ENABLED: bool = True

    # Embedding Model Settings
    EMBEDDING_MODEL_PRIMARY: str = "nvidia/nv-embedcode-7b-v1"
    EMBEDDING_MODEL_FALLBACK: str = "Qwen/Qwen3-Embedding-0.6B"
    EMBEDDING_DIMENSIONS_PRIMARY: int = 4096
    EMBEDDING_DIMENSIONS_FALLBACK: int = 1024

    # Local Embedding Settings (Sentence Transformers)
    LOCAL_EMBEDDING_ENABLED: bool = False
    LOCAL_EMBEDDING_MODEL: str = "sentence-transformers/all-MiniLM-L6-v2"
    LOCAL_EMBEDDING_DEVICE: str = "cpu"
    LOCAL_EMBEDDING_ALLOW_DOWNLOAD: bool = False

    # LangGraph Checkpoint Settings
    CHECKPOINT_DB_FILE: str = "checkpoints.db"
    CHECKPOINT_BACKEND: Literal["AUTO", "SQLITE", "POSTGRES", "MEMORY_TEST_ONLY"] = "AUTO"
    CHECKPOINT_DATABASE_URL: str = Field(default="", max_length=2048)

    # Redis Runtime Infrastructure (Phase 1)
    REDIS_URL: Optional[str] = None
    REDIS_MAX_CONNECTIONS: int = 10
    REDIS_TIMEOUT_SECONDS: float = 2.0
    REDIS_DEFAULT_CACHE_TTL_SECONDS: int = 3600
    REDIS_ENABLED: bool = True

    # Agent2Agent (A2A) Interoperability Protocol
    A2A_ENABLED: bool = True
    A2A_PUBLIC_BASE_URL: str = Field(default="", max_length=512)
    A2A_V03_COMPAT_ENABLED: bool = True
    A2A_TASK_WAIT_TIMEOUT_SECONDS: int = Field(default=300, ge=5, le=1800)
    A2A_CLIENT_TIMEOUT_SECONDS: float = Field(default=30.0, ge=1.0, le=300.0)
    A2A_MAX_REMOTE_PAYLOAD_BYTES: int = Field(default=1_048_576, ge=4096, le=10_485_760)
    A2A_ALLOW_LOOPBACK_PEERS: bool = False

    # Evidence-scoped AI response reuse and bounded in-process coalescing
    AI_EXACT_CACHE_TTL_SECONDS: int = 1800
    AI_SEMANTIC_CACHE_ENABLED: bool = True
    AI_SEMANTIC_CACHE_TTL_SECONDS: int = 900
    AI_SEMANTIC_CACHE_SIMILARITY_THRESHOLD: float = 0.985
    AI_SEMANTIC_CACHE_MAX_ENTRIES: int = 32
    AI_SINGLEFLIGHT_MAX_ENTRIES: int = 256

    # PostgreSQL pgvector Settings
    ENABLE_PGVECTOR: bool = False

    # Safe GitHub Delivery Settings (Phase 5)
    GITHUB_TOKEN: str = ""
    GITHUB_DELIVERY_ENABLED: bool = False

    # Safe GitHub PR Review Publication Settings (Phase 7)
    GITHUB_PR_REVIEW_WRITE_ENABLED: bool = False
    # Exact GitHub login whose COMMENT review may be adopted after an uncertain
    # write. Without this operator-pinned identity reconciliation stays pending.
    GITHUB_REVIEW_PUBLISHER_LOGIN: str = Field(default="", max_length=46)
    MAX_REVIEW_INLINE_COMMENTS: int = 20
    MAX_REVIEW_BODY_CHARS: int = 50_000

    # Optional GitHub App control plane. Disabled by default; no PAT fallback is
    # permitted for app-originated work.
    GITHUB_APP_ENABLED: bool = False
    GITHUB_APP_ID: str = ""
    GITHUB_APP_CLIENT_ID: str = ""
    GITHUB_APP_CLIENT_SECRET: str = ""
    GITHUB_APP_PRIVATE_KEY_PEM: str = ""
    GITHUB_APP_WEBHOOK_SECRET: str = ""
    GITHUB_APP_STATE_ENCRYPTION_KEY: str = ""
    GITHUB_APP_CALLBACK_URL: str = ""
    GITHUB_APP_MAX_WEBHOOK_BYTES: int = Field(default=1_048_576, ge=1024, le=5_242_880)
    GITHUB_APP_TOKEN_TIMEOUT_SECONDS: float = Field(default=10.0, gt=0, le=30)

    # Authentication & Session Settings (Phase 8)
    AUTH_SESSION_TTL_SECONDS: int = 86400  # 24 hours
    AUTH_MAX_FAILED_LOGIN_ATTEMPTS: int = 5
    AUTH_LOCKOUT_SECONDS: int = 900  # 15 minutes
    AUTH_COOKIE_NAME: str = "repolens_session"
    AUTH_COOKIE_SECURE: bool = False
    AUTH_COOKIE_SAMESITE: Literal["lax", "strict", "none"] = "lax"
    AUTH_COOKIE_DOMAIN: Optional[str] = None

    # CSRF Protection Settings (Phase 8)
    CSRF_COOKIE_NAME: str = "repolens_csrf"
    CSRF_COOKIE_DOMAIN: Optional[str] = None
    CSRF_HEADER_NAME: str = "X-CSRF-Token"

    # Daily Quota Limits Per User (Phase 8)
    MAX_DAILY_SCANS_PER_USER: int = 20
    MAX_DAILY_CHANGE_ANALYSES_PER_USER: int = 50
    MAX_DAILY_PATCH_GENERATIONS_PER_USER: int = 50

    # Immutable PDF report artifacts and bounded local report execution
    REPORT_ARTIFACT_DIR: str = "./artifacts/reports"
    REPORT_MAX_FINDINGS: int = 500
    REPORT_MAX_DETAILED_FINDINGS: int = 50
    REPORT_MAX_EVIDENCE_REFERENCES: int = 1000
    REPORT_MAX_EVIDENCE_PER_FINDING: int = 5
    REPORT_MAX_EXCERPT_CHARS: int = 4096
    REPORT_MAX_EXCERPT_LINES: int = 40
    REPORT_MAX_PDF_PAGES: int = 250
    REPORT_MAX_PDF_BYTES: int = 26_214_400  # 25 MiB
    REPORT_MAX_CONCURRENT_JOBS: int = 2
    REPORT_MAX_ATTEMPTS: int = 3
    REPORT_LEASE_SECONDS: int = 300
    REPORT_RECOVERY_INTERVAL_SECONDS: int = 30

    # Shared execution authority and resource governance
    # Local process separation is opt-in; production retains its qualified broker.
    EXECUTION_ROLE: Literal["embedded", "api", "worker"] = "embedded"
    # Two-way passive stage concurrency (workflow_security is filesystem-only; chainbrain owns index session).
    ANALYSIS_PARALLEL_PASSIVE_CHECKS: bool = True
    EXECUTION_LEASE_SECONDS: int = 300
    EXECUTION_RECOVERY_INTERVAL_SECONDS: int = 30
    EXECUTION_MAX_ATTEMPTS: int = 3
    MAX_CONCURRENT_SCANS: int = 2
    MAX_AI_CONCURRENCY: int = 4
    MAX_LARGE_REPOSITORY_JOBS: int = 1
    MAX_ACTIVE_JOBS_PER_USER: int = 3
    MAX_OUTBOX_ATTEMPTS: int = 10

    # Trusted Linux peer-authenticated worker admission broker (fails closed unless live)
    WORKER_ADMISSION_SOCKET_PATH: str = Field(default="", max_length=100)
    WORKER_ADMISSION_BROKER_UID: Optional[int] = Field(default=None, gt=0, lt=2**32 - 1)
    WORKER_EXECUTION_EXCHANGE: str = Field(default="", max_length=240)
    WORKER_EXECUTION_AUTHORITY_KEY: str = Field(default="", max_length=64)

    # Canonical artifact authority and lifecycle defaults
    ARTIFACT_STORAGE_BACKEND: Literal["local", "blob"] = "local"
    ARTIFACT_DEPLOYMENT_MODE: Literal["single_persistent_local", "shared"] | None = None
    ARTIFACT_ROOT_DIR: str = "./artifacts/canonical"
    ARTIFACT_BLOB_NAMESPACE: str = "repolens"
    ARTIFACT_BLOB_CONTAINER: str = ""
    ARTIFACT_RETENTION_DEFAULT_DAYS: int = 90
    ARTIFACT_GC_BATCH_SIZE: int = 100
    ARTIFACT_PUBLICATION_INTENT_GRACE_SECONDS: int = Field(default=900, ge=60, le=86_400)
    ARTIFACT_RECONCILIATION_INTERVAL_SECONDS: int = 60

    # API compatibility and idempotency contract
    API_CURRENT_VERSION: str = "1"
    API_MINIMUM_SUPPORTED_VERSION: str = "1"
    API_DEPRECATION_WINDOW_DAYS: int = 180
    IDEMPOTENCY_KEY_MAX_LENGTH: int = 128

    # Production Hardening & Network Controls (Phase 8)
    TRUSTED_HOSTS: Union[List[str], str] = ["localhost", "127.0.0.1", "testserver"]
    ENABLE_API_DOCS: Optional[bool] = None

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def assemble_cors_origins(cls, v: Union[str, List[str]]) -> List[str]:
        """Parse comma-separated string into a list of origins if provided as string."""
        if isinstance(v, str):
            return [i.strip() for i in v.split(",") if i.strip()]
        elif isinstance(v, list):
            return v
        return []

    @field_validator("TRUSTED_HOSTS", mode="before")
    @classmethod
    def assemble_trusted_hosts(cls, v: Union[str, List[str]]) -> List[str]:
        """Parse comma-separated string into a list of trusted hosts if provided as string."""
        if isinstance(v, str):
            return [i.strip() for i in v.split(",") if i.strip()]
        elif isinstance(v, list):
            return v
        return ["localhost", "127.0.0.1", "testserver"]

    @field_validator("CHECKPOINT_BACKEND", mode="before")
    @classmethod
    def normalize_checkpoint_backend(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @field_validator("GITHUB_REVIEW_PUBLISHER_LOGIN")
    @classmethod
    def validate_github_review_publisher_login(cls, value: str) -> str:
        login = value.strip()
        if login and not re.fullmatch(
            r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?(?:\[bot\])?",
            login,
        ):
            raise ValueError("GITHUB_REVIEW_PUBLISHER_LOGIN must be a GitHub account login.")
        return login

    @model_validator(mode="after")
    def validate_production_and_cookie_invariants(self) -> "Settings":
        """Enforce strict fail-closed production security and cookie invariants."""
        if self.EXECUTION_ROLE != "embedded":
            if self.is_production:
                raise ValueError("Separate local execution roles are not qualified for production.")
            if self.is_sqlite and (":memory:" in self.DATABASE_URL or self.DATABASE_URL.rstrip("/") in {"sqlite:", "sqlite+pysqlite:"} or "mode=memory" in self.DATABASE_URL.lower()):
                raise ValueError("Separate execution roles require a persistent database.")
        if not 0.0 <= self.AI_SEMANTIC_CACHE_SIMILARITY_THRESHOLD <= 1.0:
            raise ValueError(
                "AI_SEMANTIC_CACHE_SIMILARITY_THRESHOLD must be between 0 and 1"
            )
        if min(
            self.AI_EXACT_CACHE_TTL_SECONDS,
            self.AI_SEMANTIC_CACHE_TTL_SECONDS,
            self.AI_SEMANTIC_CACHE_MAX_ENTRIES,
            self.AI_SINGLEFLIGHT_MAX_ENTRIES,
        ) < 1:
            raise ValueError("AI cache TTL, bucket, and single-flight limits must be positive")
        if min(
            self.OLLAMA_TIMEOUT,
            self.OLLAMA_CONTEXT_WINDOW_TOKENS,
            self.OLLAMA_MAX_OUTPUT_TOKENS,
        ) <= 0 or self.OLLAMA_FAILURE_COOLDOWN_SECONDS < 0:
            raise ValueError("Ollama timeouts and token limits must be positive")
        if min(
            self.AI_ECONOMY_STRICT_MAX_CLOUD_CALLS,
            self.AI_ECONOMY_STRICT_MAX_CLOUD_TOKENS,
            self.AI_ECONOMY_AUTO_MAX_CLOUD_CALLS,
            self.AI_ECONOMY_AUTO_MAX_CLOUD_TOKENS,
            self.AI_ECONOMY_QUALITY_MAX_CLOUD_CALLS,
            self.AI_ECONOMY_QUALITY_MAX_CLOUD_TOKENS,
        ) < 1:
            raise ValueError("AI economy cloud ceilings must be positive")
        allowed_sli_names = {
            "work_reliability",
            "github_automation_reliability",
            "provider_reliability",
        }
        if set(self.AGENT_SLO_OBJECTIVES) - allowed_sli_names:
            raise ValueError("AGENT_SLO_OBJECTIVES contains an unsupported SLI name")
        if any(
            not 0.0 <= objective < 1.0
            for objective in self.AGENT_SLO_OBJECTIVES.values()
        ):
            raise ValueError("SLO objectives must be between 0 and 1, excluding 1")
        if self.AGENT_SLO_MODE == "ENFORCED" and not self.AGENT_SLO_OBJECTIVES:
            raise ValueError("AGENT_SLO_MODE=ENFORCED requires explicit AGENT_SLO_OBJECTIVES")
        if self.ENABLE_API_DOCS is None:
            self.ENABLE_API_DOCS = not self.is_production

        if self.AUTH_COOKIE_SAMESITE not in ("lax", "strict", "none"):
            raise ValueError(f"AUTH_COOKIE_SAMESITE must be one of 'lax', 'strict', 'none', got '{self.AUTH_COOKIE_SAMESITE}'")

        if self.AUTH_COOKIE_SAMESITE == "none" and not self.AUTH_COOKIE_SECURE:
            raise ValueError("When AUTH_COOKIE_SAMESITE is 'none', AUTH_COOKIE_SECURE must be True.")

        if self.CSRF_COOKIE_NAME != "repolens_csrf":
            raise ValueError("CSRF_COOKIE_NAME is a fixed browser contract: repolens_csrf.")
        _validate_cookie_domain(
            self.AUTH_COOKIE_DOMAIN, field_name="AUTH_COOKIE_DOMAIN", production=self.is_production
        )
        _validate_cookie_domain(
            self.CSRF_COOKIE_DOMAIN, field_name="CSRF_COOKIE_DOMAIN", production=self.is_production
        )

        if self.GITHUB_APP_ENABLED:
            # GitHub redirects the browser from github.com back to this GET
            # callback, which requires the ambient authenticated RepoLens session.
            # SameSite=Strict omits it on cross-site top-level navigation.
            if self.AUTH_COOKIE_SAMESITE == "strict":
                raise ValueError(
                    "GitHub App OAuth callback requires AUTH_COOKIE_SAMESITE=lax or none, not strict."
                )
            required_app_values = (
                self.GITHUB_APP_ID,
                self.GITHUB_APP_CLIENT_ID,
                self.GITHUB_APP_CLIENT_SECRET,
                self.GITHUB_APP_PRIVATE_KEY_PEM,
                self.GITHUB_APP_WEBHOOK_SECRET,
                self.GITHUB_APP_STATE_ENCRYPTION_KEY,
                self.GITHUB_APP_CALLBACK_URL,
            )
            if any(not value.strip() for value in required_app_values):
                raise ValueError("GitHub App mode requires all GITHUB_APP_* credentials, callback, and state key.")
            if not self.GITHUB_APP_ID.isdigit() or not 1 <= int(self.GITHUB_APP_ID) <= 9_223_372_036_854_775_807:
                raise ValueError("GITHUB_APP_ID must be a positive decimal application ID.")
            if len(self.GITHUB_APP_WEBHOOK_SECRET) < 32:
                raise ValueError("GITHUB_APP_WEBHOOK_SECRET must contain at least 32 characters.")
            if len(self.GITHUB_APP_STATE_ENCRYPTION_KEY) != 64:
                raise ValueError("GITHUB_APP_STATE_ENCRYPTION_KEY must be 32 bytes encoded as 64 hex characters.")
            if not re.fullmatch(r"[0-9a-fA-F]{64}", self.GITHUB_APP_STATE_ENCRYPTION_KEY):
                raise ValueError("GITHUB_APP_STATE_ENCRYPTION_KEY must contain exactly 64 hexadecimal characters.")
            try:
                bytes.fromhex(self.GITHUB_APP_STATE_ENCRYPTION_KEY)
                from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
                from cryptography.hazmat.primitives.serialization import load_pem_private_key

                private_key = load_pem_private_key(
                    self.GITHUB_APP_PRIVATE_KEY_PEM.encode("utf-8"),
                    password=None,
                )
                if not isinstance(private_key, RSAPrivateKey) or private_key.key_size < 2048:
                    raise ValueError("GitHub App signing key must be an RSA private key of at least 2048 bits.")
            except ValueError:
                raise
            except Exception as exc:
                raise ValueError("GitHub App private key or state encryption key is invalid.") from exc
            callback = urlparse(self.GITHUB_APP_CALLBACK_URL)
            if callback.scheme != "https" and not (
                not self.is_production and callback.scheme == "http" and callback.hostname in {"localhost", "127.0.0.1"}
            ):
                raise ValueError("GITHUB_APP_CALLBACK_URL must use HTTPS (HTTP localhost is development-only).")
            expected_callback_path = f"{self.API_V1_STR.rstrip('/')}/github-app/connect/callback"
            if (
                not callback.hostname
                or callback.path != expected_callback_path
                or callback.query
                or callback.fragment
                or callback.username
                or callback.password
            ):
                raise ValueError("GITHUB_APP_CALLBACK_URL must target the RepoLens GitHub App callback route.")
            try:
                callback.port
            except ValueError as exc:
                raise ValueError("GITHUB_APP_CALLBACK_URL contains an invalid port.") from exc

        if self.is_production:
            if self.AI_EXECUTION_MODE != "DETERMINISTIC" or self.LOCAL_LLM_ENABLED or self.LOCAL_EMBEDDING_ENABLED:
                raise ValueError("Production requires deterministic execution with local inference disabled.")
            # Provider adapters send credentials in request headers. Production
            # endpoints are pinned to the canonical provider hosts so a typo or
            # accidental private/custom URL cannot redirect those credentials.
            for setting_name, expected_host in _PROVIDER_API_HOSTS.items():
                value = getattr(self, setting_name)
                try:
                    parsed_provider_url = urlparse(value)
                    provider_host = (parsed_provider_url.hostname or "").rstrip(".").casefold()
                    provider_port = parsed_provider_url.port
                except (TypeError, ValueError):
                    raise ValueError(f"{setting_name} must use its canonical HTTPS provider endpoint.") from None
                if (
                    parsed_provider_url.scheme.casefold() != "https"
                    or provider_host != expected_host
                    or provider_port not in (None, 443)
                    or parsed_provider_url.username is not None
                    or parsed_provider_url.password is not None
                    or parsed_provider_url.query
                    or parsed_provider_url.fragment
                ):
                    raise ValueError(f"{setting_name} must use its canonical HTTPS provider endpoint.")

            if not self.AUTH_COOKIE_SECURE:
                raise ValueError("CRITICAL CONFIGURATION ERROR: In production environment, AUTH_COOKIE_SECURE must be True.")

            # CORS validation in production
            cors = self.CORS_ORIGINS if isinstance(self.CORS_ORIGINS, list) else [self.CORS_ORIGINS]
            if not cors:
                raise ValueError("CRITICAL CONFIGURATION ERROR: In production environment, CORS_ORIGINS must not be empty.")
            if "*" in cors:
                raise ValueError("CRITICAL CONFIGURATION ERROR: Wildcard CORS origin ('*') is prohibited in production.")
            cors_hosts: set[str] = set()
            for origin in cors:
                cors_hosts.add(validate_production_cors_origin(origin))
            if cors_hosts and cors_hosts.issubset(_DEVELOPMENT_ONLY_HOSTS):
                raise ValueError(
                    "CRITICAL CONFIGURATION ERROR: Production CORS_ORIGINS cannot contain only development hosts."
                )

            # Trusted hosts validation in production
            hosts = self.TRUSTED_HOSTS if isinstance(self.TRUSTED_HOSTS, list) else [self.TRUSTED_HOSTS]
            if not hosts:
                raise ValueError("CRITICAL CONFIGURATION ERROR: In production environment, TRUSTED_HOSTS must not be empty.")
            if any("*" in host for host in hosts):
                raise ValueError("CRITICAL CONFIGURATION ERROR: Wildcard Trusted Hosts ('*') is prohibited in production.")
            normalized_hosts = {_normalized_host(host) for host in hosts}
            if normalized_hosts and normalized_hosts.issubset(_DEVELOPMENT_ONLY_HOSTS):
                raise ValueError(
                    "CRITICAL CONFIGURATION ERROR: Production TRUSTED_HOSTS cannot contain only development hosts."
                )

            database_scheme = urlparse(self.DATABASE_URL).scheme.casefold()
            database_backend, separator, database_driver = database_scheme.partition("+")
            if database_backend not in {"postgres", "postgresql"} or (
                separator and database_driver != "psycopg"
            ):
                raise ValueError(
                    "Production DATABASE_URL must use PostgreSQL with the supported psycopg driver."
                )
            if self.CHECKPOINT_BACKEND in {"SQLITE", "MEMORY_TEST_ONLY"}:
                raise ValueError(
                    "Production LangGraph execution requires CHECKPOINT_BACKEND=AUTO or POSTGRES."
                )
            checkpoint_url = self.CHECKPOINT_DATABASE_URL or self.DATABASE_URL
            checkpoint_scheme = urlparse(checkpoint_url).scheme.casefold()
            if checkpoint_scheme.partition("+")[0] not in {"postgres", "postgresql"}:
                raise ValueError(
                    "Production checkpoint configuration must use PostgreSQL."
                )

            if self.ARTIFACT_DEPLOYMENT_MODE is None:
                raise ValueError(
                    "Production requires ARTIFACT_DEPLOYMENT_MODE=single_persistent_local or shared."
                )
            if (
                self.ARTIFACT_DEPLOYMENT_MODE == "single_persistent_local"
                and self.ARTIFACT_STORAGE_BACKEND != "local"
            ) or (
                self.ARTIFACT_DEPLOYMENT_MODE == "shared"
                and self.ARTIFACT_STORAGE_BACKEND != "blob"
            ):
                raise ValueError("Production artifact backend does not match ARTIFACT_DEPLOYMENT_MODE.")

            trusted_hosts = {
                _normalized_host(urlparse(f"//{host}").hostname or host)
                for host in (self.TRUSTED_HOSTS if isinstance(self.TRUSTED_HOSTS, list) else [self.TRUSTED_HOSTS])
            }
            def domain_covers(domain: str, hosts: set[str]) -> bool:
                normalized_domain = domain[1:] if domain.startswith(".") else domain
                normalized_domain = normalized_domain.casefold()
                return all(
                    host == normalized_domain or host.endswith("." + normalized_domain)
                    for host in hosts
                )

            if self.AUTH_COOKIE_DOMAIN and not domain_covers(self.AUTH_COOKIE_DOMAIN, trusted_hosts):
                raise ValueError("AUTH_COOKIE_DOMAIN must cover configured backend trusted hosts.")
            if self.CSRF_COOKIE_DOMAIN:
                cookie_hosts = trusted_hosts | cors_hosts
                if not domain_covers(self.CSRF_COOKIE_DOMAIN, cookie_hosts):
                    raise ValueError("CSRF_COOKIE_DOMAIN must cover configured frontend and backend hosts.")
            elif cors_hosts - trusted_hosts:
                raise ValueError(
                    "Cross-host production frontends require CSRF_COOKIE_DOMAIN covering frontend and backend hosts."
                )

            if self.A2A_PUBLIC_BASE_URL:
                a2a_origin = urlparse(self.A2A_PUBLIC_BASE_URL.strip())
                if (
                    a2a_origin.scheme != "https"
                    or not a2a_origin.netloc
                    or a2a_origin.username is not None
                    or a2a_origin.password is not None
                    or a2a_origin.query
                    or a2a_origin.fragment
                ):
                    raise ValueError("Production A2A_PUBLIC_BASE_URL must be an HTTPS origin without credentials.")

        return self

    @property
    def is_sqlite(self) -> bool:
        """Helper to determine if the configured database is SQLite."""
        return self.DATABASE_URL.startswith("sqlite")

    @property
    def is_production(self) -> bool:
        """Helper to determine if running in production mode."""
        return self.ENVIRONMENT.lower() == "production"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
        hide_input_in_errors=True,
    )


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings singleton instance."""
    return Settings()
