from pydantic import field_validator
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # Database — required, no default credentials baked into the code
    DATABASE_URL: str

    # JWT — required. A default here would let anyone forge tokens.
    SECRET_KEY: str
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24

    # App
    APP_NAME: str = "Web App Security Audit"

    # ---- Scan safety -------------------------------------------------------
    # Only these hosts may be scanned (comma-separated). Exact host, or a
    # leading "*." for a domain and all its subdomains, e.g. "*.example.com".
    # Default: Acunetix's intentionally vulnerable test sites, which exist to be scanned.
    SCAN_ALLOWLIST: str = (
        "testphp.vulnweb.com,testhtml5.vulnweb.com,"
        "testasp.vulnweb.com,testaspnet.vulnweb.com"
    )
    # Ports a target may use
    SCAN_ALLOWED_PORTS: str = "80,443"
    # Abuse limits
    MAX_SCANS_PER_USER_PER_HOUR: int = 5
    MAX_CONCURRENT_SCANS: int = 3
    # Auth endpoint limit, per client IP
    AUTH_ATTEMPTS_PER_MINUTE: int = 10

    @field_validator("SECRET_KEY")
    @classmethod
    def secret_must_be_strong(cls, v: str) -> str:
        if len(v) < 32:
            raise ValueError("SECRET_KEY must be at least 32 characters "
                             "(generate one with: openssl rand -hex 32)")
        return v

    @property
    def allowlist(self) -> list[str]:
        return [h.strip().lower() for h in self.SCAN_ALLOWLIST.split(",") if h.strip()]

    @property
    def allowed_ports(self) -> set[int]:
        return {int(p) for p in self.SCAN_ALLOWED_PORTS.split(",") if p.strip()}

    class Config:
        env_file = ".env"
        extra = "ignore"


settings = Settings()
