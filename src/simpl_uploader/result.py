from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass
class UploadResult:
    success: bool = False

    duration_sec: float = 0.0

    progload_output: str = ""
    exit_code: int = 0
    slot: int = 0

    sftp_path: str = ""
    program_path: str = ""
    program_verify_path: str = ""
    staging_evidence: str = ""
    cleanup_warning: str = ""

    host_key_verified: bool = False
    local_sha256: str = ""
    local_bytes: int = 0
    staged_sha256: str = ""
    staged_bytes: int = 0
    program_sha256: str = ""
    program_bytes: int = 0
    program_listed_bytes: int = 0
    removed_orphans: list[str] = field(default_factory=list)

    compiled_on_local: str = ""
    compiled_on_remote: str = ""

    fail_stage: str | None = None
    fail_reason: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)
