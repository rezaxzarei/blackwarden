"""Phase 6 security hygiene & open-source publication regression tests."""

from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]

SKIP_DIRS: frozenset[str] = frozenset(
    {".git", ".venv", "venv", "node_modules", ".next", "__pycache__", ".pytest_cache"}
)

_PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_AWS_ACCESS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")


def _iter_repo_text_files() -> list[Path]:
    files: list[Path] = []
    for path in REPO_ROOT.rglob("*"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix not in (".png", ".jpg", ".ico", ".woff2", ".lock"):
            files.append(path)
    return files


def test_required_open_source_and_documentation_files_exist() -> None:
    required = [
        "README.md",
        "LICENSE",
        "SECURITY.md",
        "CONTRIBUTING.md",
        "CODE_OF_CONDUCT.md",
        "CHANGELOG.md",
        ".gitignore",
        ".env.example",
        "docker-compose.yml",
        "docker/Dockerfile.control-plane",
        "docker/Dockerfile.collector",
        "docker/Dockerfile.web",
        ".github/workflows/ci.yml",
        ".github/workflows/security.yml",
        "docs/architecture.md",
        "docs/threat-model.md",
        "docs/database-design.md",
        "docs/installation.md",
        "docs/api-reference.md",
        "docs/developer-guide.md",
        "docs/testing.md",
        "samples/synthetic_demo_fleet.json",
    ]
    for rel in required:
        full = REPO_ROOT / rel
        assert full.is_file(), f"Missing required repository file: {rel}"
        assert full.stat().st_size > 100, f"Repository file appears empty: {rel}"


def test_no_real_secrets_private_keys_or_dotenv_committed() -> None:
    assert not (REPO_ROOT / ".env").exists(), "Real .env file must never exist in repository"

    for path in _iter_repo_text_files():
        rel = path.relative_to(REPO_ROOT).as_posix()
        # Exclude redaction unit test that intentionally constructs a synthetic PEM test string
        if rel in (
            "tests/phase1/test_posture_schema.py",
            "tests/phase6/test_repo_security_hygiene.py",
        ):
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        assert not _PRIVATE_KEY_HEADER_RE.search(text), f"Private key material found in {rel}"
        assert not _AWS_ACCESS_KEY_RE.search(text), f"AWS access key pattern found in {rel}"


def test_dockerfiles_enforce_non_root_and_collector_exposes_zero_ports() -> None:
    dockerfiles = [
        REPO_ROOT / "docker" / "Dockerfile.control-plane",
        REPO_ROOT / "docker" / "Dockerfile.collector",
        REPO_ROOT / "docker" / "Dockerfile.web",
    ]
    for df in dockerfiles:
        text = df.read_text(encoding="utf-8")
        assert "AS runtime" in text, f"{df.name} should use multi-stage build"
        assert re.search(r"^USER\s+(?!root\b)\S+", text, re.MULTILINE), (
            f"{df.name} must run as a non-root USER"
        )

    collector_df = (REPO_ROOT / "docker" / "Dockerfile.collector").read_text(encoding="utf-8")
    assert "EXPOSE" not in collector_df, "OOB Edge Collector must expose zero inbound ports"


def test_docker_compose_enforces_oob_isolation_and_capability_drops() -> None:
    compose = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    assert compose["networks"]["oob_isolated_net"]["internal"] is True

    for svc_name in ("control-plane", "web", "collector-mock-lab"):
        svc = compose["services"][svc_name]
        assert "ALL" in svc["cap_drop"], f"{svc_name} must drop ALL Linux capabilities"
        assert "no-new-privileges:true" in svc["security_opt"]


def test_github_workflows_parse_cleanly_with_least_privilege_permissions() -> None:
    wf_dir = REPO_ROOT / ".github" / "workflows"
    wf_files = sorted(wf_dir.glob("*.yml"))
    assert len(wf_files) >= 2
    for wf in wf_files:
        doc = yaml.safe_load(wf.read_text(encoding="utf-8"))
        assert doc["permissions"]["contents"] == "read"
        assert len(doc["jobs"]) >= 2


def test_synthetic_sample_dataset_is_valid_and_anonymized() -> None:
    raw = (REPO_ROOT / "samples" / "synthetic_demo_fleet.json").read_text(encoding="utf-8")
    parsed = json.loads(raw)
    assert "SYNTHETIC" in parsed["dataset_notice"]
    rows = parsed["feature_rows"]
    assert len(rows) >= 3
    for row in rows:
        assert row["is_synthetic_demo"] is True
        assert "management_address" not in row
        assert "serial_number" not in row
