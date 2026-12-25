"""Contract tests for the repository-root HowlPlane project manifest (.ai-project.toml)."""

from __future__ import annotations

import copy
import re
import tomllib
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = REPO_ROOT / ".ai-project.toml"

ALLOWED_TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "name",
        "project_type",
        "skills",
        "context",
        "commands",
        "security",
        "routing",
    }
)
ALLOWED_CONTEXT_KEYS = frozenset({"include", "exclude"})
ALLOWED_SECURITY_KEYS = frozenset({"capabilities"})
ALLOWED_ROUTING_KEYS = frozenset({"implementation", "review"})

# Declared ai.capability/v1 members verified locally; full upstream schema
# conformance is validated by HowlPlane acceptance.
CAPABILITY_ENUM_V1 = frozenset(
    {
        "filesystem:repository",
        "process:project_commands",
        "browser:project",
    }
)

EXPECTED_PROJECT_TYPES = ["python", "qa", "verification", "tool"]
EXPECTED_SKILLS = [
    "python",
    "quality_assurance",
    "software_development",
    "cyber_security",
]
EXPECTED_INCLUDES = [
    "src/**/*.py",
    "tests/**/*.py",
    "scripts/**/*.py",
    "pyproject.toml",
    "howlproof.yaml",
    "calibration.json",
    "schemas/**/*.json",
    "docs/**/*.md",
    "README.md",
    ".howlproject",
]
EXPECTED_EXCLUDES = [
    "**/__pycache__/**",
    ".venv/**",
    ".pytest_cache/**",
    ".mypy_cache/**",
    ".ruff_cache/**",
    "dist/**",
    "build/**",
    "proof/**",
    ".howlproof/**",
    "screenshots/**",
    ".env",
    ".coverage",
]
EXPECTED_COMMANDS = {
    "test": ["pytest", "-q"],
    "lint": ["ruff", "check", "src", "tests", "scripts"],
    "format_check": ["ruff", "format", "--check", "src", "tests", "scripts"],
    "flake8": [
        "flake8",
        "src",
        "tests",
        "scripts",
        "--max-line-length=100",
        "--extend-ignore=E203,W503",
    ],
    "typecheck": ["mypy"],
    "security": ["bandit", "-r", "src", "-ll"],
    "docs_check": ["python", "scripts/build_evaluator_docs.py", "--check"],
}
EXPECTED_CAPABILITIES = [
    "filesystem:repository",
    "process:project_commands",
    "browser:project",
]
EXPECTED_ROUTING = {
    "implementation": ["claude", "codex"],
    "review": ["claude", "gemini"],
}

WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")


def _is_machine_specific_path(value: str) -> bool:
    return value.startswith(("/", "~")) or bool(WINDOWS_DRIVE_RE.match(value))


def _validate_non_empty_unique_str_list(value: Any, field: str) -> list[str]:
    if not isinstance(value, list) or not value:
        raise ValueError(f"{field} must be a non-empty list of strings")
    if not all(isinstance(item, str) and item.strip() for item in value):
        raise ValueError(f"{field} must contain only non-empty strings")
    if len(set(value)) != len(value):
        raise ValueError(f"{field} must not contain duplicate entries")
    return value


def validate_manifest(data: dict[str, Any]) -> None:
    """Validate portable ai.project_manifest/v1 and ai.capability/v1 invariants."""
    if not isinstance(data, dict):
        raise TypeError("manifest root must be a TOML table")
    if set(data.keys()) != ALLOWED_TOP_LEVEL_KEYS:
        raise ValueError(
            f"manifest top-level keys must equal {sorted(ALLOWED_TOP_LEVEL_KEYS)}, "
            f"got {sorted(data.keys())}"
        )

    schema_version = data["schema_version"]
    if type(schema_version) is not int or schema_version != 1:
        raise ValueError("schema_version must be integer 1")

    name = data["name"]
    if not isinstance(name, str) or not name.strip():
        raise ValueError("name must be a non-empty string")

    _validate_non_empty_unique_str_list(data["project_type"], "project_type")
    _validate_non_empty_unique_str_list(data["skills"], "skills")

    context = data["context"]
    if not isinstance(context, dict) or set(context.keys()) != ALLOWED_CONTEXT_KEYS:
        raise ValueError(f"[context] keys must equal {sorted(ALLOWED_CONTEXT_KEYS)}")
    includes = _validate_non_empty_unique_str_list(context["include"], "context.include")
    excludes = _validate_non_empty_unique_str_list(context["exclude"], "context.exclude")
    for field_name, patterns in (("context.include", includes), ("context.exclude", excludes)):
        for pattern in patterns:
            if _is_machine_specific_path(pattern):
                raise ValueError(f"{field_name} contains machine-specific path: {pattern}")
    missing_exclusions = set(EXPECTED_EXCLUDES) - set(excludes)
    if missing_exclusions:
        raise ValueError(
            f"context.exclude missing required exclusions: {sorted(missing_exclusions)}"
        )

    commands = data["commands"]
    if not isinstance(commands, dict) or not commands:
        raise ValueError("[commands] must be a non-empty table")
    for key, argv in commands.items():
        if not isinstance(key, str) or not key.strip():
            raise ValueError("command key must be a non-empty string")
        if not isinstance(argv, list) or not argv:
            raise ValueError(f"commands.{key} must be a non-empty argv list, not a shell string")
        if not all(isinstance(arg, str) and arg.strip() for arg in argv):
            raise ValueError(f"commands.{key} must contain only non-empty strings")
        for arg in argv:
            if _is_machine_specific_path(arg):
                raise ValueError(f"commands.{key} contains machine-specific path: {arg}")

    security = data["security"]
    if not isinstance(security, dict) or set(security.keys()) != ALLOWED_SECURITY_KEYS:
        raise ValueError(f"[security] keys must equal {sorted(ALLOWED_SECURITY_KEYS)}")
    capabilities = _validate_non_empty_unique_str_list(
        security["capabilities"], "security.capabilities"
    )
    invalid_capabilities = [cap for cap in capabilities if cap not in CAPABILITY_ENUM_V1]
    if invalid_capabilities:
        raise ValueError(
            f"security.capabilities contains invalid ai.capability/v1 values: "
            f"{invalid_capabilities}"
        )

    routing = data["routing"]
    if not isinstance(routing, dict) or set(routing.keys()) != ALLOWED_ROUTING_KEYS:
        raise ValueError(f"[routing] keys must equal {sorted(ALLOWED_ROUTING_KEYS)}")
    _validate_non_empty_unique_str_list(routing["implementation"], "routing.implementation")
    _validate_non_empty_unique_str_list(routing["review"], "routing.review")


def _load_manifest() -> dict[str, Any]:
    assert MANIFEST_PATH.is_file(), f"Missing repository manifest at {MANIFEST_PATH}"
    with MANIFEST_PATH.open("rb") as handle:
        return tomllib.load(handle)


def test_project_manifest_loads_and_passes_contract() -> None:
    manifest = _load_manifest()
    validate_manifest(manifest)


def test_project_manifest_metadata_and_routing() -> None:
    manifest = _load_manifest()
    assert type(manifest["schema_version"]) is int
    assert manifest["schema_version"] == 1
    assert manifest["name"] == "howlproof"
    assert manifest["project_type"] == EXPECTED_PROJECT_TYPES
    assert manifest["skills"] == EXPECTED_SKILLS
    assert manifest["routing"] == EXPECTED_ROUTING


def test_project_manifest_context_tables_and_patterns() -> None:
    manifest = _load_manifest()
    context = manifest["context"]
    assert set(context.keys()) == ALLOWED_CONTEXT_KEYS
    assert context["include"] == EXPECTED_INCLUDES
    assert context["exclude"] == EXPECTED_EXCLUDES
    for pattern in context["include"]:
        assert any(REPO_ROOT.glob(pattern)), f"include pattern matched no files: {pattern}"


def test_project_manifest_commands_match_ci_argv() -> None:
    manifest = _load_manifest()
    commands = manifest["commands"]
    assert commands == EXPECTED_COMMANDS
    for name, argv in commands.items():
        assert isinstance(argv, list) and argv, f"commands.{name} must be a non-empty list"
        assert all(isinstance(token, str) and token for token in argv)


def test_project_manifest_security_capabilities() -> None:
    manifest = _load_manifest()
    security = manifest["security"]
    assert set(security.keys()) == ALLOWED_SECURITY_KEYS
    assert security["capabilities"] == EXPECTED_CAPABILITIES
    assert set(security["capabilities"]).issubset(CAPABILITY_ENUM_V1)


@pytest.mark.parametrize(
    ("section", "extra_key", "extra_value"),
    [
        (None, "unknown", 1),
        ("context", "extra", ["foo"]),
        ("security", "allow_network", True),
        ("routing", "triage", ["claude"]),
    ],
)
def test_validator_rejects_extra_keys_in_closed_tables(
    section: str | None, extra_key: str, extra_value: Any
) -> None:
    manifest = copy.deepcopy(_load_manifest())
    if section is None:
        manifest[extra_key] = extra_value
    else:
        manifest[section][extra_key] = extra_value
    with pytest.raises(ValueError):
        validate_manifest(manifest)


@pytest.mark.parametrize(
    "bad_command",
    [
        "pytest -q",
        [],
        [""],
        ["   "],
        ["pytest", 123],
        ["/tmp/howl-venvs/bin/pytest", "-q"],
    ],
)
def test_validator_rejects_shell_string_and_malformed_commands(bad_command: Any) -> None:
    manifest = copy.deepcopy(_load_manifest())
    manifest["commands"]["test"] = bad_command
    with pytest.raises(ValueError):
        validate_manifest(manifest)


@pytest.mark.parametrize(
    "bad_capabilities",
    [
        [],
        [""],
        ["shell:unrestricted"],
        ["filesystem:repository", "network:all"],
        ["filesystem:repository", "filesystem:repository"],
    ],
)
def test_validator_rejects_invalid_capability_values(bad_capabilities: list[str]) -> None:
    manifest = copy.deepcopy(_load_manifest())
    manifest["security"]["capabilities"] = bad_capabilities
    with pytest.raises(ValueError):
        validate_manifest(manifest)


@pytest.mark.parametrize("missing_exclusion", EXPECTED_EXCLUDES)
def test_validator_rejects_missing_secret_or_artifact_exclusions(
    missing_exclusion: str,
) -> None:
    manifest = copy.deepcopy(_load_manifest())
    manifest["context"]["exclude"] = [
        item for item in manifest["context"]["exclude"] if item != missing_exclusion
    ]
    with pytest.raises(ValueError):
        validate_manifest(manifest)


@pytest.mark.parametrize(
    ("field", "bad_path"),
    [
        ("include", "/etc/passwd"),
        ("include", "~/src/**/*.py"),
        ("exclude", "C:\\repo\\.env"),
    ],
)
def test_validator_rejects_machine_specific_context_paths(field: str, bad_path: str) -> None:
    manifest = copy.deepcopy(_load_manifest())
    manifest["context"][field].append(bad_path)
    with pytest.raises(ValueError):
        validate_manifest(manifest)
