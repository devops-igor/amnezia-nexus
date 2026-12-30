"""Regression controls for the repo-wide Python quality gates.

These controls exercise the real handover configuration in ``pyproject.toml``
rather than inspecting it textually, so a broad missing-import suppression or a
silent source-discovery omission fails here even while ``mypy`` still exits
zero.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

EXPECTED_CHECKER_IDENTITIES = {
    "scripts/architecture_health.py": "scripts.architecture_health",
    "scripts/architecture_health_lib/__init__.py": "scripts.architecture_health_lib",
    "scripts/architecture_health_lib/cli.py": "scripts.architecture_health_lib.cli",
}

SOURCE_LINE = re.compile(r"Found source:\s+BuildSource\(path='([^']+)', module='([^']+)'")


def _require_mypy() -> None:
    """Fail explicitly when the gate toolchain is absent; never skip."""
    probe = subprocess.run(
        [sys.executable, "-m", "mypy", "--version"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )
    if probe.returncode != 0:
        pytest.fail(
            "mypy is required for the Python baseline gate controls; run this "
            "check with the lint environment that provides it"
        )


def _run_mypy(cache_dir: Path, *args: str) -> subprocess.CompletedProcess[str]:
    _require_mypy()
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "mypy",
            "--no-incremental",
            "--cache-dir",
            str(cache_dir),
            *args,
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )


def _tracked_python_paths() -> set[str]:
    result = subprocess.run(
        ["git", "ls-files", "-z", "*.py"],
        cwd=REPO_ROOT,
        capture_output=True,
        check=True,
    )
    return {
        entry
        for entry in result.stdout.decode("utf-8").split("\0")
        if entry and (REPO_ROOT / entry).is_file()
    }


def _effective_sources(verbose_log: str) -> dict[str, str]:
    """Return path -> module identity for every source mypy actually loaded."""
    sources: dict[str, str] = {}
    for match in SOURCE_LINE.finditer(verbose_log):
        raw_path, module = match.groups()
        relative = (REPO_ROOT / raw_path).resolve().relative_to(REPO_ROOT).as_posix()
        sources[relative] = module
    return sources


def _run_probe(
    tmp_path: Path, name: str, source: str, *flags: str
) -> subprocess.CompletedProcess[str]:
    probe_dir = tmp_path / name
    probe_dir.mkdir(parents=True, exist_ok=True)
    probe = probe_dir / f"{name}.py"
    probe.write_text(source, encoding="utf-8")
    return _run_mypy(tmp_path / f"{name}-cache", *flags, str(probe))


def test_root_mypy_covers_every_tracked_python_source(tmp_path: Path) -> None:
    result = _run_mypy(tmp_path / "population-cache", "--verbose", ".")
    assert result.returncode == 0, result.stdout + result.stderr

    config_lines = [line for line in result.stderr.splitlines() if "Config File:" in line]
    assert config_lines and str(REPO_ROOT / "pyproject.toml") in config_lines[0]

    sources = _effective_sources(result.stderr)
    tracked = _tracked_python_paths()
    assert tracked, "git ls-files returned no tracked Python sources"
    assert set(sources) == tracked

    for path, expected_module in EXPECTED_CHECKER_IDENTITIES.items():
        assert path in sources, f"{path} is missing from mypy's checked sources"
        assert sources[path] == expected_module

    # The launcher and the package must keep distinct, non-colliding identities.
    assert len(set(sources.values())) == len(sources)


def test_real_config_accepts_known_good_first_party_import(tmp_path: Path) -> None:
    result = _run_probe(
        tmp_path,
        "known_good_first_party",
        "from scripts.architecture_health_lib.cli import main\n\nmain()\n",
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Success: no issues found" in result.stdout


def test_real_config_rejects_missing_first_party_import(tmp_path: Path) -> None:
    missing_module = "scripts.architecture_health_lib.missing_module"
    result = _run_probe(
        tmp_path,
        "missing_first_party",
        f"from {missing_module} import main\n\nmain()\n",
    )
    combined = result.stdout + result.stderr
    assert result.returncode != 0, combined
    assert missing_module in combined
    assert "[import-not-found]" in combined


def test_missing_import_exception_is_limited_to_pillow(tmp_path: Path) -> None:
    third_party = "totally_missing_third_party_module_xyz"
    result = _run_probe(
        tmp_path,
        "missing_third_party",
        f"import {third_party}\n\n{third_party}.run()\n",
    )
    combined = result.stdout + result.stderr
    assert result.returncode != 0, combined
    assert "[import-not-found]" in combined

    pil_result = _run_probe(
        tmp_path,
        "pillow_allowed",
        'from PIL import Image\n\nImage.new("RGB", (1, 1))\n',
    )
    assert pil_result.returncode == 0, pil_result.stdout + pil_result.stderr


def test_missing_import_exception_does_not_excuse_playwright(tmp_path: Path) -> None:
    """The job installs playwright instead of excusing its missing types.

    ``--no-site-packages`` hides the installed playwright, so the probe sees the
    import as missing exactly as the CI job did before it installed the
    repository's test prerequisites. A playwright module override or a global
    ``ignore_missing_imports`` would turn this into a pass while the whole
    ``tests/e2e/**`` tree went unchecked; PIL stays the only excused module.
    """
    playwright_result = _run_probe(
        tmp_path,
        "playwright_not_excused",
        "from playwright.sync_api import Page\n\n\ndef use_page(page: Page) -> None:\n    pass\n",
        "--no-site-packages",
    )
    combined = playwright_result.stdout + playwright_result.stderr
    assert playwright_result.returncode != 0, combined
    assert "playwright.sync_api" in combined
    assert "[import-not-found]" in combined

    pillow_result = _run_probe(
        tmp_path,
        "pillow_still_allowed",
        'from PIL import Image\n\nImage.new("RGB", (1, 1))\n',
        "--no-site-packages",
    )
    assert pillow_result.returncode == 0, pillow_result.stdout + pillow_result.stderr
