"""Offline guards for the scheduled upstream monitor's pin reader (issue #271).

The monitor compares upstream release tags with the pins the build ships. Before
this round it scraped three quoted assignments out of
``internal/service/upstream/service.go`` and substituted hard-coded values when
it found none, so once the pins moved to their single definition the job read
nothing: a correct bump stayed invisible and an already-adopted tag could still
be reported as new.

These tests drive the reader the workflow runs
(``scripts/upstream_monitor_pins.py``) and the pin-loader block the workflow step
executes, both offline and without ``gh`` or network access.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
READER = REPO_ROOT / "scripts" / "upstream_monitor_pins.py"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "upstream-monitor.yml"
QUALIFICATION_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "e2e-dev.yml"

# A literal AmneziaWG image reference: the pinned repository followed by a tag,
# optionally digest-pinned. A workflow meant to consume the shared definition
# may not spell one out, because a pin bump would leave it on the old image.
_LITERAL_IMAGE = re.compile(r"devopsigor/amneziawg:[^\s\"'`]+")


def _literal_image_references(text: str) -> list[str]:
    """Every literal AmneziaWG image reference in ``text``."""
    return _LITERAL_IMAGE.findall(text)


# A tree in the shape the repository ships: the module path, the pinned
# versions, the image repository and revision as literals, and the base image
# derived from them.
_VERSION_GO = '''package version

const (
\tAWGGoModulePath = "github.com/amnezia-vpn/amneziawg-go/v3"

\tPinnedAWGGoVersion = "{go_version}"

\tPinnedAWGToolsVersion = "{tools_version}"

\tDefaultDockerRepo = "devopsigor/amneziawg"

\tPinnedAWGImageRevision = "{revision}"

{PinnedAWGBaseImage}
)
'''

_DERIVED_IMAGE = (
    'PinnedAWGBaseImage = DefaultDockerRepo + ":" + PinnedAWGGoVersion'
    ' + "-" + PinnedAWGImageRevision'
)

_GO_MOD = """module example.com/panel

go 1.26.0

require (
\tgithub.com/amnezia-vpn/amneziawg-go/v3 {version}
)
"""


def _load_reader():
    spec = importlib.util.spec_from_file_location("upstream_monitor_pins", READER)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _write_tree(
    root: Path,
    *,
    go_version: str = "v9.9.20270101",
    tools_version: str = "v9.9.20261215",
    revision: str = "7",
    go_mod_version: str | None = None,
    include_source: bool = True,
) -> Path:
    """Write a fixture tree; the defaults are a consistent module+image bump."""
    (root / "internal" / "version").mkdir(parents=True, exist_ok=True)
    (root / "go.mod").write_text(
        _GO_MOD.format(version=go_mod_version or go_version), encoding="utf-8"
    )
    if include_source:
        (root / "internal" / "version" / "version.go").write_text(
            _VERSION_GO.format(
                go_version=go_version,
                tools_version=tools_version,
                revision=revision,
                PinnedAWGBaseImage=_DERIVED_IMAGE,
            ),
            encoding="utf-8",
        )
    return root


def _run_reader(root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(READER), "--root", str(root)],
        capture_output=True,
        text=True,
        check=False,
    )


def _pin_loader_source() -> str:
    """The pin-loading block of the monitor step, dedented, as the job runs it."""
    text = WORKFLOW.read_text(encoding="utf-8")
    start = text.index("# -- pin loader begin --")
    end = text.index("# -- pin loader end --")
    return "\n".join(
        line[10:] if line.startswith(" " * 10) else line for line in text[start:end].splitlines()
    )


def _run_pin_loader(
    pins_path: Path, monkeypatch: pytest.MonkeyPatch, namespace: dict | None = None
) -> dict:
    monkeypatch.setenv("PINS_FILE", str(pins_path))
    target = namespace if namespace is not None else {"json": json, "os": os, "sys": sys}
    exec(compile(_pin_loader_source(), "<pin-loader>", "exec"), target)  # noqa: S102
    return target


# -- the reader -------------------------------------------------------------------


def test_a_consistent_module_and_image_bump_is_read_as_bumped(tmp_path: Path) -> None:
    """The whole point: a later bump must reach every value the job compares."""
    root = _write_tree(tmp_path)

    result = _run_reader(root)

    assert result.returncode == 0, result.stderr
    pins = json.loads(result.stdout)
    assert pins["go_version"] == "v9.9.20270101"
    assert pins["tools_version"] == "v9.9.20261215"
    assert pins["image_revision"] == "7"
    assert pins["docker_repo"] == "devopsigor/amneziawg"
    assert pins["base_image"] == "devopsigor/amneziawg:v9.9.20270101-7"
    assert pins["base_tag"] == "v9.9.20270101-7"
    assert pins["go_mod_drift"] is False

    # The values come from the fixture tree, not from anything baked into the
    # reader: they differ from the pins this repository currently ships.
    shipped = _load_reader().read_pins(REPO_ROOT)
    assert pins["base_image"] != shipped["base_image"]
    assert pins["go_version"] != shipped["go_version"]


def test_the_shipped_definition_is_read_as_its_computed_image() -> None:
    pins = _load_reader().read_pins(REPO_ROOT)

    assert pins["base_image"] == (
        f"{pins['docker_repo']}:{pins['go_version']}-{pins['image_revision']}"
    )
    assert pins["base_tag"] == f"{pins['go_version']}-{pins['image_revision']}"
    assert pins["go_mod_drift"] is False


def test_go_mod_drift_is_reported_rather_than_used_as_the_pin(tmp_path: Path) -> None:
    root = _write_tree(tmp_path, go_mod_version="v9.9.20270202")

    pins = _load_reader().read_pins(root)

    assert pins["go_version"] == "v9.9.20270101"
    assert pins["go_mod_version"] == "v9.9.20270202"
    assert pins["go_mod_drift"] is True


def test_a_missing_definition_fails_without_emitting_any_pin(tmp_path: Path) -> None:
    """No definition means no comparison baseline, so the run must not continue."""
    root = _write_tree(tmp_path, include_source=False)

    result = _run_reader(root)

    assert result.returncode != 0
    assert result.stdout.strip() == "", "a failed read must not print pins to fall back on"
    assert "internal/version/version.go" in result.stderr


@pytest.mark.parametrize(
    ("original", "replacement"),
    [
        # The pinned version is no longer a literal, so nothing can be resolved.
        ('PinnedAWGGoVersion = "v9.9.20270101"', "PinnedAWGGoVersion = otherVersion"),
        # The image is composed differently from the way this reader computes it.
        (_DERIVED_IMAGE, 'PinnedAWGBaseImage = DefaultDockerRepo + ":" + PinnedAWGToolsVersion'),
        # The derived image is missing altogether.
        (_DERIVED_IMAGE, ""),
        # The image repository the monitor compares against is missing.
        ('DefaultDockerRepo = "devopsigor/amneziawg"', ""),
        # The tools pin the monitor compares against is missing.
        ('PinnedAWGToolsVersion = "v9.9.20261215"', ""),
    ],
)
def test_an_unparseable_definition_fails_without_emitting_any_pin(
    tmp_path: Path, original: str, replacement: str
) -> None:
    root = _write_tree(tmp_path)
    source_path = root / "internal" / "version" / "version.go"
    source = source_path.read_text(encoding="utf-8")
    assert original in source
    source_path.write_text(source.replace(original, replacement), encoding="utf-8")

    result = _run_reader(root)

    assert result.returncode != 0
    assert result.stdout.strip() == "", "an unparseable definition must not yield pins"


# -- the workflow -----------------------------------------------------------------


def test_the_monitor_reads_pins_from_the_shared_source() -> None:
    """The job's wiring, not merely the reader's existence."""
    text = WORKFLOW.read_text(encoding="utf-8")

    assert "scripts/upstream_monitor_pins.py" in text
    assert "PINS_FILE" in text
    # Nothing scraped inline out of Go source, and no old file named as the home
    # of the pins: the file values are the only source the job compares against.
    scrapes = (
        r"PinnedAWGGoVersion\s*=",
        r"PinnedAWGToolsVersion\s*=",
        r"PinnedAWGBaseImage\s*=",
    )
    for scrape in scrapes:
        assert scrape not in text, f"the monitor must not scrape {scrape} out of Go source"
    assert "internal/service/upstream/service.go" not in text
    # The instructions an alert carries must name the file that holds the pins.
    assert "internal/version/version.go" in text


def test_the_monitor_step_loads_every_pin_from_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pins = _load_reader().read_pins(REPO_ROOT)
    pins_path = tmp_path / "upstream-pins.json"
    pins_path.write_text(json.dumps(pins), encoding="utf-8")

    namespace = _run_pin_loader(pins_path, monkeypatch)

    assert namespace["pinned_go"] == pins["go_version"]
    assert namespace["pinned_tools"] == pins["tools_version"]
    assert namespace["pinned_repo"] == pins["docker_repo"]
    assert namespace["pinned_base_image"] == pins["base_image"]
    assert namespace["pinned_base_tag"] == pins["base_tag"]


def test_the_monitor_step_fails_instead_of_defaulting_when_the_file_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(SystemExit) as exit_info:
        _run_pin_loader(tmp_path / "absent.json", monkeypatch)

    assert exit_info.value.code != 0


def test_the_monitor_step_fails_instead_of_defaulting_when_a_pin_is_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pins = _load_reader().read_pins(REPO_ROOT)
    del pins["docker_repo"]
    pins_path = tmp_path / "upstream-pins.json"
    pins_path.write_text(json.dumps(pins), encoding="utf-8")

    namespace: dict = {"json": json, "os": os, "sys": sys}
    with pytest.raises(SystemExit) as exit_info:
        _run_pin_loader(pins_path, monkeypatch, namespace)

    assert exit_info.value.code != 0
    assert "pinned_repo" not in namespace


# -- the qualification workflow -------------------------------------------------

_TOOLCHAIN_STEP = "- name: Ensure Qualification Toolchain\n"
_EXTRACTOR = "extract_from_image() {"
_ELF_HEADER = b"\x7fELF\x02\x01\x01\x00"


def _toolchain_script() -> str:
    """The ``run`` block of the step that installs the qualification binaries."""
    text = QUALIFICATION_WORKFLOW.read_text(encoding="utf-8")
    block = text[text.index(_TOOLCHAIN_STEP) :]
    marker = "\n        run: |\n"
    body = block[block.index(marker) + len(marker) :]
    lines: list[str] = []
    for line in body.splitlines():
        if not line.strip():
            lines.append("")
        elif line.startswith(" " * 10):
            lines.append(line[10:])
        else:
            break
    return "\n".join(lines).rstrip()


def _extractor_source() -> str:
    """The extraction helper exactly as the step defines it."""
    script = _toolchain_script()
    start = script.index(_EXTRACTOR)
    end = script.index("\n}\n", start) + 3
    return script[start:end]


def _run_extractor(tmp_path: Path, docker_body: str) -> subprocess.CompletedProcess[str]:
    """Run the shipped extraction helper against a scripted ``docker`` CLI."""
    shim = tmp_path / "shim"
    shim.mkdir()
    for name, body in (("sudo", 'exec "$@"\n'), ("docker", docker_body)):
        shim_script = shim / name
        shim_script.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        shim_script.chmod(0o755)
    destination = tmp_path / "awg"
    runner = tmp_path / "runner.sh"
    runner.write_text(
        "set -uo pipefail\n"
        "QUALIFICATION_IMAGE='example.invalid/qualification:test'\n"
        f"{_extractor_source()}\n"
        f"extract_from_image /usr/local/bin/awg {shlex.quote(str(destination))}\n"
        "echo REACHED-INSTALL\n",
        encoding="utf-8",
    )
    return subprocess.run(
        ["bash", str(runner)],
        env={"PATH": f"{shim}{os.pathsep}{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        check=False,
    )


def test_the_qualification_job_uses_the_emitted_shared_image() -> None:
    """The two extractions must consume the definition, not carry a copy of it."""
    text = QUALIFICATION_WORKFLOW.read_text(encoding="utf-8")

    # The value is emitted once, by the supported reader, into a step output.
    assert 'PINS="$(python3 scripts/upstream_monitor_pins.py)"' in text
    assert 'echo "image=${QUALIFICATION_IMAGE}" >> "$GITHUB_OUTPUT"' in text
    # Nothing scrapes the pin out of Go source here; the emitter is the reader.
    for scrape in (r"PinnedAWGBaseImage\s*=", r"PinnedAWGGoVersion\s*="):
        assert scrape not in text, f"e2e-dev.yml must not scrape {scrape} out of Go source"
    # ...and the extraction step consumes that output rather than its own copy.
    assert "QUALIFICATION_IMAGE: ${{ steps.qual-image.outputs.image }}" in text

    # Both binaries, the musl loader and the awg CLI, are extracted through the
    # one helper, which is the only place the image is named.
    script = _toolchain_script()
    assert script.count("extract_from_image ") == 2, script
    assert 'extract_from_image "$MUSL_LOADER"' in script
    assert "extract_from_image /usr/local/bin/awg" in script
    reads = [line for line in text.splitlines() if "--entrypoint cat" in line]
    assert len(reads) == 1, reads
    assert '"$QUALIFICATION_IMAGE"' in reads[0]
    assert _literal_image_references(text) == []


def _shell_block(script: str, opener: str) -> str:
    """The lines of the ``if`` block that starts at ``opener``, closing ``fi`` included."""
    lines = script.splitlines()
    start = next(
        (index for index, line in enumerate(lines) if line.strip().startswith(opener)), None
    )
    if start is None:
        raise AssertionError(f"shell block not found: {opener}")
    depth = 0
    for index in range(start, len(lines)):
        stripped = lines[index].strip()
        if stripped.startswith("if ") or stripped == "if":
            depth += 1
        elif stripped == "fi":
            depth -= 1
            if depth == 0:
                return "\n".join(lines[start : index + 1])
    raise AssertionError(f"unterminated shell block: {opener}")


def test_both_extractions_run_before_any_install_decision() -> None:
    """Extraction is the evidence, so it cannot sit behind "already installed"."""
    script = _toolchain_script()

    loader_call = script.index('extract_from_image "$MUSL_LOADER"')
    awg_call = script.index("extract_from_image /usr/local/bin/awg")
    install_decision = script.index("if ! awg --version")

    # A runner that already has both binaries must still show both extractions:
    # otherwise a green run cannot tell reuse from extraction.
    assert loader_call < awg_call < install_decision, script

    # Installation keeps the original decision: nothing is installed unless the
    # CLI does not already work, and then only the loader that is missing.
    decision = _shell_block(script, "if ! awg --version")
    assert decision.count("sudo install -m 755") == 2, decision
    loader_guard = _shell_block(decision, 'if [ ! -f "$MUSL_LOADER" ]')
    assert loader_guard.count("sudo install -m 755") == 1, loader_guard
    assert decision.index('if [ ! -f "$MUSL_LOADER" ]') < decision.index(
        'sudo install -m 755 "$EXTRACT_DIR/awg"'
    ), decision
    assert script.count("Installed ") == 2
    assert "Extracted $1 from ${QUALIFICATION_IMAGE}" in script


def _shim(directory: Path, name: str, body: str) -> None:
    """A disposable executable standing in for one command the step calls."""
    script = directory / name
    script.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    script.chmod(0o755)


def _fixture_installer_body(sandbox: Path, record: Path, targets: tuple[Path, ...]) -> str:
    """The fixture installer: record every call, copy only the named targets.

    The shipped step trusts its destination arguments, so the fixture has to
    fail closed here. It accepts only the exact destinations this test intends
    to install and refuses a link or directory sitting on one, so neither a
    changed step nor a pre-planted path can write outside the disposable
    sandbox.
    """
    for target in targets:
        assert target.parent == sandbox, f"fixture target must be a direct sandbox entry: {target}"
    accepted = "|".join(shlex.quote(str(target)) for target in targets)
    return (
        f'printf "%s\\n" "$*" >> {shlex.quote(str(record))}\n'
        'case "$4" in\n'
        f"  {accepted})\n"
        '    if [ -L "$4" ] || [ -d "$4" ]; then\n'
        '      echo "refusing non-regular install destination: $4" >&2\n'
        "      exit 92\n"
        "    fi\n"
        '    cp "$3" "$4" ;;\n'
        '  *) echo "refusing out-of-fixture install destination: $4" >&2; exit 91 ;;\n'
        "esac\n"
    )


def _run_toolchain_step(
    tmp_path: Path,
    *,
    awg_works: bool,
    loader_present: bool,
    arch: str = "x86_64",
) -> tuple[subprocess.CompletedProcess[str], list[str], Path, Path]:
    """Run the shipped step with disposable commands, paths and installations.

    ``arch`` is answered by a ``uname`` shim, so both supported architecture
    branches are exercised deterministically on any host, and both resolve
    their loader inside ``tmp_path``.
    """
    shim = tmp_path / "shim"
    shim.mkdir()
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    payload_path = tmp_path / "payload"
    payload_path.write_bytes(_ELF_HEADER + b"\x00" * 8)
    record = tmp_path / "installs"
    record.write_text("", encoding="utf-8")
    loaders = {
        "aarch64": sandbox / "ld-musl-aarch64.so.1",
        "x86_64": sandbox / "ld-musl-x86_64.so.1",
    }
    loader = loaders["aarch64" if arch in {"aarch64", "arm64"} else "x86_64"]
    if loader_present:
        loader.write_bytes(b"existing loader")
    cli = sandbox / "awg"

    _shim(shim, "sudo", 'exec "$@"\n')
    _shim(shim, "uname", f"echo {shlex.quote(arch)}\n")
    _shim(shim, "docker", f"cat {shlex.quote(str(payload_path))}\n")
    _shim(shim, "install", _fixture_installer_body(sandbox, record, (loader, cli)))
    _shim(shim, "go", 'echo "go version go1.26.11 linux/amd64"\n')
    _shim(shim, "amneziawg-go", 'echo "amneziawg-go test"\n')
    _shim(shim, "awg", "exit 0\n" if awg_works else "exit 1\n")

    # Only the resolution table and the CLI destination are redirected into the
    # sandbox; the architecture answer comes from the ``uname`` shim. Every
    # decision, guard and message stays exactly as shipped.
    script = _toolchain_script()
    for original, disposable in (
        (
            "aarch64|arm64) MUSL_LOADER=/lib/ld-musl-aarch64.so.1 ;;",
            f"aarch64|arm64) MUSL_LOADER={shlex.quote(str(loaders['aarch64']))} ;;",
        ),
        (
            "x86_64|amd64)  MUSL_LOADER=/lib/ld-musl-x86_64.so.1 ;;",
            f"x86_64|amd64)  MUSL_LOADER={shlex.quote(str(loaders['x86_64']))} ;;",
        ),
        (
            'sudo install -m 755 "$EXTRACT_DIR/awg" /usr/local/bin/awg',
            f'sudo install -m 755 "$EXTRACT_DIR/awg" {shlex.quote(str(cli))}',
        ),
    ):
        assert original in script, original
        script = script.replace(original, disposable)

    runner = tmp_path / "runner.sh"
    runner.write_text(
        f"QUALIFICATION_IMAGE='example.invalid/qualification:test'\n{script}\n",
        encoding="utf-8",
    )
    extract_dir = tmp_path / "extract"
    extract_dir.mkdir()
    result = subprocess.run(
        ["bash", str(runner)],
        cwd=tmp_path,
        env={
            "PATH": f"{shim}{os.pathsep}{os.environ['PATH']}",
            "TMPDIR": str(extract_dir),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    installs = [line for line in record.read_text(encoding="utf-8").splitlines() if line]
    return result, installs, loader, cli


def _extracted_lines(result: subprocess.CompletedProcess[str]) -> list[str]:
    return [line for line in result.stdout.splitlines() if line.startswith("Extracted ")]


def test_a_working_awg_extracts_both_binaries_and_installs_nothing(tmp_path: Path) -> None:
    """The original behaviour: a working CLI means the system is left untouched."""
    result, installs, _loader, _cli = _run_toolchain_step(
        tmp_path, awg_works=True, loader_present=False
    )

    assert result.returncode == 0, result.stderr
    extracted = _extracted_lines(result)
    assert len(extracted) == 2, result.stdout
    digest = hashlib.sha256(_ELF_HEADER + b"\x00" * 8).hexdigest()
    for line in extracted:
        assert line.startswith("Extracted ") and "from example.invalid/qualification:test:" in line
        assert line.endswith(f"bytes, sha256 {digest}"), line
    assert installs == [], installs
    assert "Installed " not in result.stdout


def test_a_broken_awg_installs_the_loader_then_the_cli(tmp_path: Path) -> None:
    """The original order and scope: missing loader first, then the CLI."""
    payload = _ELF_HEADER + b"\x00" * 8
    result, installs, loader, cli = _run_toolchain_step(
        tmp_path, awg_works=False, loader_present=False
    )

    assert result.returncode == 0, result.stderr
    assert len(_extracted_lines(result)) == 2, result.stdout
    assert len(installs) == 2, installs
    assert installs[0].startswith("-m 755 ") and installs[0].endswith(str(loader)), installs
    assert installs[1].startswith("-m 755 ") and installs[1].endswith(str(cli)), installs
    assert loader.read_bytes() == payload
    assert cli.read_bytes() == payload
    assert "Installed musl loader" in result.stdout
    assert "Installed awg CLI" in result.stdout


def test_an_existing_loader_is_kept_when_the_cli_is_broken(tmp_path: Path) -> None:
    """A present loader is never replaced, but both extractions are still proven."""
    result, installs, loader, cli = _run_toolchain_step(
        tmp_path, awg_works=False, loader_present=True
    )

    assert result.returncode == 0, result.stderr
    assert len(_extracted_lines(result)) == 2, result.stdout
    assert len(installs) == 1, installs
    assert installs[0].endswith(str(cli)), installs
    assert loader.read_bytes() == b"existing loader"
    assert "Installed musl loader" not in result.stdout
    assert "Installed awg CLI" in result.stdout


@pytest.mark.parametrize("arch", ["aarch64", "arm64"])
def test_a_simulated_arm64_broken_awg_stays_inside_the_fixture(tmp_path: Path, arch: str) -> None:
    """The ARM64 branch is deterministic and installs both binaries into the sandbox."""
    payload = _ELF_HEADER + b"\x00" * 8
    result, installs, loader, cli = _run_toolchain_step(
        tmp_path, awg_works=False, loader_present=False, arch=arch
    )

    assert result.returncode == 0, result.stderr
    assert len(_extracted_lines(result)) == 2, result.stdout
    assert loader.name == "ld-musl-aarch64.so.1"
    assert len(installs) == 2, installs
    assert [line.split()[-1] for line in installs] == [str(loader), str(cli)]
    assert loader.read_bytes() == payload
    assert cli.read_bytes() == payload
    assert "Installed musl loader" in result.stdout
    assert "Installed awg CLI" in result.stdout


def test_the_fixture_installer_refuses_a_destination_outside_the_sandbox(
    tmp_path: Path,
) -> None:
    """The installer fails closed before ``cp`` when a destination leaves the sandbox."""
    shim = tmp_path / "shim"
    shim.mkdir()
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    record = tmp_path / "installs"
    record.write_text("", encoding="utf-8")
    _shim(shim, "sudo", 'exec "$@"\n')
    _shim(
        shim,
        "install",
        _fixture_installer_body(
            sandbox, record, (sandbox / "ld-musl-aarch64.so.1", sandbox / "awg")
        ),
    )
    source = tmp_path / "payload"
    source.write_bytes(_ELF_HEADER + b"\x00" * 8)
    outside = tmp_path / "outside"
    destination = outside / "ld-musl-aarch64.so.1"

    result = subprocess.run(
        [str(shim / "sudo"), str(shim / "install"), "-m", "755", str(source), str(destination)],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 91, (result.returncode, result.stderr)
    assert "refusing out-of-fixture install destination" in result.stderr
    assert not destination.exists()
    assert not outside.exists(), "the refused destination must not be created"
    assert str(destination) in record.read_text(encoding="utf-8")


def test_the_fixture_installer_refuses_an_unexpected_name_inside_the_sandbox(
    tmp_path: Path,
) -> None:
    """A sandbox destination is refused too, unless the test named it exactly."""
    shim = tmp_path / "shim"
    shim.mkdir()
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    record = tmp_path / "installs"
    record.write_text("", encoding="utf-8")
    _shim(shim, "sudo", 'exec "$@"\n')
    _shim(
        shim,
        "install",
        _fixture_installer_body(
            sandbox, record, (sandbox / "ld-musl-x86_64.so.1", sandbox / "awg")
        ),
    )
    source = tmp_path / "payload"
    source.write_bytes(_ELF_HEADER + b"\x00" * 8)
    destination = sandbox / "unexpected-name"

    result = subprocess.run(
        [str(shim / "sudo"), str(shim / "install"), "-m", "755", str(source), str(destination)],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 91, (result.returncode, result.stderr)
    assert "refusing out-of-fixture install destination" in result.stderr
    assert not destination.exists()
    assert list(sandbox.iterdir()) == [], "a refused install must create nothing"


@pytest.mark.parametrize("shape", ["symlink", "directory"])
def test_the_fixture_installer_refuses_a_non_regular_target(tmp_path: Path, shape: str) -> None:
    """A link writes through to its target and a directory redirects ``cp``."""
    shim = tmp_path / "shim"
    shim.mkdir()
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    record = tmp_path / "installs"
    record.write_text("", encoding="utf-8")
    cli = sandbox / "awg"
    _shim(shim, "sudo", 'exec "$@"\n')
    _shim(shim, "install", _fixture_installer_body(sandbox, record, (cli,)))
    source = tmp_path / "payload"
    source.write_bytes(_ELF_HEADER + b"\x00" * 8)
    escaped = tmp_path / "escaped"
    if shape == "symlink":
        escaped.write_bytes(b"original")
        cli.symlink_to(escaped)
    else:
        cli.mkdir()

    result = subprocess.run(
        [str(shim / "sudo"), str(shim / "install"), "-m", "755", str(source), str(cli)],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 92, (result.returncode, result.stderr)
    assert "refusing non-regular install destination" in result.stderr
    if shape == "symlink":
        assert escaped.read_bytes() == b"original"
    else:
        assert list(cli.iterdir()) == []


@pytest.mark.parametrize(
    ("behaviour", "expected_stderr"),
    [
        ("elf", None),
        ("empty", "yielded no bytes"),
        ("fail", "could not extract"),
        ("text", "is not an ELF binary"),
    ],
)
def test_the_extraction_signal_only_follows_verified_bytes(
    tmp_path: Path, behaviour: str, expected_stderr: str | None
) -> None:
    """The success line means "these bytes came out", not "this command was run"."""
    payload = _ELF_HEADER + b"\x00" * 8
    payload_path = tmp_path / "payload"
    payload_path.write_bytes(payload)
    docker_bodies = {
        "elf": f"cat {shlex.quote(str(payload_path))}\n",
        "empty": "exit 0\n",
        "fail": 'echo "Error response from daemon: no such image" >&2\nexit 1\n',
        "text": 'printf "404: Not Found"\n',
    }

    result = _run_extractor(tmp_path, docker_bodies[behaviour])

    if expected_stderr is None:
        assert result.returncode == 0, result.stderr
        assert (
            "Extracted /usr/local/bin/awg from example.invalid/qualification:test: "
            f"{len(payload)} bytes, sha256 {hashlib.sha256(payload).hexdigest()}"
        ) in result.stdout
        assert (tmp_path / "awg").read_bytes() == payload
        assert "REACHED-INSTALL" in result.stdout
        return

    assert result.returncode != 0
    assert "Extracted" not in result.stdout, "a failed extraction must not report success"
    assert "REACHED-INSTALL" not in result.stdout, "the step must stop before installing"
    assert expected_stderr in result.stderr


def test_a_reintroduced_literal_image_tag_fails_the_guard() -> None:
    """The regression must catch the literal, not merely happen to be green."""
    text = QUALIFICATION_WORKFLOW.read_text(encoding="utf-8")
    shipped = str(_load_reader().read_pins(REPO_ROOT)["base_image"])

    reintroduced = text.replace(
        'sudo docker run --rm --entrypoint cat "$QUALIFICATION_IMAGE"',
        f"sudo docker run --rm --entrypoint cat {shipped}",
        1,
    )
    assert reintroduced != text, "the extraction line the guard covers has moved"

    assert _literal_image_references(reintroduced) == [shipped]

    # A digest-pinned reference is a literal tag too, so it is caught as well.
    digest_pinned = f"{shipped}@sha256:{'0' * 64}"
    assert _literal_image_references(f"docker run {digest_pinned} true") == [digest_pinned]
