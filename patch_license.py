#!/usr/bin/env python3
"""Remove LunaLauncher's Microsoft-account / game-ownership gates (Windows x64).

Tested against LunaLauncher 12.0.0-20261219 (ClassicUI):
  * lunalauncher.exe
  * lunalauncher-cli.exe

The tool patches only the local launcher binaries. It never touches Minecraft
itself, user data, or network services. Originals are backed up before the
first modification and can be restored with --restore.

Usage:
    python patch_license.py --check
    python patch_license.py --apply
    python patch_license.py --restore
    python patch_license.py --apply --launcher-dir "E:\\LunaLauncher"

Requires Python 3.9+ and no third-party packages.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import string
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

TOOL_VERSION = "1.0.0"

# Version string embedded in the binaries as "LunaLauncher/<version>".
_VERSION_RE = re.compile(rb"LunaLauncher/([0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z._-]+)?)")

BINARY_ORDER = ("lunalauncher.exe", "lunalauncher-cli.exe")
MAIN_BINARY = "lunalauncher.exe"

# ---------------------------------------------------------------------------
# Patch definitions (reference data for the tested build)
#
# Patching no longer looks entries up by version; sites are located at runtime
# by signature (see resolve_sites). This table is kept as documentation of the
# original 12.0.0-20261219 layout.
#   any_account          : bool AccountList::anyAccountIsValid() -> return true
#   can_add_offline      : bool AccountList::canAddOfflineAccount() -> return true
#   create_offline_gate  : inline gate in AccountList::createOfflineAccount();
#                          (rva, original bytes, jump target)
#   decide_launch_mode   : LaunchController::decideLaunchMode(); (rva, original
#                          bytes, function epilogue rva). Replaced with code that
#                          keeps the requested Normal/Offline mode and returns
#                          LaunchDecision::Continue without ownership checks.
# ---------------------------------------------------------------------------
TARGETS: Dict[str, Dict[str, Dict[str, tuple]]] = {
    "12.0.0-20261219": {
        "lunalauncher.exe": {
            "any_account": (
                0x1D2CB0,
                bytes.fromhex("48895c241048896c2418565741564881ecb0000000"),
            ),
            "can_add_offline": (0x1D3060, bytes.fromhex("40534883ec20488bd9")),
            "create_offline_gate": (
                0x1D3472,
                bytes.fromhex("e8b9cff5ff84c0757e"),
                0x1D34F9,
            ),
            "decide_launch_mode": (
                0x17C0C0,
                bytes.fromhex("ff1582faab004c8b7838488b9610010000"),
                0x17C411,
            ),
        },
        "lunalauncher-cli.exe": {
            "any_account": (
                0x1D2CA0,
                bytes.fromhex("48895c241048896c2418565741564881ecb0000000"),
            ),
            "can_add_offline": (0x1D3050, bytes.fromhex("40534883ec20488bd9")),
            "create_offline_gate": (
                0x1D3462,
                bytes.fromhex("e8b9cff5ff84c0757e"),
                0x1D34E9,
            ),
            "decide_launch_mode": (
                0x17C0B0,
                bytes.fromhex("ff158afaab004c8b7838488b9610010000"),
                0x17C401,
            ),
        },
    },
}

RET_TRUE = bytes.fromhex("b001c3")  # mov al, 1 ; ret


class PatchError(RuntimeError):
    """Raised when a binary cannot be safely patched or restored."""


@dataclass(frozen=True)
class Section:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_offset: int


@dataclass(frozen=True)
class PatchSite:
    name: str
    rva: int
    original: bytes
    patched: bytes


@dataclass(frozen=True)
class FilePlan:
    filename: str
    path: Path
    version: str
    sites: Tuple[PatchSite, ...]
    states: Dict[str, str]

    @property
    def state(self) -> str:
        values = set(self.states.values())
        if values == {"patched"}:
            return "patched"
        if values == {"original"}:
            return "original"
        if values == {"unknown"}:
            return "unknown"
        return "partial"


# ---------------------------------------------------------------------------
# PE helpers
# ---------------------------------------------------------------------------

def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def parse_sections(data: bytes) -> Sequence[Section]:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PatchError("file is not a PE executable (missing MZ header)")
    pe_offset = _u32(data, 0x3C)
    if data[pe_offset : pe_offset + 4] != b"PE\0\0":
        raise PatchError("file is not a PE executable (missing PE signature)")

    coff = pe_offset + 4
    machine = _u16(data, coff)
    if machine != 0x8664:
        raise PatchError(f"unsupported PE machine 0x{machine:04x} (Windows x64 expected)")
    section_count = _u16(data, coff + 2)
    optional_size = _u16(data, coff + 16)
    optional = coff + 20
    if _u16(data, optional) != 0x20B:
        raise PatchError("unsupported PE optional header (PE32+ expected)")

    sections: List[Section] = []
    table = optional + optional_size
    for index in range(section_count):
        entry = table + index * 40
        name = data[entry : entry + 8].rstrip(b"\0").decode("ascii", "replace")
        virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from("<IIII", data, entry + 8)
        sections.append(Section(name, virtual_size, virtual_address, raw_size, raw_offset))
    return sections


def read_at(data: bytes, sections: Sequence[Section], rva: int, length: int) -> bytes:
    for section in sections:
        size = max(section.virtual_size, section.raw_size)
        if section.virtual_address <= rva < section.virtual_address + size:
            delta = rva - section.virtual_address
            if delta + length > section.raw_size:
                raise PatchError(f"RVA 0x{rva:x} is not backed by file data")
            offset = section.raw_offset + delta
            if offset + length > len(data):
                raise PatchError(f"RVA 0x{rva:x} points past end of file")
            return data[offset : offset + length]
    raise PatchError(f"RVA 0x{rva:x} is outside all sections")


def write_at(buf: bytearray, sections: Sequence[Section], rva: int, payload: bytes) -> None:
    for section in sections:
        size = max(section.virtual_size, section.raw_size)
        if section.virtual_address <= rva < section.virtual_address + size:
            delta = rva - section.virtual_address
            if delta + len(payload) > section.raw_size:
                raise PatchError(f"RVA 0x{rva:x} is not backed by file data")
            offset = section.raw_offset + delta
            if offset + len(payload) > len(buf):
                raise PatchError(f"RVA 0x{rva:x} points past end of file")
            buf[offset : offset + len(payload)] = payload
            return
    raise PatchError(f"RVA 0x{rva:x} is outside all sections")


def detect_version(data: bytes) -> Optional[str]:
    match = _VERSION_RE.search(data)
    if not match:
        return None
    return match.group(1).decode("ascii", "replace")


# ---------------------------------------------------------------------------
# Patch construction
# ---------------------------------------------------------------------------

def _build_mode_stub(patch_rva: int, epilogue_rva: int) -> bytes:
    """Return the replacement for LaunchController::decideLaunchMode.

    It preserves the original handling of "no account / demo launch" performed
    before patch_rva, then honours the requested Offline and enhanced-offline
    flags and returns LaunchDecision::Continue (1). No ownership check runs.
    """
    code = bytes.fromhex(
        "8b86d0000000"        # mov eax, [rsi+0D0h]              ; m_wantedLaunchMode
        "83f801"              # cmp eax, 1                       ; Offline?
        "b900000000"          # mov ecx, 0
        "0f44c8"              # cmove ecx, eax
        "80be4a01000000"      # cmp byte ptr [rsi+14Ah], 0       ; m_forceLocalYggdrasil
        "b800000000"          # mov eax, 0
        "0f45c8"              # cmovne ecx, eax
        "898ed4000000"        # mov [rsi+0D4h], ecx              ; m_actualLaunchMode
        "b801000000"          # mov eax, 1                       ; Continue
    )
    jump_from = patch_rva + len(code) + 5
    return code + b"\xe9" + struct.pack("<i", epilogue_rva - jump_from)


# ---------------------------------------------------------------------------
# Signature-based site resolution
#
# The launcher version is no longer used to gate patching. Sites are located
# directly from the instruction bytes. Relative call/jump/RIP displacements are
# wildcarded so small rebuilds keep matching.
# ---------------------------------------------------------------------------

_ANY_SIG = bytes.fromhex("48895c241048896c2418565741564881ecb0000000")
_CAN_SIG = bytes.fromhex("40534883ec20488bd9")

_GATE_ORIGINAL_RE = re.compile(
    rb"\xe8....\x84\xc0\x75.\x48\x8b.\x60\x48\x8b.\x68\x48\xc1\xe1\x04\x48\x03\xc8", re.S
)
_GATE_PATCHED_RE = re.compile(
    rb"\xe9....\x84\xc0\x75.\x48\x8b.\x60\x48\x8b.\x68\x48\xc1\xe1\x04\x48\x03\xc8", re.S
)
_DECIDE_ORIGINAL_RE = re.compile(
    rb"\xff\x15....\x4c\x8b\x78\x38\x48\x8b\x96\x10\x01\x00\x00", re.S
)
_DECIDE_PATCHED_PREFIX = bytes.fromhex("8b86d000000083f801b9000000000f44c880be4a01000000")
_DECIDE_EPILOGUE_SIG = bytes.fromhex(
    "488b9c24b00000004883c460415f415e415d415c5f5e5dc3"
)


def _find_all(data: bytes, pattern: bytes, start: int = 0, end: Optional[int] = None) -> List[int]:
    hits: List[int] = []
    index = data.find(pattern, start)
    while index != -1 and (end is None or index < end):
        hits.append(index)
        index = data.find(pattern, index + 1)
    return hits


def _offset_to_rva(sections: Sequence[Section], offset: int) -> int:
    for section in sections:
        if section.raw_offset <= offset < section.raw_offset + section.raw_size:
            return section.virtual_address + (offset - section.raw_offset)
    raise PatchError(f"file offset 0x{offset:x} is outside all sections")


def _patched_flag_sig(original: bytes) -> bytes:
    # Entry patches overwrite the first 3 bytes with "mov al, 1; ret"; the rest
    # of the original signature stays untouched.
    return RET_TRUE + original[3:]


def _flag_state(data: bytes, offset: int, original: bytes) -> str:
    if data[offset:offset + len(original)] == _patched_flag_sig(original):
        return "patched"
    if data[offset:offset + len(original)] == original:
        return "original"
    return "unknown"


def resolve_sites(
    data: bytes, sections: Sequence[Section]
) -> Tuple[Tuple[PatchSite, ...], Dict[str, str]]:
    """Locate the four patch sites by signature and classify their state."""
    gate_offsets = {m.start() for m in _GATE_ORIGINAL_RE.finditer(data)}
    gate_offsets |= {m.start() for m in _GATE_PATCHED_RE.finditer(data)}

    any_patched_sig = _patched_flag_sig(_ANY_SIG)
    can_patched_sig = _patched_flag_sig(_CAN_SIG)
    any_candidates = sorted(set(_find_all(data, _ANY_SIG)) | set(_find_all(data, any_patched_sig)))

    chain: Optional[Tuple[int, int, int]] = None
    for any_off in any_candidates:
        can_hits = _find_all(data, _CAN_SIG, any_off, any_off + 0x1000)
        can_hits += _find_all(data, can_patched_sig, any_off, any_off + 0x1000)
        for can_off in sorted(set(can_hits)):
            window = [g for g in gate_offsets if can_off < g < can_off + 0x1000]
            if window:
                chain = (any_off, can_off, min(window))
                break
        if chain is not None:
            break

    if chain is None:
        raise PatchError(
            "could not locate the account / offline-account check chain in this launcher build"
        )
    any_off, can_off, gate_off = chain

    any_rva = _offset_to_rva(sections, any_off)
    can_rva = _offset_to_rva(sections, can_off)
    gate_rva = _offset_to_rva(sections, gate_off)

    states: Dict[str, str] = {
        "anyAccountIsValid": _flag_state(data, any_off, _ANY_SIG),
        "canAddOfflineAccount": _flag_state(data, can_off, _CAN_SIG),
    }

    if _GATE_ORIGINAL_RE.match(data, gate_off):
        states["createOfflineAccount gate"] = "original"
        disp = struct.unpack_from("<b", data, gate_off + 8)[0]
        gate_target_rva = gate_rva + 9 + disp
        gate_patch = b"\xe9" + struct.pack("<i", gate_target_rva - (gate_rva + 5))
        gate_original = data[gate_off:gate_off + 9]
    elif _GATE_PATCHED_RE.match(data, gate_off):
        states["createOfflineAccount gate"] = "patched"
        gate_patch = b""
        gate_original = b""
    else:
        raise PatchError("unexpected bytes at createOfflineAccount gate")

    decide_candidates = sorted(
        {m.start() for m in _DECIDE_ORIGINAL_RE.finditer(data)}
        | set(_find_all(data, _DECIDE_PATCHED_PREFIX))
    )
    chosen: Optional[Tuple[int, int]] = None
    for decide_off in decide_candidates:
        epilogue_off = data.find(_DECIDE_EPILOGUE_SIG, decide_off, decide_off + 0x800)
        if epilogue_off != -1:
            chosen = (decide_off, epilogue_off)
            break
    if chosen is None:
        raise PatchError("could not locate LaunchController::decideLaunchMode in this launcher build")
    decide_off, epilogue_off = chosen

    decide_rva = _offset_to_rva(sections, decide_off)
    epilogue_rva = _offset_to_rva(sections, epilogue_off)
    stub = _build_mode_stub(decide_rva, epilogue_rva)

    if _DECIDE_ORIGINAL_RE.match(data, decide_off):
        states["decideLaunchMode"] = "original"
    elif data[decide_off:decide_off + len(stub)] == stub:
        states["decideLaunchMode"] = "patched"
    else:
        states["decideLaunchMode"] = "unknown"

    sites = (
        PatchSite("anyAccountIsValid", any_rva, _ANY_SIG, RET_TRUE),
        PatchSite("canAddOfflineAccount", can_rva, _CAN_SIG, RET_TRUE),
        PatchSite("createOfflineAccount gate", gate_rva, gate_original, gate_patch),
        PatchSite("decideLaunchMode", decide_rva, b"", stub),
    )
    return sites, states


def make_plan(filename: str, path: Path) -> FilePlan:
    data = path.read_bytes()
    version = detect_version(data) or "unknown"
    sections = parse_sections(data)
    sites, states = resolve_sites(data, sections)
    return FilePlan(filename, path, version, sites, states)


# ---------------------------------------------------------------------------
# Filesystem helpers
# ---------------------------------------------------------------------------

def atomic_write(path: Path, data: bytes) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if path.exists():
            shutil.copystat(path, tmp_path)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def backup_file(backup_root: Path, version: str, filename: str) -> Path:
    return backup_root / version / f"{filename}.orig"


def ensure_original_backup(plan: FilePlan, backup_root: Path) -> Path:
    backup = backup_file(backup_root, plan.version, plan.filename)
    backup.parent.mkdir(parents=True, exist_ok=True)

    if backup.exists():
        backup_data = backup.read_bytes()
        try:
            backup_sections = parse_sections(backup_data)
            _, backup_states = resolve_sites(backup_data, backup_sections)
        except PatchError as exc:
            raise PatchError(f"existing backup {backup} is unreadable: {exc}") from exc
        if set(backup_states.values()) == {"original"}:
            return backup
        raise PatchError(
            f"existing backup {backup} does not contain the expected original bytes; "
            "move it away or pass a different --backup-dir"
        )

    shutil.copy2(plan.path, backup)
    # Validate the copy before relying on it.
    backup_data = backup.read_bytes()
    backup_sections = parse_sections(backup_data)
    _, states = resolve_sites(backup_data, backup_sections)
    if set(states.values()) != {"original"}:
        raise PatchError(f"backup verification failed for {backup}")
    return backup


def apply_plan(plan: FilePlan, backup_root: Path) -> None:
    if plan.state == "patched":
        print(f"  already patched: {plan.path}")
        return
    if plan.state not in ("original",):
        details = ", ".join(f"{name}={state}" for name, state in plan.states.items())
        raise PatchError(
            f"{plan.filename}: binary has mixed or unrecognized patch state ({details}); "
            "restore the original file before applying"
        )

    backup = ensure_original_backup(plan, backup_root)
    print(f"  backup: {backup}")

    data = plan.path.read_bytes()
    sections = parse_sections(data)
    buf = bytearray(data)
    for site in plan.sites:
        write_at(buf, sections, site.rva, site.patched)

    # Verify in memory before touching the file on disk.
    if set(resolve_sites(bytes(buf), sections)[1].values()) != {"patched"}:
        raise PatchError(f"{plan.filename}: internal verification failed; file left unchanged")

    atomic_write(plan.path, bytes(buf))

    # Verify from disk after the atomic replace.
    written = plan.path.read_bytes()
    written_sections = parse_sections(written)
    if set(resolve_sites(written, written_sections)[1].values()) != {"patched"}:
        raise PatchError(f"{plan.filename}: post-write verification failed")

    print(f"  patched: {plan.path}")


# ---------------------------------------------------------------------------
# Launcher discovery and process checks
# ---------------------------------------------------------------------------

def find_launcher_dir(explicit: Optional[Path]) -> Path:
    if explicit is not None:
        path = Path(explicit).expanduser()
        if not (path / MAIN_BINARY).is_file():
            raise PatchError(f"{MAIN_BINARY} was not found in {path}")
        return path.resolve()

    candidates: List[Path] = []

    env_dir = os.environ.get("LUNA_LAUNCHER_DIR")
    if env_dir:
        candidates.append(Path(env_dir))

    candidates.append(Path.cwd())
    here = Path(__file__).resolve().parent
    candidates.extend([here, here.parent])

    local_appdata = os.environ.get("LOCALAPPDATA")
    if local_appdata:
        candidates.extend(
            [
                Path(local_appdata) / "Programs" / "LunaLauncher",
                Path(local_appdata) / "LunaLauncher",
            ]
        )
    for variable in ("PROGRAMFILES", "PROGRAMFILES(X86)"):
        program_files = os.environ.get(variable)
        if program_files:
            candidates.append(Path(program_files) / "LunaLauncher")
    appdata = os.environ.get("APPDATA")
    if appdata:
        candidates.append(Path(appdata) / "LunaLauncher")

    # Portable installs are commonly placed at <drive>:\LunaLauncher.
    for letter in string.ascii_uppercase:
        candidates.append(Path(f"{letter}:\\LunaLauncher"))

    seen = set()
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        if (resolved / MAIN_BINARY).is_file():
            return resolved

    raise PatchError(
        "could not find LunaLauncher. Pass --launcher-dir \"C:\\path\\to\\LunaLauncher\" "
        "or set LUNA_LAUNCHER_DIR."
    )


def running_launcher_processes() -> List[str]:
    if os.name != "nt":
        return []
    running: List[str] = []
    for image in BINARY_ORDER:
        try:
            result = subprocess.run(
                ["tasklist", "/FI", f"IMAGENAME eq {image}", "/NH"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if image.lower() in result.stdout.lower():
            running.append(image)
    return running


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def print_report(plans: Sequence[FilePlan]) -> None:
    for plan in plans:
        counts = {state: sum(1 for value in plan.states.values() if value == state) for state in set(plan.states.values())}
        summary = ", ".join(f"{state}={count}" for state, count in sorted(counts.items()))
        print(f"  [{plan.state:8}] {plan.filename}  (version {plan.version}; {summary})")
        if plan.state in ("partial", "unknown"):
            for name, state in plan.states.items():
                if state != plan.state:
                    print(f"      - {name}: {state}")


def cmd_check(launcher_dir: Path) -> int:
    plans: List[FilePlan] = []
    for filename in BINARY_ORDER:
        path = launcher_dir / filename
        if not path.is_file():
            print(f"  [missing ] {filename}")
            continue
        plans.append(make_plan(filename, path))

    if not plans:
        raise PatchError(f"no LunaLauncher binaries found in {launcher_dir}")

    print(f"Launcher directory: {launcher_dir}")
    print_report(plans)

    if any(plan.state != "patched" for plan in plans):
        print("Run with --apply to patch. Use --restore to restore backups.")
    return 0


def cmd_apply(launcher_dir: Path, backup_root: Path, dry_run: bool) -> int:
    plans: List[FilePlan] = []
    for filename in BINARY_ORDER:
        path = launcher_dir / filename
        if not path.is_file():
            print(f"  [skip] {filename} not found")
            continue
        plans.append(make_plan(filename, path))

    if not plans:
        raise PatchError(f"no LunaLauncher binaries found in {launcher_dir}")

    print(f"Launcher directory: {launcher_dir}")
    print_report(plans)

    # Refuse before changing anything if a file is in an unexpected state.
    for plan in plans:
        if plan.state not in ("original", "patched"):
            details = ", ".join(f"{name}={state}" for name, state in plan.states.items())
            raise PatchError(
                f"{plan.filename}: unexpected patch state ({details}); restore the original file first"
            )

    if dry_run:
        for plan in plans:
            if plan.state == "original":
                target = backup_file(backup_root, plan.version, plan.filename)
                print(f"  would back up {plan.filename} -> {target}")
                print(f"  would patch {plan.path}")
            else:
                print(f"  already patched: {plan.path}")
        print("Dry run: nothing written.")
        return 0

    for plan in plans:
        apply_plan(plan, backup_root)

    print(f"Done. Backups are under: {backup_root}")
    return 0


def find_backup_for(backup_root: Path, filename: str, version: Optional[str]) -> Optional[Path]:
    if version:
        preferred = backup_file(backup_root, version, filename)
        if preferred.is_file():
            return preferred
    matches = sorted(backup_root.glob(f"*/{filename}.orig"))
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        listing = ", ".join(str(path) for path in matches)
        raise PatchError(f"multiple backups found for {filename}: {listing}; pass --backup-dir")
    return None


def cmd_restore(launcher_dir: Path, backup_root: Path) -> int:
    if not backup_root.is_dir():
        raise PatchError(f"backup directory does not exist: {backup_root}")

    restored = 0
    for filename in BINARY_ORDER:
        path = launcher_dir / filename
        version = None
        if path.is_file():
            version = detect_version(path.read_bytes())
        backup = find_backup_for(backup_root, filename, version)
        if backup is None:
            print(f"  [skip] no backup found for {filename}")
            continue

        data = backup.read_bytes()

        # Validate the backup before overwriting the live file (signature based;
        # works for any launcher version we can recognise).
        try:
            backup_sections = parse_sections(data)
            _, backup_states = resolve_sites(data, backup_sections)
        except PatchError as exc:
            print(f"  [warn] could not validate backup {backup}: {exc}")
        else:
            if set(backup_states.values()) != {"original"}:
                raise PatchError(f"backup {backup} does not contain the expected original bytes")

        atomic_write(path, data)
        print(f"  restored: {path} <- {backup}")
        restored += 1

    if restored == 0:
        raise PatchError(f"no backups were restored from {backup_root}")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="patch_license.py",
        description=(
            "Remove LunaLauncher's Microsoft-account / Minecraft-ownership gates "
            "from local Windows x64 binaries."
        ),
        epilog=(
            "Without --apply or --restore the tool only reports the current status. "
            "Close LunaLauncher before patching or restoring."
        ),
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="show patch status (default)")
    group.add_argument("--apply", action="store_true", help="back up and patch the launcher")
    group.add_argument("--restore", action="store_true", help="restore binaries from backups")
    parser.add_argument("--dry-run", action="store_true", help="with --apply: show actions without writing")
    parser.add_argument("--launcher-dir", type=Path, help="LunaLauncher installation directory")
    parser.add_argument(
        "--backup-dir",
        type=Path,
        help="backup root (default: <launcher-dir>/license-patch-backup)",
    )
    parser.add_argument("--force", action="store_true", help="skip the running-process check")
    parser.add_argument(
        "--pause",
        action="store_true",
        help="wait for Enter before exiting (also automatic for double-click runs)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {TOOL_VERSION} (signature-based; patch sites are located at runtime)",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    action = "restore" if args.restore else "apply" if args.apply else "check"

    try:
        launcher_dir = find_launcher_dir(args.launcher_dir)
        backup_root = (args.backup_dir or (launcher_dir / "license-patch-backup")).resolve()

        if action in ("apply", "restore") and not args.force:
            running = running_launcher_processes()
            if running:
                raise PatchError(
                    "LunaLauncher is running (" + ", ".join(running) + "). "
                    "Close it completely and retry, or pass --force."
                )

        if action == "check":
            return cmd_check(launcher_dir)
        if action == "restore":
            print(f"Launcher directory: {launcher_dir}")
            print(f"Backup directory:   {backup_root}")
            return cmd_restore(launcher_dir, backup_root)
        return cmd_apply(launcher_dir, backup_root, args.dry_run)
    except PatchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except (struct.error, IndexError) as exc:
        print(f"error: malformed or unsupported executable: {exc}", file=sys.stderr)
        return 1
    except PermissionError as exc:
        print(f"error: permission denied: {exc}", file=sys.stderr)
        print("Close the launcher and try running the terminal as administrator.", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def _should_pause(argv: Sequence[str]) -> bool:
    if "--pause" in argv:
        return True
    if argv:
        return False
    # No arguments usually means the .py file was double-clicked. Keep the
    # console open so the report (or an error) stays readable. Do not pause
    # when stdin/stdout are redirected (CI, pipes, services).
    try:
        return bool(
            sys.stdin is not None
            and sys.stdin.isatty()
            and sys.stdout is not None
            and sys.stdout.isatty()
        )
    except (AttributeError, ValueError, OSError):
        return False


def _run() -> int:
    argv = sys.argv[1:]
    try:
        code = main(argv)
    except KeyboardInterrupt:
        print("\nAborted by user.", file=sys.stderr)
        code = 130
    except Exception:
        import traceback

        traceback.print_exc()
        code = 1
    finally:
        if _should_pause(argv):
            try:
                input("\nPress Enter to close...")
            except (EOFError, KeyboardInterrupt):
                print()

    return code


if __name__ == "__main__":
    raise SystemExit(_run())
