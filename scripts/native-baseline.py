"""Check native compiler inputs and report the CMake compiler identities."""

import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Final

BASELINE_OPTIONS: Final = frozenset({"-m64", "-march=x86-64", "-mtune=generic"})
OPAQUE_OPTIONS: Final = ("@", "-Xclang", "-Xassembler", "-Wa,", "-specs", "--config", "/clang:")


def check_flags(name: str, args: list[str]) -> None:
    for arg in args:
        machine_flag = arg.startswith("-m") and not arg.startswith("-mno-")
        if (
            (machine_flag and arg not in BASELINE_OPTIONS)
            or arg.startswith(OPAQUE_OPTIONS)
            or (arg.lower().startswith("/arch:") and arg.lower() != "/arch:sse2")
        ):
            sys.exit(
                f"error: {name} contains {arg!r}, incompatible with the x86-64 "
                "baseline; remove the architecture/feature option and retry",
            )


def compiler_command(name: str, default: str = "") -> list[str]:
    value = os.environ.get(name) or default
    return [value] if Path(value).is_file() else shlex.split(value)


def cmake_inputs(arch: str) -> None:
    paths: list[str] = []
    identities: list[tuple[list[str], str, int, str]] = []
    if arch == "x86_64":
        for name in ("CFLAGS", "CXXFLAGS", "LDFLAGS"):
            check_flags(name, shlex.split(os.environ.get(name, "")))
    for name, default in (("CC", "cc"), ("CXX", "c++")):
        command = compiler_command(name, default)
        if arch == "x86_64":
            check_flags(name, command[1:])
        executable = shutil.which(command[0])
        if executable is None:
            identities.append((command, "", 0, ""))
            continue
        real_path = os.path.realpath(executable)
        paths.extend((os.path.abspath(executable), real_path))
        result = subprocess.run(
            [*command, "--version"], capture_output=True, check=False, timeout=10,
        )
        version = result.stdout.decode(errors="replace")
        identities.append((command, real_path, os.stat(real_path).st_mtime_ns, version))
    print(json.dumps(identities))
    for path in dict.fromkeys(paths):
        print(path)


def check_cmake_commands(database: Path) -> None:
    commands: list[dict[str, str]] = json.loads(database.read_text(encoding="utf-8"))
    for entry in commands:
        flags = shlex.split(entry["command"])[1:]
        check_flags(entry["file"], flags)
        if "-march=x86-64" not in flags or "-mtune=generic" not in flags:
            sys.exit(f"error: CMake omitted x86-64 baseline flags for {entry['file']}")


def check_bridge() -> None:
    target = os.environ["TARGET"]
    kind = "HOST" if target == os.environ["HOST"] else "TARGET"
    suffix = target.replace("-", "_").replace(".", "_")
    shell_escaped = os.environ.get("CC_SHELL_ESCAPED_FLAGS") not in (None, "", "0", "false", "no")
    for base in ("CPPFLAGS", "CXXFLAGS", "CXX"):
        names = (f"{base}_{target}", f"{base}_{suffix}", f"{kind}_{base}", base)
        for name in names:
            if name not in os.environ:
                continue
            value = os.environ[name]
            if base == "CXX":
                # cc-rs uses whitespace splitting for compiler commands unless the entire path exists.
                if not Path(value.strip()).is_file():
                    check_flags(name, value.split()[1:])
                break
            check_flags(name, shlex.split(value) if shell_escaped else value.split())


if __name__ == "__main__":
    try:
        match sys.argv[1:]:
            case ["cmake", arch]:
                cmake_inputs(arch)
            case ["cmake-commands", path]:
                check_cmake_commands(Path(path))
            case ["bridge"]:
                check_bridge()
            case _:
                sys.exit("usage: native-baseline.py cmake ARCH | cmake-commands FILE | bridge")
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        sys.exit(f"error: cannot inspect native compiler inputs: {error}")
