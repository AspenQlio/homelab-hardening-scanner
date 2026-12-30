"""Safe command execution boundary used by system auditors."""

import shutil
import subprocess
from dataclasses import dataclass
from typing import ClassVar, Protocol


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Captured result from a command without shell interpretation."""

    returncode: int
    stdout: str
    stderr: str


class CommandRunner(Protocol):
    """Capability required by auditors that inspect system commands."""

    def available(self, command: str) -> bool:
        """Reports whether an executable exists on PATH."""
        ...

    def run(self, command: tuple[str, ...]) -> CommandResult:
        """Executes an argument vector without invoking a shell."""
        ...


@dataclass(frozen=True, slots=True)
class SystemCommandRunner:
    """Subprocess adapter with bounded execution time."""

    TIMEOUT_RETURNCODE: ClassVar[int] = 124
    NOT_FOUND_RETURNCODE: ClassVar[int] = 127

    # apt-get --just-print upgrade takes about 12 s on a Raspberry Pi 3.
    timeout_seconds: float = 30.0

    def available(self, command: str) -> bool:
        """Reports whether an executable exists on PATH."""
        return shutil.which(command) is not None

    def run(self, command: tuple[str, ...]) -> CommandResult:
        """Executes an argument vector without invoking a shell.

        A command that times out or cannot start returns a failed result
        instead of raising, so one slow check never aborts the whole scan.
        """
        try:
            completed = subprocess.run(  # noqa: S603
                command,
                capture_output=True,
                check=False,
                text=True,
                timeout=self.timeout_seconds,
            )
        except subprocess.TimeoutExpired:
            return CommandResult(
                self.TIMEOUT_RETURNCODE,
                "",
                f"{command[0]} timed out after {self.timeout_seconds:g} s",
            )
        except OSError as error:
            return CommandResult(self.NOT_FOUND_RETURNCODE, "", f"{command[0]}: {error}")
        return CommandResult(completed.returncode, completed.stdout, completed.stderr)
