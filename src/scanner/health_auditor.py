"""Operating-system update and reboot checks."""

import re
from dataclasses import dataclass

from scanner.models import AuditFinding, AuditStatus
from scanner.system import CommandRunner

_APT_SUMMARY = re.compile(r"^(\d+) upgraded, .* and (\d+) not upgraded\.$", re.MULTILINE)


@dataclass(frozen=True, slots=True)
class UpdateCheck:
    """Pending updates found by the package manager, or why they could not be checked."""

    pending: int = 0
    kept_back: int = 0
    error: str | None = None


@dataclass(frozen=True, slots=True)
class HealthAuditor:
    """Audits pending updates on Arch and Debian-family systems."""

    runner: CommandRunner
    reboot_required: bool

    def audit(self) -> tuple[AuditFinding, ...]:
        """Returns update and reboot findings for the detected package manager."""
        orphaned = self._orphaned_packages()
        return (
            self._updates_finding(self._pending_updates()),
            AuditFinding(
                module="Health",
                check_name="Reboot required",
                status=AuditStatus.WARNING if self.reboot_required else AuditStatus.PASS,
                details="A reboot is required."
                if self.reboot_required
                else "No reboot marker exists.",
                remediation="Schedule a controlled reboot." if self.reboot_required else None,
            ),
            AuditFinding(
                module="Health",
                check_name="Orphaned packages",
                status=AuditStatus.WARNING if orphaned else AuditStatus.PASS,
                details=f"{len(orphaned)} orphaned packages were found.",
                remediation="Review and remove unneeded orphaned packages." if orphaned else None,
            ),
        )

    @staticmethod
    def _updates_finding(check: UpdateCheck) -> AuditFinding:
        if check.error is not None:
            return AuditFinding(
                module="Health",
                check_name="Pending updates",
                status=AuditStatus.ERROR,
                details=f"Pending updates could not be checked: {check.error}",
                remediation="Run the package manager by hand to see why it fails.",
            )
        details = f"{check.pending} package updates are pending"
        if check.kept_back:
            details += f" ({check.kept_back} kept back)"
        remediation = None
        if check.kept_back:
            remediation = (
                "Review and install pending updates; kept-back packages need `apt full-upgrade`."
            )
        elif check.pending:
            remediation = "Review and install pending updates."
        return AuditFinding(
            module="Health",
            check_name="Pending updates",
            status=AuditStatus.WARNING if check.pending else AuditStatus.PASS,
            details=f"{details}.",
            remediation=remediation,
        )

    def _pending_updates(self) -> UpdateCheck:
        if self.runner.available("pacman"):
            result = self.runner.run(("pacman", "-Qu"))
            lines = [line for line in result.stdout.splitlines() if line.strip()]
            # pacman -Qu exits with 1 when there is nothing to upgrade.
            if result.returncode not in (0, 1) or (result.returncode == 1 and lines):
                return UpdateCheck(error=_reason(result.stderr, result.returncode))
            return UpdateCheck(pending=len(lines))
        if self.runner.available("apt-get"):
            result = self.runner.run(("apt-get", "--just-print", "upgrade"))
            if result.returncode != 0:
                return UpdateCheck(error=_reason(result.stderr, result.returncode))
            to_install = sum(1 for line in result.stdout.splitlines() if line.startswith("Inst "))
            summary = _APT_SUMMARY.search(result.stdout)
            kept_back = int(summary.group(2)) if summary else 0
            return UpdateCheck(pending=to_install + kept_back, kept_back=kept_back)
        return UpdateCheck()

    def _orphaned_packages(self) -> tuple[str, ...]:
        if not self.runner.available("pacman"):
            return ()
        result = self.runner.run(("pacman", "-Qtdq"))
        return tuple(line for line in result.stdout.splitlines() if line.strip())


def _reason(stderr: str, returncode: int) -> str:
    lines = [line.strip() for line in stderr.splitlines() if line.strip()]
    return lines[-1] if lines else f"exit code {returncode}"
