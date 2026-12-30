"""OpenSSH server hardening checks."""

from dataclasses import dataclass
from pathlib import Path

from scanner.models import AuditFinding, AuditStatus
from scanner.system import CommandRunner

# Older OpenSSH releases print the deprecated alias.
_ALIASES = {"without-password": "prohibit-password"}
_MAX_INCLUDE_DEPTH = 8


@dataclass(frozen=True, slots=True)
class SSHAuditor:
    """Audits the effective sshd configuration.

    `sshd -T` is asked first: it resolves Include, Match and defaults exactly as
    the daemon does, but it needs root. Without it the files are read following
    sshd's rules: Include is expanded, the first value of a keyword wins and
    Match blocks are left out of the global settings.
    """

    runner: CommandRunner
    config_path: Path = Path("/etc/ssh/sshd_config")

    def audit(self) -> tuple[AuditFinding, ...]:
        """Returns root-login and password-authentication findings."""
        config = self._effective_config()
        if config is None:
            try:
                config = self._read(self.config_path, depth=0)
            except (FileNotFoundError, PermissionError) as error:
                return (
                    AuditFinding(
                        module="SSH",
                        check_name="Configuration readable",
                        status=AuditStatus.ERROR,
                        details=str(error),
                        remediation=(
                            "Run the scan with sudo, or install OpenSSH server if it is missing."
                        ),
                    ),
                )

        root_login = _normalize(config.get("permitrootlogin", "prohibit-password"))
        password_auth = _normalize(config.get("passwordauthentication", "yes"))
        return (
            AuditFinding(
                module="SSH",
                check_name="Root login disabled",
                status=AuditStatus.PASS if root_login == "no" else AuditStatus.FAIL,
                details=f"PermitRootLogin is {root_login}.",
                remediation="Set PermitRootLogin no." if root_login != "no" else None,
            ),
            AuditFinding(
                module="SSH",
                check_name="Key-only authentication",
                status=AuditStatus.PASS if password_auth == "no" else AuditStatus.FAIL,
                details=f"PasswordAuthentication is {password_auth}.",
                remediation="Set PasswordAuthentication no after testing SSH keys."
                if password_auth != "no"
                else None,
            ),
        )

    def _effective_config(self) -> dict[str, str] | None:
        if not self.runner.available("sshd"):
            return None
        result = self.runner.run(("sshd", "-T"))
        if result.returncode != 0 or not result.stdout.strip():
            return None
        config: dict[str, str] = {}
        for line in result.stdout.splitlines():
            key, separator, value = line.strip().partition(" ")
            if separator and key.lower() not in config:
                config[key.lower()] = value.strip().lower()
        return config

    def _read(self, path: Path, depth: int) -> dict[str, str]:
        config: dict[str, str] = {}
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            key, _, rest = line.replace("=", " ", 1).partition(" ")
            keyword = key.lower()
            value = rest.strip()
            if keyword == "match":
                break
            if keyword == "include":
                if depth < _MAX_INCLUDE_DEPTH:
                    for included in self._include_paths(value):
                        for name, setting in self._read(included, depth + 1).items():
                            _ = config.setdefault(name, setting)
                continue
            if value:
                _ = config.setdefault(keyword, value.split()[0].lower())
        return config

    def _include_paths(self, patterns: str) -> list[Path]:
        paths: list[Path] = []
        for pattern in patterns.split():
            base = Path(pattern)
            if base.is_absolute():
                matches = sorted(Path(base.anchor).glob(str(base.relative_to(base.anchor))))
            else:
                matches = sorted(self.config_path.parent.glob(pattern))
            paths.extend(match for match in matches if match.is_file())
        return paths


def _normalize(value: str) -> str:
    return _ALIASES.get(value, value)
