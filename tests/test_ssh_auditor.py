from pathlib import Path

from scanner.models import AuditStatus
from scanner.ssh_auditor import SSHAuditor
from scanner.system import CommandResult
from tests.fakes import FakeRunner


def _by_check(auditor: SSHAuditor) -> dict[str, tuple[AuditStatus, str]]:
    return {f.check_name: (f.status, f.details) for f in auditor.audit()}


def test_effective_configuration_from_sshd_is_preferred(tmp_path: Path) -> None:
    # Given a main file without directives and sshd reporting the merged result
    config = tmp_path / "sshd_config"
    _ = config.write_text("Include /etc/ssh/sshd_config.d/*.conf\n", encoding="utf-8")
    runner = FakeRunner(
        available_commands={"sshd"},
        results={
            ("sshd", "-T"): CommandResult(
                0, "permitrootlogin without-password\npasswordauthentication no\n", ""
            )
        },
    )

    # When
    checks = _by_check(SSHAuditor(runner, config))

    # Then
    assert checks["Key-only authentication"][0] is AuditStatus.PASS
    assert checks["Root login disabled"][1] == "PermitRootLogin is prohibit-password."


def test_included_drop_in_files_are_read(tmp_path: Path) -> None:
    # Given Debian's layout: the hardening lives in sshd_config.d
    (tmp_path / "sshd_config.d").mkdir()
    _ = (tmp_path / "sshd_config.d" / "00-hardening.conf").write_text(
        "PasswordAuthentication no\nPermitRootLogin no\n", encoding="utf-8"
    )
    config = tmp_path / "sshd_config"
    _ = config.write_text("Include sshd_config.d/*.conf\n", encoding="utf-8")

    # When sshd -T is not available
    checks = _by_check(SSHAuditor(FakeRunner(), config))

    # Then
    assert checks["Key-only authentication"][0] is AuditStatus.PASS
    assert checks["Root login disabled"][0] is AuditStatus.PASS


def test_first_value_wins_like_sshd(tmp_path: Path) -> None:
    # Given
    config = tmp_path / "sshd_config"
    _ = config.write_text(
        "PasswordAuthentication no\nPasswordAuthentication yes\n", encoding="utf-8"
    )

    # When
    checks = _by_check(SSHAuditor(FakeRunner(), config))

    # Then
    assert checks["Key-only authentication"][0] is AuditStatus.PASS


def test_match_blocks_do_not_change_global_settings(tmp_path: Path) -> None:
    # Given a password exception for one user only
    config = tmp_path / "sshd_config"
    _ = config.write_text("Match User backup\n    PasswordAuthentication no\n", encoding="utf-8")

    # When
    checks = _by_check(SSHAuditor(FakeRunner(), config))

    # Then the global default (yes) still applies
    assert checks["Key-only authentication"][0] is AuditStatus.FAIL


def test_sshd_failure_falls_back_to_the_files(tmp_path: Path) -> None:
    # Given sshd -T fails (for example, without root)
    config = tmp_path / "sshd_config"
    _ = config.write_text("PasswordAuthentication no\n", encoding="utf-8")
    runner = FakeRunner(available_commands={"sshd"})

    # When
    checks = _by_check(SSHAuditor(runner, config))

    # Then
    assert checks["Key-only authentication"][0] is AuditStatus.PASS
