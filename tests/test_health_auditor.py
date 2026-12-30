from scanner.health_auditor import HealthAuditor
from scanner.models import AuditStatus
from scanner.system import CommandResult
from tests.fakes import FakeRunner


def test_health_warns_when_arch_updates_are_pending() -> None:
    # Given
    runner = FakeRunner(
        available_commands={"pacman"},
        results={
            ("pacman", "-Qu"): CommandResult(0, "linux 6.1 -> 6.2\n", ""),
            ("pacman", "-Qtdq"): CommandResult(0, "unused-library\n", ""),
        },
    )

    # When
    findings = HealthAuditor(runner, reboot_required=False).audit()

    # Then
    assert findings[0].status is AuditStatus.WARNING
    assert findings[2].status is AuditStatus.WARNING


APT_KEPT_BACK = """Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following packages have been kept back:
  linux-image-rpi-v8 raspi-utils-core
0 upgraded, 0 newly installed, 0 to remove and 2 not upgraded.
"""

APT_UP_TO_DATE = """Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
"""

APT_PENDING = """Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following packages will be upgraded:
  curl libcurl4
2 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
Inst curl [8.14.1-2] (8.14.1-2+deb13u1 Debian-Security:13/stable-security [arm64])
Inst libcurl4 [8.14.1-2] (8.14.1-2+deb13u1 Debian-Security:13/stable-security [arm64])
Conf curl (8.14.1-2+deb13u1 Debian-Security:13/stable-security [arm64])
Conf libcurl4 (8.14.1-2+deb13u1 Debian-Security:13/stable-security [arm64])
"""


def _apt_runner(stdout: str, returncode: int = 0) -> FakeRunner:
    return FakeRunner(
        available_commands={"apt-get"},
        results={("apt-get", "--just-print", "upgrade"): CommandResult(returncode, stdout, "")},
    )


def test_apt_progress_lines_are_not_counted_as_updates() -> None:
    # Given an up-to-date Debian system, whose dry run still prints status lines
    runner = _apt_runner(APT_UP_TO_DATE)

    # When
    findings = HealthAuditor(runner, reboot_required=False).audit()

    # Then
    assert findings[0].status is AuditStatus.PASS
    assert findings[0].details == "0 package updates are pending."


def test_apt_counts_each_package_to_install() -> None:
    # Given
    runner = _apt_runner(APT_PENDING)

    # When
    findings = HealthAuditor(runner, reboot_required=False).audit()

    # Then
    assert findings[0].status is AuditStatus.WARNING
    assert findings[0].details == "2 package updates are pending."


def test_apt_kept_back_packages_are_pending_and_need_full_upgrade() -> None:
    # Given packages that `apt-get upgrade` holds back, such as a new kernel
    runner = _apt_runner(APT_KEPT_BACK)

    # When
    findings = HealthAuditor(runner, reboot_required=False).audit()

    # Then
    assert findings[0].status is AuditStatus.WARNING
    assert findings[0].details == "2 package updates are pending (2 kept back)."
    assert findings[0].remediation is not None
    assert "full-upgrade" in findings[0].remediation


def test_update_check_that_fails_is_an_error_not_a_pass() -> None:
    # Given a dry run that did not finish (for example, it timed out)
    runner = _apt_runner("", returncode=124)

    # When
    findings = HealthAuditor(runner, reboot_required=False).audit()

    # Then
    assert findings[0].status is AuditStatus.ERROR
