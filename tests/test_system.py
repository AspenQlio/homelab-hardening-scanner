import sys

from scanner.system import SystemCommandRunner


def test_command_that_times_out_returns_an_error_instead_of_raising() -> None:
    # Given
    runner = SystemCommandRunner(timeout_seconds=0.2)

    # When
    result = runner.run((sys.executable, "-c", "import time; time.sleep(5)"))

    # Then
    assert result.returncode == SystemCommandRunner.TIMEOUT_RETURNCODE
    assert "timed out" in result.stderr


def test_missing_executable_returns_an_error_instead_of_raising() -> None:
    # Given
    runner = SystemCommandRunner()

    # When
    result = runner.run(("homelab-scanner-command-that-does-not-exist",))

    # Then
    assert result.returncode != 0
    assert result.stderr


def test_default_timeout_allows_slow_package_managers() -> None:
    # apt-get --just-print upgrade takes about 12 s on a Raspberry Pi 3.
    assert SystemCommandRunner().timeout_seconds >= 30
