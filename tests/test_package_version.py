"""Release-version consistency checks."""

from importlib.metadata import version

from adversarial_testing import __version__


def test_package_version_matches_distribution_metadata() -> None:
    assert __version__ == version("cached-adversarial-testing-system")
