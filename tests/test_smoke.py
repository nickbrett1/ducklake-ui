"""Smoke test: the src-layout package installs and imports cleanly."""


def test_package_imports():
    import ducklake_ui

    assert ducklake_ui.__version__
