
from apptainer_lint.package_db import (
    connect,
    get_repository_id,
    package_exists,
    virtual_package_exists,
    get_package_versions,
    save_index
)


def test_direct_package_lookup(tmp_path, monkeypatch):

    monkeypatch.setenv(
        "APPTAINER_LINT_CACHE",
        str(tmp_path)
    )

    repository_id = save_index(
        "https://example.com/Packages.xz",
        "a" * 64,
        {
            "python3": [
                {
                    "Package": "python3",
                    "Version": "3.12"
                }
            ]
        }
    )

    with connect() as connection:

        assert package_exists(
            connection,
            "python3",
            {repository_id}
        )

        assert not package_exists(
            connection,
            "nonexistent-package",
            {repository_id}
        )

        assert package_exists(
            connection,
            "python3",
            {repository_id},
            "3.12"
        )

        assert not package_exists(
            connection,
            "python3",
            {repository_id},
            "3.13"
        )

        assert get_package_versions(
            connection,
            "python3",
            {repository_id}
        ) == ["3.12"]


def test_virtual_package_lookup(tmp_path, monkeypatch):

    monkeypatch.setenv(
        "APPTAINER_LINT_CACHE",
        str(tmp_path)
    )

    repository_id = save_index(
        "https://example.com/Packages.xz",
        "a" * 64,
        {
            "example-provider": [
                {
                    "Package": "example-provider",
                    "Version": "1.0",
                    "Provides": (
                        "virtual-example, "
                        "versioned-example (= 2.0)"
                    )
                }
            ]
        }
    )

    with connect() as connection:

        assert virtual_package_exists(
            connection,
            "virtual-example",
            {repository_id}
        )

        assert virtual_package_exists(
            connection,
            "versioned-example",
            {repository_id},
            "2.0"
        )

        assert not virtual_package_exists(
            connection,
            "versioned-example",
            {repository_id},
            "3.0"
        )


def test_repository_isolation(tmp_path, monkeypatch):

    monkeypatch.setenv(
        "APPTAINER_LINT_CACHE",
        str(tmp_path)
    )

    ubuntu22 = save_index(
        "https://example.com/jammy/Packages.xz",
        "a" * 64,
        {
            "python3": [
                {
                    "Package": "python3",
                    "Version": "3.10"
                }
            ]
        }
    )

    ubuntu24 = save_index(
        "https://example.com/noble/Packages.xz",
        "b" * 64,
        {
            "python3": [
                {
                    "Package": "python3",
                    "Version": "3.12"
                }
            ]
        }
    )

    with connect() as connection:

        assert not package_exists(
            connection,
            "python3",
            {ubuntu22},
            "3.12"
        )

        assert package_exists(
            connection,
            "python3",
            {ubuntu24},
            "3.12"
        )


def test_repository_cache_hit(tmp_path, monkeypatch):

    monkeypatch.setenv(
        "APPTAINER_LINT_CACHE",
        str(tmp_path)
    )

    url = "https://example.com/Packages.xz"

    checksum = "a" * 64

    repository_id = save_index(
        url,
        checksum,
        {}
    )

    assert get_repository_id(
        url,
        checksum
    ) == repository_id

    assert get_repository_id(
        url,
        "b" * 64
    ) is None
