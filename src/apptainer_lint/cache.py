
import os
import hashlib
import time
import tempfile

from pathlib import Path
from urllib.request import urlopen


DEFAULT_TTL = 24 * 60 * 60


def get_cache_directory():

    override = os.getenv("APPTAINER_LINT_CACHE")

    if override:
        directory = Path(override).expanduser()

    else:
        directory = Path(
            os.getenv(
                "XDG_CACHE_HOME",
                str(Path.home() / ".cache")
            )
        ) / "apptainer-lint"

    directory.mkdir(
        parents=True,
        exist_ok=True
    )

    return directory


def get_cache_path(url):

    key = hashlib.sha256(
        url.encode("utf-8")
    ).hexdigest()

    return get_cache_directory() / key


def is_fresh(path, ttl=DEFAULT_TTL):

    if not path.is_file():
        return False

    age = time.time() - path.stat().st_mtime

    return age < ttl


def fetch(
    url,
    ttl=DEFAULT_TTL,
    refresh=False,
    offline=False
):

    path = get_cache_path(url)

    # Offline mode permits expired cache entries.
    if offline:

        if path.is_file():
            print(f"Offline cache hit: {url}")
            return path.read_bytes()

        raise FileNotFoundError(
            f"No cached repository index for {url}"
        )

    # Use an existing, unexpired cache entry.
    if not refresh and is_fresh(path, ttl):

        print(f"Cache hit: {url}")

        return path.read_bytes()

    # Download a new copy.
    print(f"Fetching: {url}")

    with urlopen(url, timeout=60) as response:
        data = response.read()

    # Write atomically so interrupted downloads
    # do not corrupt an existing cache entry.
    temp_path = None

    try:

        with tempfile.NamedTemporaryFile(
            dir=path.parent,
            delete=False
        ) as temp:

            temp_path = Path(temp.name)
            temp.write(data)

        os.replace(temp_path, path)

    finally:

        if temp_path is not None:
            temp_path.unlink(missing_ok=True)

    return data


def clear_cache():

    from apptainer_lint.package_db import clear_package_cache

    directory = get_cache_directory()

    removed = 0

    # Clear downloaded repository metadata.
    for path in directory.iterdir():

        if (
            path.is_file()
            and len(path.name) == 64
            and all(
                c in "0123456789abcdef"
                for c in path.name
            )
        ):

            path.unlink()

            removed += 1

    # Clear parsed SQLite package metadata.
    clear_package_cache()

    return removed
