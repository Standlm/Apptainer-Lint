
import gzip
import hashlib
import lzma
import re

from concurrent.futures import ThreadPoolExecutor

from apptainer_lint.cache import fetch
from apptainer_lint.diagnostics import Diagnostic
from apptainer_lint.dependencies import extract_packages
from apptainer_lint.shell import parse_commands
from apptainer_lint.resolvers.apt_sources import detect_sources

import sqlite3

from apptainer_lint.package_db import (
    connect,
    get_repository_id,
    save_index,
    package_exists,
    virtual_package_exists,
    get_package_versions
)

# =========================================================
# Configuration
# =========================================================

DEFAULT_ARCH = "amd64"

MAX_WORKERS = 4

UBUNTU_VERSIONS = {
    "14.04": "trusty",
    "16.04": "xenial",
    "18.04": "bionic",
    "20.04": "focal",
    "22.04": "jammy",
    "22.10": "kinetic",
    "23.04": "lunar",
    "23.10": "mantic",
    "24.04": "noble",
    "24.10": "oracular",
    "25.04": "plucky",
    "25.10": "questing",
    "26.04": "resolute",
}

DEBIAN_VERSIONS = {
    "8": "jessie",
    "9": "stretch",
    "10": "buster",
    "11": "bullseye",
    "12": "bookworm",
    "13": "trixie",
    "14": "forky",
}

PACKAGE_PATTERN = re.compile(
    r"[a-z0-9][a-z0-9+.-]*"
    r"(?:=[a-zA-Z0-9.+:~_-]+)?"
)

PACKAGE_FIELDS = {
    "Package",
    "Version",
    "Architecture",
    "Depends",
    "Pre-Depends",
    "Recommends",
    "Suggests",
    "Provides",
    "Conflicts",
    "Breaks",
    "Replaces",
    "Multi-Arch",
}

REPOSITORY_ERRORS = (
    OSError,
    ValueError,
    EOFError,
    lzma.LZMAError,
)


# =========================================================
# Distribution and release identification
# =========================================================

def get_codename(distribution, version):

    if not distribution or not version:
        raise ValueError(
            "Unable to determine distribution or version"
        )

    distribution = distribution.lower()
    version = version.lower()

    # Remove common Docker image variant suffixes.
    version = re.sub(
        r"-(slim|minimal)$",
        "",
        version
    )

    if version == "latest":
        raise ValueError(
            "Cannot resolve a mutable latest image tag"
        )

    if distribution == "ubuntu":

        # Convert 22.04.5 into 22.04.
        match = re.match(
            r"^(\d+\.\d+)(?:\.\d+)?$",
            version
        )

        if match:

            release = match.group(1)

            if release not in UBUNTU_VERSIONS:
                raise ValueError(
                    f"Unsupported Ubuntu version: {version}"
                )

            return UBUNTU_VERSIONS[release]

        if re.fullmatch(r"[a-z][a-z0-9-]*", version):
            return version

    elif distribution == "debian":

        # Convert 12.5 into 12.
        match = re.match(
            r"^(\d+)(?:\.\d+)*$",
            version
        )

        if match:

            release = match.group(1)

            if release not in DEBIAN_VERSIONS:
                raise ValueError(
                    f"Unsupported Debian version: {version}"
                )

            return DEBIAN_VERSIONS[release]

        if re.fullmatch(r"[a-z][a-z0-9-]*", version):
            return version

    raise ValueError(
        f"Unsupported APT distribution or release: "
        f"{distribution}:{version}"
    )


# =========================================================
# Default repository configuration
# =========================================================

def get_repositories(bootstrap, arch=DEFAULT_ARCH):

    distribution = bootstrap.distribution.lower()

    codename = get_codename(
        distribution,
        bootstrap.version
    )

    if distribution == "ubuntu":

        if arch in {"amd64", "i386"}:

            archive = "https://archive.ubuntu.com/ubuntu"
            security = "https://security.ubuntu.com/ubuntu"

        else:

            archive = "https://ports.ubuntu.com/ubuntu-ports"
            security = archive

        old_releases = (
            "https://old-releases.ubuntu.com/ubuntu"
        )

        return [
            {
                "suite": codename,
                "mirrors": [
                    archive,
                    old_releases
                ]
            },
            {
                "suite": f"{codename}-updates",
                "mirrors": [
                    archive,
                    old_releases
                ]
            },
            {
                "suite": f"{codename}-security",
                "mirrors": [
                    security,
                    old_releases
                ]
            }
        ]

    if distribution == "debian":

        archive = "https://deb.debian.org/debian"

        old_archive = (
            "https://archive.debian.org/debian"
        )

        security = (
            "https://deb.debian.org/debian-security"
        )

        old_security = (
            "https://archive.debian.org/debian-security"
        )

        repositories = [
            {
                "suite": codename,
                "mirrors": [
                    archive,
                    old_archive
                ]
            }
        ]

        # Rolling distributions do not necessarily
        # provide separate updates/security suites.
        if codename in {
            "sid",
            "unstable",
            "testing",
            "experimental",
            "forky"
        }:
            return repositories

        if codename in {
            "jessie",
            "stretch",
            "buster"
        }:

            security_suite = f"{codename}/updates"

        else:

            security_suite = f"{codename}-security"

        repositories.extend([
            {
                "suite": f"{codename}-updates",
                "mirrors": [
                    archive,
                    old_archive
                ]
            },
            {
                "suite": security_suite,
                "mirrors": [
                    security,
                    old_security
                ]
            }
        ])

        return repositories

    raise ValueError(
        f"Unsupported distribution: {distribution}"
    )


# =========================================================
# Release metadata parsing
# =========================================================

def parse_release(content):

    if isinstance(content, bytes):

        content = content.decode(
            "utf-8",
            errors="replace"
        )

    indexes = {}

    in_sha256 = False

    for line in content.splitlines():

        if line.strip() == "SHA256:":

            in_sha256 = True

            continue

        if not in_sha256:
            continue

        if not line.startswith((" ", "\t")):
            break

        fields = line.split()

        if len(fields) != 3:
            continue

        checksum, size, path = fields

        if not re.fullmatch(
            r"[a-fA-F0-9]{64}",
            checksum
        ):
            continue

        try:

            size = int(size)

        except ValueError:

            continue

        indexes[path] = {
            "checksum": checksum.lower(),
            "size": size
        }

    return indexes


# =========================================================
# Discover available package indexes
# =========================================================

def discover_indexes(
    base,
    suite,
    arch=DEFAULT_ARCH,
    refresh=False
):

    base = base.rstrip("/")

    release_url = (
        f"{base}/dists/{suite}/Release"
    )

    release_content = fetch(
        release_url,
        refresh=refresh
    )

    metadata = parse_release(
        release_content
    )

    if not metadata:

        raise ValueError(
            f"No SHA256 metadata found in {release_url}"
        )

    pattern = re.compile(
        rf"^(?P<component>.+)/"
        rf"binary-{re.escape(arch)}/"
        r"Packages(?P<extension>\.xz|\.gz)?$"
    )

    # Prefer XZ, then GZIP, then uncompressed.
    priorities = {
        ".xz": 0,
        ".gz": 1,
        "": 2
    }

    selected = {}

    for path, info in metadata.items():

        match = pattern.fullmatch(path)

        if not match:
            continue

        component = match.group("component")

        extension = (
            match.group("extension") or ""
        )

        priority = priorities[extension]

        previous = selected.get(component)

        if (
            previous is not None
            and previous["priority"] <= priority
        ):
            continue

        selected[component] = {
            "component": component,
            "url": f"{base}/dists/{suite}/{path}",
            "checksum": info["checksum"],
            "size": info["size"],
            "priority": priority
        }

    if not selected:

        raise ValueError(
            f"No package indexes found for "
            f"{suite} ({arch}) at {base}"
        )

    return list(selected.values())


def discover_repository(
    repository,
    arch=DEFAULT_ARCH,
    refresh=False
):

    suite = repository["suite"]

    failures = []

    for mirror in repository["mirrors"]:

        try:

            indexes = discover_indexes(
                mirror,
                suite,
                arch,
                refresh=refresh
            )

            return mirror, indexes

        except REPOSITORY_ERRORS as error:

            failures.append(
                f"{mirror}: {error}"
            )

    raise ValueError(
        f"Unable to discover repository {suite}:\n"
        + "\n".join(failures)
    )


# =========================================================
# Package metadata parsing
# =========================================================

def parse_package_index(content):

    if isinstance(content, bytes):

        content = content.decode(
            "utf-8",
            errors="replace"
        )

    packages = {}

    entry = {}

    current_field = None

    def save_entry():

        name = entry.get("Package")

        if not name:
            return

        packages.setdefault(
            name, []
        ).append(entry.copy())

    for line in content.splitlines():

        # A blank line separates package records.
        if not line.strip():

            save_entry()

            entry.clear()

            current_field = None

            continue

        # Handle multiline Debian control fields.
        if line.startswith((" ", "\t")):

            if current_field in entry:

                entry[current_field] += (
                    " " + line.strip()
                )

            continue

        if ":" not in line:

            current_field = None

            continue

        key, value = line.split(":", 1)

        current_field = key

        if key in PACKAGE_FIELDS:

            entry[key] = value.strip()

    # Save the final package record.
    save_entry()

    return packages


# =========================================================
# Download and cache package indexes
# =========================================================

def download_package_index(url, checksum):

    # Check whether the repository snapshot
    # already exists in SQLite.

    repository_id = get_repository_id(
        url,
        checksum
    )

    if repository_id is not None:

        print(f"SQLite cache hit: {url}")

        return repository_id

    # Retrieve compressed repository metadata.

    data = fetch(url)

    actual_checksum = hashlib.sha256(
        data
    ).hexdigest()

    if actual_checksum != checksum:

        data = fetch(
            url,
            refresh=True
        )

        actual_checksum = hashlib.sha256(
            data
        ).hexdigest()

    if actual_checksum != checksum:

        raise ValueError(
            f"SHA256 checksum mismatch: {url}"
        )

    # Decompress only on a cache miss.

    if url.endswith(".xz"):

        data = lzma.decompress(data)

    elif url.endswith(".gz"):

        data = gzip.decompress(data)

    packages = parse_package_index(data)

    # Persist packages and virtual providers.

    repository_id = save_index(
        url,
        checksum,
        packages
    )

    print(
        f"SQLite cached {len(packages)} "
        f"package names: {url}"
    )

    return repository_id


# =========================================================
# Concurrent package index loading
# =========================================================

def download_indexes(indexes):

    repository_ids = set()

    failures = []

    if not indexes:

        return repository_ids, failures

    workers = min(
        MAX_WORKERS,
        len(indexes)
    )

    with ThreadPoolExecutor(
        max_workers=workers
    ) as executor:

        futures = [
            (
                index,
                executor.submit(
                    download_package_index,
                    index["url"],
                    index["checksum"]
                )
            )
            for index in indexes
        ]

        for index, future in futures:

            try:

                repository_id = future.result()

                repository_ids.add(
                    repository_id
                )

            except (
                *REPOSITORY_ERRORS,
                sqlite3.Error
            ) as error:

                failures.append(
                    f"{index['url']}: {error}"
                )

    return repository_ids, failures


# =========================================================
# Load default repositories
# =========================================================


def load_repository(
    repository,
    arch=DEFAULT_ARCH
):

    repository_ids = set()

    failures = []

    for refresh in (False, True):

        try:

            _, indexes = discover_repository(
                repository,
                arch,
                refresh=refresh
            )

        except REPOSITORY_ERRORS as error:

            failures = [str(error)]

            continue

        repository_ids, failures = download_indexes(
            indexes
        )

        if not failures:

            return repository_ids, failures

    return repository_ids, failures


def load_packages(
    bootstrap,
    arch=DEFAULT_ARCH
):

    repository_ids = set()

    failures = []

    repositories = get_repositories(
        bootstrap,
        arch
    )

    for repository in repositories:

        print(
            f"Loading repository: "
            f"{repository['suite']}"
        )

        ids, errors = load_repository(
            repository,
            arch
        )

        repository_ids.update(ids)

        failures.extend(errors)

    return repository_ids, failures

# =========================================================
# Load custom repositories
# =========================================================

def load_custom_repository(
    source,
    arch=DEFAULT_ARCH
):

    if not source.supports_architecture(arch):

        return set(), []

    if source.suite.endswith("/"):

        return set(), [
            f"Flat repositories are not supported: "
            f"{source.uri} {source.suite}"
        ]

    repository_ids = set()

    failures = []

    print(
        f"Loading custom repository: "
        f"{source.uri} {source.suite}"
    )

    for refresh in (False, True):

        try:

            indexes = discover_indexes(
                source.uri,
                source.suite,
                arch,
                refresh=refresh
            )

        except REPOSITORY_ERRORS as error:

            failures = [
                f"{source.uri}: {error}"
            ]

            continue

        selected = [
            index
            for index in indexes
            if index["component"] in source.components
        ]

        available_components = {
            index["component"]
            for index in selected
        }

        component_failures = [
            f"Component {component} not found in "
            f"{source.uri} {source.suite}"
            for component in source.components
            if component not in available_components
        ]

        if not selected:

            failures = component_failures or [
                f"No matching components found in "
                f"{source.uri}"
            ]

            continue

        repository_ids, failures = download_indexes(
            selected
        )

        failures.extend(component_failures)

        if not failures:

            return repository_ids, failures

    return repository_ids, failures

# =========================================================
# APT command and event detection
# =========================================================

def get_apt_events(definition):

    events = []

    # Detect repository declarations.
    for source in detect_sources(definition):

        events.append(
            (source.line, "source", source)
        )

    # Detect APT operations.
    for section in definition.get_sections("post"):

        for command in parse_commands(section):

            if command.executable not in {
                "apt",
                "apt-get"
            }:
                continue

            arguments = [
                arg
                for arg in command.arguments
                if not arg.startswith("-")
            ]

            if not arguments:
                continue

            operation = arguments[0]

            if operation == "update":

                events.append(
                    (command.line, "update", None)
                )

            elif operation == "install":

                packages = list(
                    extract_packages(command)
                )

                events.append(
                    (
                        command.line,
                        "install",
                        packages
                    )
                )

    return sorted(
        events,
        key=lambda event: event[0]
    )


def get_requested_packages(definition):

    requested = []

    for line, event_type, payload in get_apt_events(
        definition
    ):

        if event_type != "install":
            continue

        for package in payload:

            requested.append(
                (package, line)
            )

    return requested


# =========================================================
# Package validation
# =========================================================

def validate_package(
    connection,
    package,
    line,
    repository_ids,
    failures,
    bootstrap,
    codename,
    arch,
    pending_sources=False
):

    if not PACKAGE_PATTERN.fullmatch(package):

        return Diagnostic(
            "W203",
            f"Unsupported package expression: "
            f"{package}",
            severity="WARNING",
            line=line
        )

    name, separator, version = package.partition("=")

    requested_version = (
        version if separator else None
    )

    # Check real packages.

    if package_exists(
        connection,
        name,
        repository_ids,
        requested_version
    ):

        return None

    # Check virtual package providers.

    if virtual_package_exists(
        connection,
        name,
        repository_ids,
        requested_version
    ):

        return None

    # A custom repository might provide the package
    # after an APT update.

    if pending_sources:

        return Diagnostic(
            "W214",
            f"Unable to confirm {package}. "
            "Custom repositories are pending "
            "apt-get update.",
            severity="WARNING",
            line=line
        )

    # Incomplete repository information.

    if failures or not repository_ids:

        return Diagnostic(
            "W211",
            f"Unable to confirm availability of "
            f"{package}: repository information "
            "is incomplete.",
            severity="WARNING",
            line=line
        )

    # Determine whether the package exists but
    # the requested version is unavailable.

    if separator:

        versions = get_package_versions(
            connection,
            name,
            repository_ids
        )

        if versions:

            return Diagnostic(
                "W209",
                f"{name} version {version} "
                "was not found.\n"
                f"Indexed versions: "
                f"{', '.join(versions)}",
                severity="WARNING",
                line=line
            )

        if virtual_package_exists(
            connection,
            name,
            repository_ids
        ):

            return Diagnostic(
                "W209",
                f"No indexed provider of {name} "
                f"provides version {version}.",
                severity="WARNING",
                line=line
            )

    return Diagnostic(
        "W206",
        f"{package} was not found in "
        f"{bootstrap.distribution} "
        f"{codename} ({arch}) "
        "active package indexes.",
        severity="WARNING",
        line=line
    )


# =========================================================
# Main APT resolver
# =========================================================

def resolve(definition, bootstrap):

    diagnostics = []

    events = get_apt_events(definition)

    if not any(
        event_type == "install" and payload
        for _, event_type, payload in events
    ):

        return diagnostics

    arch = DEFAULT_ARCH

    try:

        codename = get_codename(
            bootstrap.distribution,
            bootstrap.version
        )

    except ValueError as error:

        return [
            Diagnostic(
                "W202",
                str(error),
                severity="WARNING"
            )
        ]

    print(
        f"Resolving packages for "
        f"{bootstrap.distribution} "
        f"{codename} ({arch})"
    )

    # Only store repository IDs in memory.

    active_repository_ids = set()

    pending_sources = {}

    loaded_sources = set()

    default_failures = []

    custom_failures = {}

    defaults_loaded = False

    update_seen = False

    checked = set()

    # -----------------------------------------------------
    # Load default repositories
    # -----------------------------------------------------

    def load_defaults():

        nonlocal defaults_loaded
        nonlocal default_failures

        if defaults_loaded:

            return

        ids, failures = load_packages(
            bootstrap,
            arch
        )

        active_repository_ids.update(ids)

        default_failures = failures

        defaults_loaded = True

        if failures:

            diagnostics.append(
                Diagnostic(
                    "W205",
                    "Repository results may be incomplete:\n"
                    + "\n".join(failures),
                    severity="WARNING"
                )
            )

        print(
            f"Activated {len(ids)} "
            "default repository indexes"
        )

    # -----------------------------------------------------
    # Process APT events
    # -----------------------------------------------------

    for line, event_type, payload in events:

        # -------------------------------------------------
        # Repository declaration
        # -------------------------------------------------

        if event_type == "source":

            source = payload

            if not source.supports_architecture(arch):

                continue

            source_key = (
                source.uri,
                source.suite,
                tuple(sorted(source.components)),
                arch
            )

            if source_key in loaded_sources:

                continue

            if source_key in pending_sources:

                continue

            pending_sources[source_key] = source

            print(
                f"Line {line}: Configured repository "
                f"{source.uri}"
            )

            continue

        # -------------------------------------------------
        # APT update
        # -------------------------------------------------

        if event_type == "update":

            update_seen = True

            load_defaults()

            print(f"Line {line}: APT update")

            for source_key, source in list(
                pending_sources.items()
            ):

                ids, failures = load_custom_repository(
                    source,
                    arch
                )

                if failures:

                    custom_failures[source_key] = failures

                    for failure in failures:

                        diagnostics.append(
                            Diagnostic(
                                "W212",
                                f"Custom repository: "
                                f"{failure}",
                                severity="WARNING",
                                line=source.line
                            )
                        )

                    continue

                # Activate the repository snapshots.

                active_repository_ids.update(ids)

                loaded_sources.add(source_key)

                del pending_sources[source_key]

                custom_failures.pop(
                    source_key,
                    None
                )

                print(
                    f"Activated {source.uri}: "
                    f"{len(ids)} indexes"
                )

            continue

        # -------------------------------------------------
        # APT install
        # -------------------------------------------------

        if event_type == "install":

            requested_packages = payload

            if not requested_packages:

                continue

            load_defaults()

            if not update_seen:

                diagnostics.append(
                    Diagnostic(
                        "W213",
                        "APT install occurs before any "
                        "detected apt-get update.",
                        severity="WARNING",
                        line=line
                    )
                )

            if pending_sources:

                diagnostics.append(
                    Diagnostic(
                        "W214",
                        "Custom repositories have not "
                        "been successfully activated.",
                        severity="WARNING",
                        line=line
                    )
                )

            failures = list(default_failures)

            for errors in custom_failures.values():

                failures.extend(errors)

            # Reuse one connection for the entire
            # installation command.

            try:

                with connect() as connection:

                    for package in requested_packages:

                        if (package, line) in checked:

                            continue

                        checked.add((package, line))

                        diagnostic = validate_package(
                            connection,
                            package,
                            line,
                            active_repository_ids,
                            failures,
                            bootstrap,
                            codename,
                            arch,
                            pending_sources=bool(
                                pending_sources
                            )
                        )

                        if diagnostic is not None:

                            diagnostics.append(
                                diagnostic
                            )

            except (sqlite3.Error, OSError) as error:

                diagnostics.append(
                    Diagnostic(
                        "W211",
                        f"Unable to query package "
                        f"database: {error}",
                        severity="WARNING",
                        line=line
                    )
                )

    # -----------------------------------------------------
    # Report repositories that were never activated
    # -----------------------------------------------------

    for source_key, source in pending_sources.items():

        if source_key in custom_failures:

            continue

        diagnostics.append(
            Diagnostic(
                "W215",
                f"Repository {source.uri} was declared "
                "but no subsequent apt-get update "
                "was detected.",
                severity="WARNING",
                line=source.line
            )
        )

    if not active_repository_ids:

        diagnostics.append(
            Diagnostic(
                "W210",
                "No repository package information "
                "was available.",
                severity="WARNING"
            )
        )

    print(
        f"Active repository indexes: "
        f"{len(active_repository_ids)}"
    )

    print(
        f"Active custom repositories: "
        f"{len(loaded_sources)}"
    )

    print(
        f"Pending custom repositories: "
        f"{len(pending_sources)}"
    )

    print(
        f"Checked {len(checked)} package requests"
    )

    return diagnostics
