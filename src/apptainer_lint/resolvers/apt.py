
import gzip
import lzma
import hashlib
import re

from functools import lru_cache
from urllib.error import HTTPError

from apptainer_lint.cache import fetch
from apptainer_lint.diagnostics import Diagnostic
from apptainer_lint.dependencies import extract_packages
from apptainer_lint.shell import parse_commands


# ---------------------------------------------------------
# Distribution versions
# ---------------------------------------------------------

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
    "26.04": "resolute"
}

DEBIAN_VERSIONS = {
    "8": "jessie",
    "9": "stretch",
    "10": "buster",
    "11": "bullseye",
    "12": "bookworm",
    "13": "trixie",
    "14": "forky"
}

PACKAGE_PATTERN = re.compile(
    r"^[a-z0-9][a-z0-9+.-]*"
    r"(?:=[^\s]+)?$"
)

COMPRESSION_PRIORITY = {
    "Packages.xz": 0,
    "Packages.gz": 1,
    "Packages": 2
}


# ---------------------------------------------------------
# Distribution version normalization
# ---------------------------------------------------------

def get_codename(distribution, version):

    if not version:
        raise ValueError(
            "No distribution version specified"
        )

    version = version.lower().strip()

    # Remove common Docker image suffixes.
    version = re.sub(
        r"-(slim|minimal)$",
        "",
        version
    )

    if version == "latest":
        raise ValueError(
            "Cannot determine the distribution release "
            "behind the 'latest' tag. "
            "Specify a version or codename."
        )

    if distribution == "debian":

        major = version.split(".")[0]

        if major.isdigit():

            if major not in DEBIAN_VERSIONS:
                raise ValueError(
                    f"Unknown Debian version: {version}"
                )

            return DEBIAN_VERSIONS[major]

        return version

    if distribution == "ubuntu":

        match = re.fullmatch(
            r"(\d{2}\.\d{2})(?:\.\d+)?",
            version
        )

        if match:

            version = match.group(1)

            if version not in UBUNTU_VERSIONS:
                raise ValueError(
                    f"Unknown Ubuntu version: {version}"
                )

            return UBUNTU_VERSIONS[version]

        return version

    raise ValueError(
        f"Unsupported distribution: {distribution}"
    )


# ---------------------------------------------------------
# Repository configuration
# ---------------------------------------------------------

def get_repositories(bootstrap, arch="amd64"):

    distro = bootstrap.distribution

    codename = get_codename(
        distro,
        bootstrap.version
    )

    if not re.fullmatch(
        r"[a-z0-9][a-z0-9-]*",
        codename
    ):
        raise ValueError(
            f"Invalid release codename: {codename}"
        )

    if distro == "ubuntu":

        if arch in {"amd64", "i386"}:

            base = (
                "https://archive.ubuntu.com/ubuntu"
            )

            security = (
                "https://security.ubuntu.com/ubuntu"
            )

        else:

            base = (
                "https://ports.ubuntu.com/ubuntu-ports"
            )

            security = base

        archive = (
            "https://old-releases.ubuntu.com/ubuntu"
        )

        return [
            {
                "suite": codename,
                "mirrors": [base, archive]
            },
            {
                "suite": f"{codename}-updates",
                "mirrors": [base, archive]
            },
            {
                "suite": f"{codename}-security",
                "mirrors": [security, archive]
            }
        ]

    if distro == "debian":

        base = "https://deb.debian.org/debian"

        security = (
            "https://deb.debian.org/debian-security"
        )

        archive = (
            "https://archive.debian.org/debian"
        )

        security_archive = (
            "https://archive.debian.org/debian-security"
        )

        # Rolling and development releases.
        if codename in {
            "sid",
            "unstable",
            "testing",
            "experimental",
            "forky"
        }:
            return [
                {
                    "suite": codename,
                    "mirrors": [base]
                }
            ]

        # Older Debian versions used a different
        # security repository naming convention.
        if codename in {
            "jessie",
            "stretch",
            "buster"
        }:
            security_suite = f"{codename}/updates"

        else:
            security_suite = f"{codename}-security"

        return [
            {
                "suite": codename,
                "mirrors": [base, archive]
            },
            {
                "suite": f"{codename}-updates",
                "mirrors": [base, archive]
            },
            {
                "suite": security_suite,
                "mirrors": [
                    security,
                    security_archive
                ]
            }
        ]

    raise ValueError(
        f"Unsupported distribution: {distro}"
    )


# ---------------------------------------------------------
# Parse repository Release metadata
# ---------------------------------------------------------

def parse_release(content):

    indexes = {}
    reading_sha256 = False

    for line in content.splitlines():

        if line.strip() == "SHA256:":

            reading_sha256 = True
            continue

        if not reading_sha256:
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

        indexes[path] = {
            "checksum": checksum.lower(),
            "size": int(size)
        }

    return indexes


# ---------------------------------------------------------
# Discover available package indexes
# ---------------------------------------------------------

def discover_indexes(
    base,
    suite,
    arch="amd64",
    refresh=False
):

    release_url = (
        f"{base}/dists/{suite}/Release"
    )

    content = fetch(
        release_url,
        refresh=refresh
    ).decode(
        "utf-8",
        errors="replace"
    )

    indexes = parse_release(content)

    selected = {}

    pattern = re.compile(
        rf"^([^/]+)/binary-{re.escape(arch)}/"
        r"(Packages(?:\.xz|\.gz)?)$"
    )

    for path, metadata in indexes.items():

        match = pattern.fullmatch(path)

        if not match:
            continue

        component, filename = match.groups()

        priority = COMPRESSION_PRIORITY[filename]

        if (
            component not in selected
            or priority < selected[component]["priority"]
        ):

            selected[component] = {
                "url": (
                    f"{base}/dists/{suite}/{path}"
                ),
                "checksum": metadata["checksum"],
                "size": metadata["size"],
                "priority": priority,
                "component": component
            }

    if not selected:

        raise ValueError(
            f"No package indexes found for "
            f"{suite} ({arch})"
        )

    return list(selected.values())


# ---------------------------------------------------------
# Repository mirror fallback
# ---------------------------------------------------------

def discover_repository(
    repository,
    arch="amd64",
    refresh=False
):

    suite = repository["suite"]
    failures = []

    for base in repository["mirrors"]:

        try:

            indexes = discover_indexes(
                base,
                suite,
                arch,
                refresh=refresh
            )

            return base, indexes

        except HTTPError as error:

            failures.append(
                f"{base}: HTTP {error.code}"
            )

            # Try archive mirrors for missing releases.
            if error.code not in {404, 410}:
                raise

        except (OSError, ValueError) as error:

            failures.append(
                f"{base}: {error}"
            )

    raise ValueError(
        f"Unable to discover repository {suite}:\n"
        + "\n".join(failures)
    )


# ---------------------------------------------------------
# Parse Debian package metadata
# ---------------------------------------------------------

def parse_package_index(content):

    packages = {}

    for entry in content.split("\n\n"):

        fields = {}
        current_field = None

        for line in entry.splitlines():

            # Debian control fields can span
            # multiple lines.
            if line.startswith((" ", "\t")):

                if current_field:
                    fields[current_field] += (
                        " " + line.strip()
                    )

                continue

            if ":" not in line:
                continue

            key, value = line.split(":", 1)

            current_field = key
            fields[key] = value.strip()

        name = fields.get("Package")

        if not name:
            continue

        # Only retain fields relevant to dependency
        # analysis to reduce memory consumption.
        metadata = {
            key: fields[key]
            for key in (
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
                "Multi-Arch"
            )
            if key in fields
        }

        packages.setdefault(
            name, []
        ).append(metadata)

    return packages


# ---------------------------------------------------------
# Download and validate package indexes
# ---------------------------------------------------------

@lru_cache(maxsize=32)
def download_package_index(url, checksum):

    compressed = fetch(url)

    actual_checksum = hashlib.sha256(
        compressed
    ).hexdigest()

    # Cached index may belong to an older
    # repository Release file.
    if actual_checksum != checksum:

        compressed = fetch(
            url,
            refresh=True
        )

        actual_checksum = hashlib.sha256(
            compressed
        ).hexdigest()

        if actual_checksum != checksum:

            raise ValueError(
                f"Repository checksum mismatch: {url}"
            )

    # Detect the compression format.
    if url.endswith(".xz"):

        content = lzma.decompress(compressed)

    elif url.endswith(".gz"):

        content = gzip.decompress(compressed)

    else:

        content = compressed

    return parse_package_index(
        content.decode(
            "utf-8",
            errors="replace"
        )
    )


# ---------------------------------------------------------
# Load packages from a repository suite
# ---------------------------------------------------------

def load_repository(repository, arch="amd64"):

    # Retry with fresh Release metadata if the
    # repository changes between downloads.
    for refresh in (False, True):

        base, indexes = discover_repository(
            repository,
            arch,
            refresh=refresh
        )

        packages = {}
        failures = []

        for index in indexes:

            try:

                entries = download_package_index(
                    index["url"],
                    index["checksum"]
                )

                for name, versions in entries.items():

                    packages.setdefault(
                        name, []
                    ).extend(versions)

            except (
                OSError,
                ValueError,
                EOFError,
                lzma.LZMAError
            ) as error:

                failures.append(
                    f"{index['url']}: {error}"
                )

        if not failures:
            return packages, failures

        if refresh:
            return packages, failures

    return {}, ["Repository loading failed"]


# ---------------------------------------------------------
# Load all distribution repositories
# ---------------------------------------------------------

def load_packages(bootstrap, arch="amd64"):

    packages = {}
    failures = []

    repositories = get_repositories(
        bootstrap,
        arch
    )

    for repository in repositories:

        try:

            entries, repository_failures = (
                load_repository(
                    repository,
                    arch
                )
            )

            for name, versions in entries.items():

                packages.setdefault(
                    name, []
                ).extend(versions)

            failures.extend(
                repository_failures
            )

        except (
            OSError,
            ValueError,
            EOFError,
            lzma.LZMAError
        ) as error:

            failures.append(
                f"{repository['suite']}: {error}"
            )

    return packages, failures


# ---------------------------------------------------------
# Virtual package providers
# ---------------------------------------------------------

def get_virtual_packages(packages):

    virtual_packages = {}

    for name, entries in packages.items():

        for entry in entries:

            providers = entry.get(
                "Provides", ""
            )

            for provider in providers.split(","):

                provider = provider.strip()

                if not provider:
                    continue

                virtual_name = re.split(
                    r"[\s(]",
                    provider,
                    maxsplit=1
                )[0]

                virtual_packages.setdefault(
                    virtual_name, set()
                ).add(name)

    return virtual_packages


# ---------------------------------------------------------
# Extract requested packages
# ---------------------------------------------------------

def get_requested_packages(definition):

    requested = []

    for section in definition.get_sections("post"):

        for command in parse_commands(section):

            if command.executable not in {
                "apt",
                "apt-get"
            }:
                continue

            for package in extract_packages(command):

                requested.append(
                    (package, command.line)
                )

    return requested


# ---------------------------------------------------------
# Main APT resolver
# ---------------------------------------------------------

def resolve(definition, bootstrap):

    diagnostics = []

    requested_packages = get_requested_packages(
        definition
    )

    if not requested_packages:
        return diagnostics

    # Default target architecture.
    arch = "amd64"

    try:

        codename = get_codename(
            bootstrap.distribution,
            bootstrap.version
        )

        print(
            f"Resolving packages for "
            f"{bootstrap.distribution} "
            f"{codename} ({arch})"
        )

        packages, failures = load_packages(
            bootstrap,
            arch
        )

    except ValueError as error:

        return [
            Diagnostic(
                "W202",
                str(error),
                severity="WARNING"
            )
        ]

    # Report repository failures separately
    # from missing software dependencies.
    if failures:

        diagnostics.append(
            Diagnostic(
                "W205",
                "Repository results may be incomplete:\n"
                + "\n".join(failures),
                severity="WARNING"
            )
        )

    if not packages:

        diagnostics.append(
            Diagnostic(
                "W210",
                "No repository package information "
                "was available. Unable to validate packages.",
                severity="WARNING"
            )
        )

        return diagnostics

    print(f"Indexed {len(packages)} packages")

    virtual_packages = get_virtual_packages(
        packages
    )

    print(
        f"Indexed {len(virtual_packages)} "
        "virtual package names"
    )

    # Avoid reporting duplicate diagnostics.
    checked = set()

    for package, line in requested_packages:

        if (package, line) in checked:
            continue

        checked.add((package, line))

        # Skip shell variables and unsupported
        # package expressions.
        if not PACKAGE_PATTERN.fullmatch(package):

            diagnostics.append(
                Diagnostic(
                    "W203",
                    f"Unsupported package expression: "
                    f"{package}",
                    severity="WARNING",
                    line=line
                )
            )

            continue

        name, separator, version = package.partition("=")

        # Check whether the package exists.
        if name not in packages:

            # Virtual packages may be supplied
            # by another real package.
            if (
                name in virtual_packages
                and not separator
            ):
                continue

            if failures:

                diagnostics.append(
                    Diagnostic(
                        "W211",
                        f"Unable to confirm availability "
                        f"of {package}: repository "
                        "information is incomplete.",
                        severity="WARNING",
                        line=line
                    )
                )

            else:

                diagnostics.append(
                    Diagnostic(
                        "W206",
                        f"{name} was not found in "
                        f"{bootstrap.distribution} "
                        f"{codename} ({arch}) "
                        "package indexes.",
                        severity="WARNING",
                        line=line
                    )
                )

            continue

        # Check exact package versions.
        if separator:

            available_versions = {
                entry.get("Version")
                for entry in packages[name]
                if entry.get("Version")
            }

            if version not in available_versions:

                if failures:

                    diagnostics.append(
                        Diagnostic(
                            "W211",
                            f"Unable to confirm version "
                            f"{version} of {name}: "
                            "repository information "
                            "is incomplete.",
                            severity="WARNING",
                            line=line
                        )
                    )

                else:

                    versions = ", ".join(
                        sorted(available_versions)
                    )

                    diagnostics.append(
                        Diagnostic(
                            "W209",
                            f"{name} version {version} "
                            "was not found.\n"
                            f"Indexed versions: {versions}",
                            severity="WARNING",
                            line=line
                        )
                    )

    return diagnostics
