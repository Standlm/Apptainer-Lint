
from dataclasses import dataclass


PACKAGE_MANAGERS = {
    "ubuntu": {"apt", "apt-get"},
    "debian": {"apt", "apt-get"},
    "fedora": {"dnf", "yum"},
    "rockylinux": {"dnf", "yum"},
    "almalinux": {"dnf", "yum"},
    "centos": {"dnf", "yum"},
    "alpine": {"apk"},
    "archlinux": {"pacman"},
    "opensuse": {"zypper"}
}


@dataclass
class Bootstrap:
    agent: str
    image: str
    distribution: str
    version: str
    package_managers: set[str]


def identify_bootstrap(definition):
    headers = definition.headers

    agent = headers.get("bootstrap", "").lower()
    image = headers.get("from", "")

    distribution = "unknown"
    version = "unknown"

    # Remove an image digest before examining the tag.
    reference = image.split("@", 1)[0]

    # Remove registry and namespace information.
    image_name = reference.rsplit("/", 1)[-1]

    name, separator, tag = image_name.partition(":")

    if agent == "docker" and name in PACKAGE_MANAGERS:
        distribution = name
        version = tag if separator else "latest"

    elif agent == "debootstrap":
        distribution = "debian"
        version = image

    managers = PACKAGE_MANAGERS.get(
        distribution, set()
    )

    return Bootstrap(
        agent=agent,
        image=image,
        distribution=distribution,
        version=version,
        package_managers=managers
    )
