
from dataclasses import dataclass, field

from apptainer_lint.diagnostics import Diagnostic
from apptainer_lint.bootstrap import PACKAGE_MANAGERS
from apptainer_lint.shell import parse_commands


ALL_MANAGERS = set().union(
    *PACKAGE_MANAGERS.values()
)


PACKAGE_COMMANDS = {
    "git": {"git"},
    "curl": {"curl"},
    "wget": {"wget"},
    "cmake": {"cmake"},
    "make": {"make"},
    "gcc": {"gcc"},
    "g++": {"g++"},
    "python3": {"python3"},
    "python3-pip": {"pip", "pip3"},
    "build-essential": {"gcc", "g++", "make"},
    "unzip": {"unzip"},
    "ninja-build": {"ninja"},
    "pkg-config": {"pkg-config"},
    "nodejs": {"node"},
    "npm": {"npm"}
}


TRACKED_COMMANDS = set().union(
    *PACKAGE_COMMANDS.values()
)


@dataclass
class Environment:
    installed_packages: set[str] = field(
        default_factory=set
    )

    available_commands: set[str] = field(
        default_factory=set
    )

    repositories_updated: bool = False

    def install_package(self, package):
        name = package.split("=")[0]
        name = name.split(":")[0]

        self.installed_packages.add(name)

        self.available_commands.update(
            PACKAGE_COMMANDS.get(name, set())
        )


def extract_packages(command):
    if command.executable in {
        "apt", "apt-get", "dnf", "yum"
    }:
        action = "install"

    elif command.executable == "apk":
        action = "add"

    else:
        return []

    if action not in command.arguments:
        return []

    index = command.arguments.index(action)

    return [
        argument
        for argument in command.arguments[index + 1:]
        if not argument.startswith("-")
    ]


def check_dependencies(definition, bootstrap):
    diagnostics = []

    environment = Environment(
        available_commands=set(
            bootstrap.package_managers
        )
    )

    if bootstrap.distribution == "unknown":
        diagnostics.append(
            Diagnostic(
                "W100",
                "Unable to identify bootstrap distribution",
                severity="WARNING"
            )
        )

    for section in definition.get_sections("post"):
        for command in parse_commands(section):

            executable = command.executable

            # Check package manager compatibility.
            if (
                executable in ALL_MANAGERS
                and bootstrap.package_managers
                and executable not in
                    bootstrap.package_managers
            ):
                diagnostics.append(
                    Diagnostic(
                        "W101",
                        f"{executable} is not a default "
                        f"package manager for "
                        f"{bootstrap.distribution}",
                        severity="WARNING",
                        line=command.line
                    )
                )

            # Track repository updates.
            if executable in {"apt", "apt-get"}:
                if "update" in command.arguments:
                    environment.repositories_updated = True

            packages = extract_packages(command)

            if packages:
                if (
                    executable in {"apt", "apt-get"}
                    and not environment.repositories_updated
                ):
                    diagnostics.append(
                        Diagnostic(
                            "W102",
                            "Installing packages before "
                            "updating APT repositories",
                            severity="WARNING",
                            line=command.line
                        )
                    )

                for package in packages:
                    environment.install_package(package)

            # Check if software is used before installation.
            if executable in TRACKED_COMMANDS:
                if executable not in environment.available_commands:
                    diagnostics.append(
                        Diagnostic(
                            "W103",
                            f"{executable} is used without "
                            "a known preceding installation",
                            severity="WARNING",
                            line=command.line
                        )
                    )

    return diagnostics
