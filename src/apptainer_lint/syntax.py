
from apptainer_lint.diagnostics import Diagnostic


VALID_BOOTSTRAPS = {
    "docker",
    "docker-daemon",
    "docker-archive",
    "oras",
    "library",
    "localimage",
    "scratch",
    "debootstrap",
    "yum",
    "dnf",
    "arch",
    "zypper",
    "busybox"
}


VALID_SECTIONS = {
    "pre",
    "setup",
    "files",
    "post",
    "environment",
    "runscript",
    "startscript",
    "test",
    "labels",
    "help",
    "arguments",
    "appinstall",
    "appenv",
    "apprun",
    "apphelp",
    "applabels",
    "appfiles",
    "apptest"
}


REQUIRES_FROM = {
    "docker",
    "docker-daemon",
    "docker-archive",
    "oras",
    "library",
    "localimage",
    "debootstrap"
}


def validate_headers(headers):
    diagnostics = []

    bootstrap = headers.get("bootstrap", "").lower()

    if not bootstrap:
        diagnostics.append(
            Diagnostic(
                "E001",
                "Missing Bootstrap header"
            )
        )

    elif bootstrap not in VALID_BOOTSTRAPS:
        diagnostics.append(
            Diagnostic(
                "E002",
                f"Unrecognized bootstrap agent: {bootstrap}"
            )
        )

    if bootstrap in REQUIRES_FROM:
        if not headers.get("from"):
            diagnostics.append(
                Diagnostic(
                    "E003",
                    f"{bootstrap} requires a From header"
                )
            )

    return diagnostics


def validate_sections(sections):
    diagnostics = []

    for section in sections:
        if section.name not in VALID_SECTIONS:
            diagnostics.append(
                Diagnostic(
                    "E004",
                    f"Unknown section: %{section.name}",
                    line=section.line
                )
            )

        if section.name.startswith("app"):
            if not section.arguments:
                diagnostics.append(
                    Diagnostic(
                        "E007",
                        "Missing application name",
                        line=section.line
                    )
                )

    return diagnostics


def validate_definition(definition):
    diagnostics = list(definition.diagnostics)

    diagnostics.extend(
        validate_headers(definition.headers)
    )

    diagnostics.extend(
        validate_sections(definition.sections)
    )

    return diagnostics
