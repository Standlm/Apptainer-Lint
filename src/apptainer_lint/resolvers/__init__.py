
from apptainer_lint.diagnostics import Diagnostic

from . import apt
from . import dnf
from . import apk


def resolve_dependencies(definition, bootstrap):

    if "apt-get" in bootstrap.package_managers:
        return apt.resolve(definition, bootstrap)

    if "dnf" in bootstrap.package_managers:
        return dnf.resolve(definition, bootstrap)

    if "apk" in bootstrap.package_managers:
        return apk.resolve(definition, bootstrap)

    return [
        Diagnostic(
            "W200",
            "No dependency resolver available for "
            f"{bootstrap.distribution}",
            severity="WARNING"
        )
    ]
