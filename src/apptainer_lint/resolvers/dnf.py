
from apptainer_lint.diagnostics import Diagnostic


def resolve(definition, bootstrap):
    return [
        Diagnostic(
            "W210",
            "DNF dependency resolution is not implemented",
            severity="WARNING"
        )
    ]
