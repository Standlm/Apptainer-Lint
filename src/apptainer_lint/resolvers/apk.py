
from apptainer_lint.diagnostics import Diagnostic


def resolve(definition, bootstrap):
    return [
        Diagnostic(
            "W211",
            "APK dependency resolution is not implemented",
            severity="WARNING"
        )
    ]
