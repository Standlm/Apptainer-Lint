
import subprocess
import shlex
import re
import shutil

from dataclasses import dataclass
from apptainer_lint.diagnostics import Diagnostic


SCRIPT_SECTIONS = {
    "pre",
    "setup",
    "post",
    "environment",
    "runscript",
    "startscript",
    "test",
    "appinstall",
    "appenv",
    "apprun",
    "apptest"
}


@dataclass
class Command:
    executable: str
    arguments: list[str]
    line: int


def validate_shell_syntax(definition):
    diagnostics = []

    for section in definition.sections:
        if section.name not in SCRIPT_SECTIONS:
            continue

        interpreter = "sh"

        if section.name == "post" and section.arguments:
            if section.arguments == "-c /bin/bash":
                interpreter = "bash"
            elif section.arguments != "-c /bin/sh":
                diagnostics.append(
                    Diagnostic(
                        "W005",
                        "Unsupported section interpreter",
                        severity="WARNING",
                        line=section.line
                    )
                )
                continue

        if not shutil.which(interpreter):
            diagnostics.append(
                Diagnostic(
                    "W006",
                    f"{interpreter} is not installed",
                    severity="WARNING",
                    line=section.line
                )
            )
            continue

        result = subprocess.run(
            [interpreter, "-n"],
            input=section.content,
            capture_output=True,
            text=True
        )

        if result.returncode != 0:
            diagnostics.append(
                Diagnostic(
                    "E005",
                    result.stderr.strip(),
                    line=section.line
                )
            )

    return diagnostics


def parse_commands(section):
    commands = []
    buffer = ""
    start_line = None

    for line_number, line in section.lines:
        stripped = line.strip()

        if not stripped or stripped.startswith("#"):
            continue

        if start_line is None:
            start_line = line_number

        # Combine multiline commands.
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
            continue

        buffer += stripped

        try:
            lexer = shlex.shlex(
                buffer,
                posix=True,
                punctuation_chars=";&|"
            )

            lexer.whitespace_split = True
            tokens = list(lexer)

        except ValueError:
            buffer = ""
            start_line = None
            continue

        current = []

        # Separate simple chained commands.
        for token in tokens + [";"]:
            if token in {";", "&&", "||", "|", "&"}:
                while current and re.match(
                    r"^[a-zA-Z_]\w*=", current[0]
                ):
                    current.pop(0)

                if current:
                    commands.append(
                        Command(
                            executable=current[0],
                            arguments=current[1:],
                            line=start_line
                        )
                    )

                current = []
            else:
                current.append(token)

        buffer = ""
        start_line = None

    return commands
