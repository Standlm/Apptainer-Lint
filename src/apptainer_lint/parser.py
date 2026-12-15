
import re
from dataclasses import dataclass, field

from apptainer_lint.diagnostics import Diagnostic


@dataclass
class Section:
    name: str
    arguments: str
    line: int
    lines: list[tuple[int, str]] = field(
        default_factory=list
    )

    @property
    def content(self):
        return "\n".join(
            text for _, text in self.lines
        )


@dataclass
class Definition:
    headers: dict[str, str] = field(
        default_factory=dict
    )

    sections: list[Section] = field(
        default_factory=list
    )

    diagnostics: list[Diagnostic] = field(
        default_factory=list
    )

    def get_sections(self, name):
        return [
            section for section in self.sections
            if section.name == name
        ]


def parse_definition(def_file):
    definition = Definition()
    current_section = None

    with open(def_file, encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):

            line = line.rstrip("\n")
            stripped = line.strip()

            # Detect unsupported multi-stage definitions.
            if (
                current_section is not None
                and re.match(
                    r"^Bootstrap\s*:",
                    line,
                    re.IGNORECASE
                )
            ):
                definition.diagnostics.append(
                    Diagnostic(
                        "E009",
                        "Multi-stage builds are not supported yet",
                        line=line_number
                    )
                )
                break

            # Detect a new Apptainer section.
            match = re.match(
                r"^%([a-zA-Z][\w-]*)(?:\s+(.*))?$",
                line
            )

            if match:
                current_section = Section(
                    name=match.group(1).lower(),
                    arguments=match.group(2) or "",
                    line=line_number
                )

                definition.sections.append(current_section)
                continue

            # Store section contents.
            if current_section is not None:
                current_section.lines.append(
                    (line_number, line)
                )
                continue

            # Ignore blank lines and header comments.
            if not stripped or stripped.startswith("#"):
                continue

            # Parse headers.
            if ":" in stripped:
                key, value = stripped.split(":", 1)

                key = key.strip().lower()
                value = value.strip()

                if key in definition.headers:
                    definition.diagnostics.append(
                        Diagnostic(
                            "E006",
                            f"Duplicate header: {key}",
                            line=line_number
                        )
                    )

                definition.headers[key] = value

            else:
                definition.diagnostics.append(
                    Diagnostic(
                        "E006",
                        "Malformed definition header",
                        line=line_number
                    )
                )

    return definition
