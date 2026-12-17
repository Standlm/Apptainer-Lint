
import re
import shlex

from dataclasses import dataclass, field
from urllib.parse import urlsplit


@dataclass
class AptSource:
    uri: str
    suite: str
    components: list[str]
    line: int
    architectures: list[str] = field(default_factory=list)
    signed_by: str | None = None

    def supports_architecture(self, arch):
        return (
            not self.architectures
            or arch in self.architectures
        )


# Traditional APT repository syntax:
# deb [options] URI suite components

SOURCE_PATTERN = re.compile(
    r"^deb\s+"
    r"(?:\[(?P<options>[^\]]+)\]\s+)?"
    r"(?P<uri>\S+)\s+"
    r"(?P<suite>\S+)"
    r"(?:\s+(?P<components>.+))?$"
)


def valid_uri(uri):

    parsed = urlsplit(uri)

    return (
        parsed.scheme in {"http", "https"}
        and bool(parsed.hostname)
        and not parsed.username
        and not parsed.password
        and "$" not in uri
    )


def parse_options(options):

    result = {}

    if not options:
        return result

    for option in shlex.split(options):

        key, separator, value = option.partition("=")

        if separator:
            result[key] = value

    return result


def parse_deb_source(content, line):

    content = content.strip()

    match = SOURCE_PATTERN.fullmatch(content)

    if not match:
        return None

    uri = match.group("uri")
    suite = match.group("suite")

    if not valid_uri(uri):
        return None

    if "$" in suite:
        return None

    options = parse_options(
        match.group("options")
    )

    components = (
        match.group("components") or ""
    ).split()

    architectures = [
        arch
        for arch in options.get("arch", "").split(",")
        if arch
    ]

    return AptSource(
        uri=uri.rstrip("/"),
        suite=suite,
        components=components,
        line=line,
        architectures=architectures,
        signed_by=options.get("signed-by")
    )


# Parse Deb822 repository declarations.

def parse_deb822(content, line):

    sources = []

    for paragraph in re.split(
        r"\n\s*\n",
        content.strip()
    ):

        fields = {}
        current_field = None

        for raw_line in paragraph.splitlines():

            if raw_line.startswith((" ", "\t")):
                if current_field:
                    fields[current_field] += (
                        " " + raw_line.strip()
                    )
                continue

            if ":" not in raw_line:
                continue

            key, value = raw_line.split(":", 1)

            current_field = key.strip().lower()

            fields[current_field] = value.strip()

        if fields.get("enabled", "yes").lower() == "no":
            continue

        if "deb" not in fields.get("types", "").split():
            continue

        uris = fields.get("uris", "").split()
        suites = fields.get("suites", "").split()

        components = fields.get(
            "components", ""
        ).split()

        architectures = fields.get(
            "architectures", ""
        ).split()

        for uri in uris:

            if not valid_uri(uri):
                continue

            for suite in suites:

                if "$" in suite:
                    continue

                sources.append(
                    AptSource(
                        uri=uri.rstrip("/"),
                        suite=suite,
                        components=components,
                        line=line,
                        architectures=architectures,
                        signed_by=fields.get("signed-by")
                    )
                )

    return sources


# Detect literal echo declarations.

def parse_echo_source(command, line):

    if not re.search(
        r"/etc/apt/(?:sources\.list|sources\.list\.d/)",
        command
    ):
        return []

    try:

        tokens = shlex.split(
            command,
            comments=True
        )

    except ValueError:
        return []

    if not tokens or tokens[0] != "echo":
        return []

    for token in tokens[1:]:

        if token.startswith("deb "):

            source = parse_deb_source(
                token,
                line
            )

            if source:
                return [source]

    return []


# Detect repository declarations inside heredocs.

HEREDOC_PATTERN = re.compile(
    r"<<-?\s*['\"]?(?P<delimiter>\w+)['\"]?"
)


def detect_sources(definition):

    sources = []

    for section in definition.get_sections("post"):

        lines = section.content.splitlines()

        index = 0

        while index < len(lines):

            line_number = section.line + index + 1

            command = lines[index].strip()

            # Join shell line continuations.
            while (
                command.endswith("\\")
                and index + 1 < len(lines)
            ):

                index += 1

                command = (
                    command[:-1]
                    + " "
                    + lines[index].strip()
                )

            heredoc = HEREDOC_PATTERN.search(command)

            if heredoc:

                delimiter = heredoc.group("delimiter")

                body = []

                index += 1

                while index < len(lines):

                    if lines[index].strip() == delimiter:
                        break

                    body.append(lines[index])

                    index += 1

                if "/etc/apt/" in command:

                    content = "\n".join(body)

                    if ".sources" in command:

                        sources.extend(
                            parse_deb822(
                                content,
                                line_number
                            )
                        )

                    else:

                        for entry in body:

                            source = parse_deb_source(
                                entry,
                                line_number
                            )

                            if source:
                                sources.append(source)

                index += 1

                continue

            sources.extend(
                parse_echo_source(
                    command,
                    line_number
                )
            )

            index += 1

    return sources
