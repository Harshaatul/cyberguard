"""
The command-line parser: turns one typed line into a list of commands to run.

Supported, like bash:
    'single quotes'  "double quotes"  back\\slash escapes
    $HOME  ${USER}  ~            (variables and the home folder)
    *  ?  [abc]                  (wildcards, expanded later against the virtual files)
    a | b | c                    (pipes: the output of a becomes the input of b)
    > file   >> file   < file    (redirects)  2> file  2>&1
    a ; b    a && b    a || b    (run one after another / only if it worked / only if it failed)

Not supported on purpose (clear error messages instead): $(...) and `...` command
substitution, background jobs with &, and here-documents <<.
"""

from dataclasses import dataclass, field

GLOB_CHARS = set("*?[")
STATUS_MARK = "\x00status\x00"  # stands for $? until the command actually runs
OPERATORS = ("&&", "||", ">>", "2>>", "2>&1", "2>", "|", ";", ">", "<", "&")


class ParseError(Exception):
    pass


@dataclass
class Word:
    text: str
    pattern: str | None = None  # set when the word has an unquoted wildcard


@dataclass
class Command:
    words: list[Word] = field(default_factory=list)
    stdin: Word | None = None
    stdout: Word | None = None
    stdout_append: bool = False
    stderr: Word | None = None
    stderr_append: bool = False
    stderr_to_stdout: bool = False


@dataclass
class Pipeline:
    commands: list[Command]
    connector: str = ";"  # how it joins to the PREVIOUS pipeline: ; && ||


def _escape_glob(char: str) -> str:
    return f"[{char}]" if char in GLOB_CHARS else char


def tokenize(line: str, env: dict[str, str]) -> list[Word | str]:
    """Split a line into Words and operator strings."""
    tokens: list[Word | str] = []
    text: list[str] = []
    pattern: list[str] = []
    has_word = has_glob = False
    i, n = 0, len(line)

    def flush():
        nonlocal text, pattern, has_word, has_glob
        if has_word:
            tokens.append(Word("".join(text), "".join(pattern) if has_glob else None))
        text, pattern, has_word, has_glob = [], [], False, False

    def add(chars: str, quoted: bool):
        nonlocal has_word, has_glob
        has_word = True
        text.append(chars)
        for char in chars:
            if quoted:
                pattern.append(_escape_glob(char))
            else:
                pattern.append(char)
                has_glob = has_glob or char in GLOB_CHARS

    def variable(start: int) -> tuple[str, int]:
        """Read $NAME or ${NAME} starting at line[start] == '$'. Returns (value, next index)."""
        if start + 1 < n and line[start + 1] == "(":
            raise ParseError("command substitution $(...) is not available in the CyberGuard Terminal")
        if start + 1 < n and line[start + 1] == "{":
            end = line.find("}", start + 2)
            if end == -1:
                raise ParseError("bad substitution: missing '}'")
            return env.get(line[start + 2:end], ""), end + 1
        j = start + 1
        while j < n and (line[j].isalnum() or line[j] == "_"):
            j += 1
        if j == start + 1:
            if j < n and line[j] == "?":
                return STATUS_MARK, j + 1  # filled in when the command runs (see Shell.expand)
            return "$", j
        return env.get(line[start + 1:j], ""), j

    while i < n:
        char = line[i]
        if char in " \t":
            flush()
            i += 1
        elif char == "#" and not has_word:
            break  # a comment: ignore the rest of the line
        elif char == "\\":
            if i + 1 < n:
                add(line[i + 1], quoted=True)
            i += 2
        elif char == "'":
            end = line.find("'", i + 1)
            if end == -1:
                raise ParseError("unexpected end of line while looking for the matching '")
            add(line[i + 1:end], quoted=True)  # '' still makes an (empty) word
            i = end + 1
        elif char == '"':
            j = i + 1
            chunk: list[str] = []
            while j < n and line[j] != '"':
                if line[j] == "\\" and j + 1 < n and line[j + 1] in '"\\$`':
                    chunk.append(line[j + 1])
                    j += 2
                elif line[j] == "$":
                    value, j = variable(j)
                    chunk.append(value)
                elif line[j] == "`":
                    raise ParseError("command substitution `...` is not available in the CyberGuard Terminal")
                else:
                    chunk.append(line[j])
                    j += 1
            if j >= n:
                raise ParseError('unexpected end of line while looking for the matching "')
            add("".join(chunk), quoted=True)
            i = j + 1
        elif char == "`":
            raise ParseError("command substitution `...` is not available in the CyberGuard Terminal")
        elif char == "$":
            value, i = variable(i)
            if value:  # an unset variable outside quotes disappears, like in bash
                add(value, quoted=True)
        elif char == "~" and not has_word and (i + 1 == n or line[i + 1] in "/ \t;|&<>"):
            add(env.get("HOME", "/"), quoted=True)
            i += 1
        elif char in "|;&<>" or (char == "2" and not has_word and line.startswith("2>", i)):
            flush()
            operator = next(op for op in OPERATORS if line.startswith(op, i))
            if operator == "&":
                raise ParseError("background jobs (&) are not available in the CyberGuard Terminal")
            if operator == "<" and line.startswith("<<", i):
                raise ParseError("here-documents (<<) are not available in the CyberGuard Terminal")
            tokens.append(operator)
            i += len(operator)
        else:
            add(char, quoted=False)
            i += 1
    flush()
    return tokens


def parse(line: str, env: dict[str, str]) -> list[Pipeline]:
    """Parse a whole line into pipelines joined by ; && ||."""
    tokens = tokenize(line, env)
    pipelines: list[Pipeline] = []
    commands: list[Command] = []
    current = Command()
    connector = ";"
    i = 0

    def unexpected(token: str):
        return ParseError(f"syntax error near unexpected token '{token}'")

    def end_command(token: str):
        nonlocal current
        if not current.words:
            raise unexpected(token)
        commands.append(current)
        current = Command()

    while i < len(tokens):
        token = tokens[i]
        if isinstance(token, Word):
            current.words.append(token)
        elif token in (">", ">>", "<", "2>", "2>>"):
            target = tokens[i + 1] if i + 1 < len(tokens) else None
            if not isinstance(target, Word):
                raise unexpected(target if isinstance(target, str) else "newline")
            if token == "<":
                current.stdin = target
            elif token.startswith("2"):
                current.stderr, current.stderr_append = target, token == "2>>"
            else:
                current.stdout, current.stdout_append = target, token == ">>"
            i += 1
        elif token == "2>&1":
            current.stderr_to_stdout = True
        elif token == "|":
            end_command("|")
        else:  # ; && ||
            if not current.words and not commands and token == ";" and not pipelines:
                raise unexpected(";")
            end_command(token)
            pipelines.append(Pipeline(commands, connector))
            commands, connector = [], token
        i += 1

    if current.words:
        commands.append(current)
    elif commands:
        raise unexpected("newline")  # the line ended with a pipe: "ls |"
    if commands:
        pipelines.append(Pipeline(commands, connector))
    elif connector in ("&&", "||"):
        raise unexpected("newline")
    return pipelines
