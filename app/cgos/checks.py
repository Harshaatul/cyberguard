"""
Did a command the learner ran complete a challenge (or a lesson step)?

A check is written in the content files and NEVER sent to the browser:

    {"commands": ["grep", "uniq"],            every one of these ran in the same pipeline
     "reads": ["/var/log/auth.log"],          the pipeline actually read these files
     "output_contains": ["203.0.113.77"],     the screen output contains these texts
     "output_regex": "^\\s*46\\s+203\\.0\\.113\\.77$",   ... and matches this pattern
     "max_lines": 30,                         ... and is short (a targeted search, not the whole log)
     "allow_failure": false}                  the pipeline must succeed (exit code 0) unless true

Checking the WORK (which files were read, which tools were chained) rather than a typed
answer means you cannot pass by guessing: you pass by doing the investigation.
"""

import re

CHECK_KEYS = {"commands", "reads", "output_contains", "output_regex", "max_lines", "allow_failure",
              "type", "success_text"}


def validate(check: dict, where: str) -> None:
    unknown = set(check) - CHECK_KEYS
    if unknown:
        raise ValueError(f"{where}: unknown check keys {sorted(unknown)}")
    if not any(check.get(k) for k in ("commands", "reads", "output_contains", "output_regex")):
        raise ValueError(f"{where}: a check needs at least one condition")
    if check.get("output_regex"):
        re.compile(check["output_regex"], re.MULTILINE)


def matches(check: dict, result) -> bool:
    """`result` is a shell PipelineResult: commands, output, exit_code, files_read."""
    if result.exit_code != 0 and not check.get("allow_failure"):
        return False
    if any(name not in result.commands for name in check.get("commands", [])):
        return False
    if any(path not in result.files_read for path in check.get("reads", [])):
        return False
    output = result.output
    if any(text not in output for text in check.get("output_contains", [])):
        return False
    pattern = check.get("output_regex")
    if pattern and not re.search(pattern, output, re.MULTILINE):
        return False
    limit = check.get("max_lines")
    if limit and len(output.strip().splitlines()) > limit:
        return False
    return True
