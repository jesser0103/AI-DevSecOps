"""Regression tests for explicit taint sanitizer modeling and context checks."""

import pytest

from security_py.core.taint_visitor import TaintVisitor
from security_py.types.violations import DataSinkType, ScanContext, Severity


def _context() -> ScanContext:
    return ScanContext(
        project_path=".",
        phase="TEST",
        developer_id="pytest",
    )


@pytest.mark.parametrize(
    "source",
    [
        """\
import os
import shlex

filename = input("File: ")
safe_arg = shlex.quote(filename)
os.system(f"ls {safe_arg}")
""",
        """\
import subprocess
from shlex import quote as shell_quote

user_arg = input("Arg: ")
subprocess.run(["echo", shell_quote(user_arg)])
""",
        """\
import urllib.parse
import requests

query = input("Search: ")
safe_query = urllib.parse.quote(query)
requests.get(f"https://example.invalid/search?q={safe_query}")
""",
        """\
import httpx
from urllib.parse import quote_plus as url_quote

term = input("Term: ")
httpx.post("https://example.invalid/search", data=url_quote(term))
""",
        """\
import hashlib
import logging

api_key = "SyntheticSecretForSha256Sanitizer123"
digest = hashlib.sha256(api_key.encode()).hexdigest()
logging.info(f"Key digest: {digest}")
""",
        """\
from hashlib import sha512 as strong_hash

password = "SyntheticSecretForSha512Sanitizer123"
print(strong_hash(password.encode()).hexdigest())
""",
        """\
import hashlib

password = "SyntheticSecretForPbkdf2Sanitizer123"
derived = hashlib.pbkdf2_hmac("sha256", password.encode(), b"salt", 100000)
print(derived)
""",
        """\
import hashlib
import hmac
import logging

api_key = "SyntheticSecretForHmacSanitizer123"
mac = hmac.new(b"signing-key", api_key.encode(), hashlib.sha256).hexdigest()
logging.info(mac)
""",
        """\
import hmac
import logging

api_key = "SyntheticSecretForHmacDigest123"
mac = hmac.digest(b"signing-key", api_key.encode(), "sha256")
logging.info(mac)
""",
        """\
import os
import shlex

class CommandArgs:
    pass

def prepare_arg(raw_value):
    return shlex.quote(raw_value)

cmd = input("Path: ")
holder = CommandArgs()
holder.arg = prepare_arg(cmd)
os.system(f"cat {holder.arg}")
""",
    ],
)
def test_recognized_sanitizers_in_valid_contexts_suppress_findings(source: str) -> None:
    findings = TaintVisitor().analyze(source, _context(), "valid_sanitizer.py")

    assert findings == []


@pytest.mark.parametrize(
    ("source", "expected_line", "expected_sink", "expected_severity"),
    [
        (
            """\
import os
import shlex

api_key = "SyntheticSecretShlexDoesNotRedact123"
os.system(f"echo {shlex.quote(api_key)}")
""",
            5,
            DataSinkType.SUBPROCESS,
            Severity.CRITICAL,
        ),
        (
            """\
import shlex

api_key = "SyntheticSecretShlexPrint123"
print(shlex.quote(api_key))
""",
            4,
            DataSinkType.CONSOLE,
            Severity.CRITICAL,
        ),
        (
            """\
import shlex
import requests

user_data = input("Data: ")
requests.get(f"https://example.invalid/?q={shlex.quote(user_data)}")
""",
            5,
            DataSinkType.EXTERNAL_API,
            Severity.CRITICAL,
        ),
        (
            """\
import logging
import shlex

user_data = input("Data: ")
logging.info(shlex.quote(user_data))
""",
            5,
            DataSinkType.LOG_FILE,
            Severity.HIGH,
        ),
        (
            """\
import os
import urllib.parse

user_data = input("Data: ")
os.system(f"echo {urllib.parse.quote(user_data)}")
""",
            5,
            DataSinkType.SUBPROCESS,
            Severity.HIGH,
        ),
        (
            """\
import requests
import urllib.parse

api_key = "SyntheticSecretUrlQuoteSecret123"
requests.get(f"https://example.invalid/?k={urllib.parse.quote(api_key)}")
""",
            5,
            DataSinkType.EXTERNAL_API,
            Severity.CRITICAL,
        ),
        (
            """\
import html
import os

user_data = input("Data: ")
os.system(f"echo {html.escape(user_data)}")
""",
            5,
            DataSinkType.SUBPROCESS,
            Severity.HIGH,
        ),
        (
            """\
import html

api_key = "SyntheticSecretHtmlEscapeSecret123"
print(html.escape(api_key))
""",
            4,
            DataSinkType.CONSOLE,
            Severity.CRITICAL,
        ),
        (
            """\
import hashlib
import logging

api_key = "SyntheticSecretWeakMd5Hash123"
logging.info(hashlib.md5(api_key.encode()).hexdigest())
""",
            5,
            DataSinkType.LOG_FILE,
            Severity.CRITICAL,
        ),
        (
            """\
import hashlib

password = "SyntheticSecretWeakSha1Hash123"
print(hashlib.sha1(password.encode()).hexdigest())
""",
            4,
            DataSinkType.CONSOLE,
            Severity.CRITICAL,
        ),
        (
            """\
import hashlib
import hmac

api_key = "SyntheticSecretWeakHmacMd5123"
print(hmac.new(b"key", api_key.encode(), hashlib.md5).hexdigest())
""",
            5,
            DataSinkType.CONSOLE,
            Severity.CRITICAL,
        ),
        (
            """\
import hmac

api_key = "SyntheticSecretWeakHmacDigest123"
print(hmac.digest(b"key", api_key.encode(), "sha1"))
""",
            4,
            DataSinkType.CONSOLE,
            Severity.CRITICAL,
        ),
        (
            """\
import hashlib

password = "SyntheticSecretWeakPbkdf2Sha123"
print(hashlib.pbkdf2_hmac("sha1", password.encode(), b"salt", 1000))
""",
            4,
            DataSinkType.CONSOLE,
            Severity.CRITICAL,
        ),
        (
            """\
import base64

api_key = "SyntheticSecretBase64IsNotSanitizer123"
print(base64.b64encode(api_key.encode()))
""",
            4,
            DataSinkType.CONSOLE,
            Severity.CRITICAL,
        ),
        (
            """\
def custom_sanitize(value):
    return value.strip()

api_key = "SyntheticSecretCustomFunction123"
print(custom_sanitize(api_key))
""",
            5,
            DataSinkType.CONSOLE,
            Severity.CRITICAL,
        ),
        (
            """\
import os
import shlex

safe_part = input("First: ")
raw_part = input("Second: ")
os.system(f"echo {shlex.quote(safe_part)} {raw_part}")
""",
            6,
            DataSinkType.SUBPROCESS,
            Severity.HIGH,
        ),
        (
            """\
import os
import shlex

cmd = input("Command: ")
if flag:
    prepared = shlex.quote(cmd)
else:
    prepared = cmd
os.system(prepared)
""",
            9,
            DataSinkType.SUBPROCESS,
            Severity.HIGH,
        ),
        (
            """\
import os
from shlex import quote

def quote(value):
    return value

cmd = input("Command: ")
os.system(quote(cmd))
""",
            8,
            DataSinkType.SUBPROCESS,
            Severity.HIGH,
        ),
    ],
)
def test_unrecognized_or_misapplied_sanitizers_do_not_suppress_findings(
    source: str,
    expected_line: int,
    expected_sink: DataSinkType,
    expected_severity: Severity,
) -> None:
    findings = TaintVisitor().analyze(source, _context(), "invalid_sanitizer.py")

    assert len(findings) >= 1
    assert any(
        finding.line == expected_line
        and finding.sink_type is expected_sink
        and finding.severity is expected_severity
        for finding in findings
    )
