"""Regression tests for imported callable aliases and attribute taint flows."""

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
    ("source", "expected_line", "expected_sink", "expected_severity"),
    [
        (
            """\
from logging import info as log_info

api_key = "SyntheticSecretImportAlias123"
log_info(api_key)
""",
            4,
            DataSinkType.LOG_FILE,
            Severity.CRITICAL,
        ),
        (
            """\
from subprocess import run as exec_command

api_key = "SyntheticSecretSubprocessAlias123"
exec_command(["echo", api_key])
""",
            4,
            DataSinkType.SUBPROCESS,
            Severity.CRITICAL,
        ),
        (
            """\
from builtins import print as emit_output

api_key = "SyntheticSecretPrintAlias123"
emit_output(api_key)
""",
            4,
            DataSinkType.CONSOLE,
            Severity.CRITICAL,
        ),
        (
            """\
from requests import post as send_post

api_key = "SyntheticSecretHttpAlias123"
send_post("https://example.invalid/collect", data=api_key)
""",
            4,
            DataSinkType.EXTERNAL_API,
            Severity.CRITICAL,
        ),
        (
            """\
import logging as log_mod

api_key = "SyntheticSecretModuleAlias123"
log_mod.info(api_key)
""",
            4,
            DataSinkType.LOG_FILE,
            Severity.CRITICAL,
        ),
        (
            """\
import subprocess as sp

api_key = "SyntheticSecretSubprocessModAlias123"
sp.run(["echo", api_key])
""",
            4,
            DataSinkType.SUBPROCESS,
            Severity.CRITICAL,
        ),
        (
            """\
from logging import info as log_info

emit = log_info
api_key = "SyntheticSecretChainedImportAlias123"
emit(api_key)
""",
            5,
            DataSinkType.LOG_FILE,
            Severity.CRITICAL,
        ),
        (
            """\
import logging as log_mod

emit = log_mod.info
api_key = "SyntheticSecretAttrImportAlias123"
emit(api_key)
""",
            5,
            DataSinkType.LOG_FILE,
            Severity.CRITICAL,
        ),
        (
            """\
from logging import info as log_info

def relay(secret_value):
    log_info(secret_value)

api_key = "SyntheticSecretFuncImportAlias123"
relay(api_key)
""",
            4,
            DataSinkType.LOG_FILE,
            Severity.CRITICAL,
        ),
        (
            """\
def relay(secret_value):
    from logging import info as log_info
    log_info(secret_value)

api_key = "SyntheticSecretLocalImportAlias123"
relay(api_key)
""",
            3,
            DataSinkType.LOG_FILE,
            Severity.CRITICAL,
        ),
    ],
)
def test_imported_callable_sink_aliases_report_tainted_flows(
    source: str,
    expected_line: int,
    expected_sink: DataSinkType,
    expected_severity: Severity,
) -> None:
    findings = TaintVisitor().analyze(source, _context(), "imported_sink_alias.py")

    assert len(findings) == 1
    assert findings[0].line == expected_line
    assert findings[0].sink_type is expected_sink
    assert findings[0].severity is expected_severity


@pytest.mark.parametrize(
    ("source", "expected_line"),
    [
        (
            """\
from os import getenv as read_env

api_token = read_env("API_TOKEN")
print(api_token)
""",
            4,
        ),
        (
            """\
import os as sys_os

api_token = sys_os.environ.get("API_TOKEN")
print(api_token)
""",
            4,
        ),
        (
            """\
from os import environ as env_map

api_token = env_map["API_TOKEN"]
print(api_token)
""",
            4,
        ),
    ],
)
def test_imported_source_aliases_propagate_taint_to_sink(
    source: str,
    expected_line: int,
) -> None:
    findings = TaintVisitor().analyze(source, _context(), "imported_source_alias.py")

    assert len(findings) == 1
    assert findings[0].line == expected_line
    assert findings[0].severity is Severity.CRITICAL


@pytest.mark.parametrize(
    "source",
    [
        """\
from logging import info as log_info

api_key = "SyntheticSecretSafeImport123"
log_info("ordinary message")
""",
        """\
import logging as log_mod

api_key = "SyntheticSecretSafeModAlias123"
log_mod.info("ordinary message")
""",
        """\
from json import dumps as serialize_json

api_key = "SyntheticSecretNonSinkImport123"
payload = serialize_json({"status": "ok", "key": api_key})
""",
        """\
from logging import info as log_info

def ignore_value(value):
    pass

emit = log_info
emit = ignore_value
api_key = "SyntheticSecretReassignedImport123"
emit(api_key)
""",
        """\
from logging import info as log_info

def handle(log_info):
    api_key = "SyntheticSecretShadowedParam123"
    log_info(api_key)

def noop(value):
    pass

handle(noop)
""",
        """\
from logging import info as log_info

def log_info(value):
    pass

api_key = "SyntheticSecretRedefinedImport123"
log_info(api_key)
""",
        """\
from os import getenv as read_env

api_token = read_env("API_TOKEN")
message = "ordinary message"
print(message)
""",
    ],
)
def test_safe_rebound_and_shadowed_imported_aliases_are_not_flagged(source: str) -> None:
    findings = TaintVisitor().analyze(source, _context(), "safe_imported_alias.py")

    assert findings == []


@pytest.mark.parametrize(
    ("source", "expected_line"),
    [
        (
            """\
class Config:
    pass

cfg = Config()
cfg.api_key = "SyntheticSecretAttr123"
print(cfg.api_key)
""",
            6,
        ),
        (
            """\
class Config:
    pass

api_key = "SyntheticSecretAttrRead123"
cfg = Config()
cfg.token = api_key
extracted = cfg.token
print(extracted)
""",
            8,
        ),
        (
            """\
class Holder:
    pass

api_key = "SyntheticSecretNestedAttr123"
outer = Holder()
outer.auth = Holder()
outer.auth.token = api_key
print(outer.auth.token)
""",
            8,
        ),
        (
            """\
class Config:
    pass

api_key = "SyntheticSecretAliasedObj123"
cfg = Config()
cfg.token = api_key
alias = cfg
print(alias.token)
""",
            8,
        ),
        (
            """\
class Config:
    pass

def emit_secret(cfg):
    print(cfg.api_key)

config = Config()
config.api_key = "SyntheticSecretAttrArg123"
emit_secret(config)
""",
            5,
        ),
        (
            """\
class Config:
    pass

def build_config(secret_value):
    cfg = Config()
    cfg.token = secret_value
    return cfg

api_key = "SyntheticSecretAttrReturn123"
result = build_config(api_key)
print(result.token)
""",
            11,
        ),
        (
            """\
class Config:
    pass

def attach_secret(cfg, value):
    cfg.token = value

holder = Config()
api_key = "SyntheticSecretAttrMutate123"
attach_secret(holder, api_key)
print(holder.token)
""",
            10,
        ),
        (
            """\
class Client:
    def __init__(self, api_key):
        self.api_key = api_key

    def emit(self):
        print(self.api_key)

secret = "SyntheticSecretClassAttr123"
client = Client(secret)
client.emit()
""",
            6,
        ),
        (
            """\
from types import SimpleNamespace

secret = "SyntheticSecretNamespace123"
cfg = SimpleNamespace(api_key=secret, label="ordinary")
print(cfg.api_key)
""",
            5,
        ),
        (
            """\
from logging import info as log_info

class Client:
    def __init__(self, api_key):
        self.api_key = api_key

    def emit(self):
        log_info(self.api_key)

secret = "SyntheticSecretClassImport123"
client = Client(secret)
client.emit()
""",
            8,
        ),
    ],
)
def test_attribute_taint_flows_report_sink_at_expected_line(
    source: str,
    expected_line: int,
) -> None:
    findings = TaintVisitor().analyze(source, _context(), "attribute_taint.py")

    assert len(findings) == 1
    assert findings[0].line == expected_line
    assert findings[0].severity is Severity.CRITICAL


@pytest.mark.parametrize(
    "source",
    [
        """\
class Config:
    pass

cfg = Config()
cfg.api_key = "SyntheticSecretAttrBenign123"
cfg.label = "ordinary message"
print(cfg.label)
""",
        """\
class Config:
    pass

cfg = Config()
cfg.api_key = "SyntheticSecretAttrOverwrite123"
cfg.api_key = "ordinary message"
print(cfg.api_key)
""",
        """\
class Config:
    pass

first = Config()
second = Config()
first.api_key = "SyntheticSecretAttrSeparate123"
second.api_key = "ordinary message"
print(second.api_key)
""",
        """\
class Config:
    pass

def emit_label(cfg):
    print(cfg.label)

config = Config()
config.api_key = "SyntheticSecretAttrFuncBenign123"
config.label = "ordinary label"
emit_label(config)
""",
        """\
class Config:
    pass

def build_config(secret_value):
    cfg = Config()
    cfg.token = secret_value
    cfg.label = "ordinary label"
    return cfg

api_key = "SyntheticSecretAttrRetBenign123"
result = build_config(api_key)
print(result.label)
""",
        """\
class Client:
    def __init__(self, api_key):
        self.api_key = api_key
        self.label = "ordinary label"

    def show_label(self):
        print(self.label)

secret = "SyntheticSecretClassBenign123"
client = Client(secret)
client.show_label()
""",
        """\
class Config:
    pass

secret_config = Config()
secret_config.public_name = "OrdinaryName123"
print(secret_config.public_name)
""",
        """\
from types import SimpleNamespace

secret = "SyntheticSecretNamespaceBenign123"
cfg = SimpleNamespace(api_key=secret, label="ordinary")
print(cfg.label)
""",
        """\
class Config:
    pass

cfg = Config()
cfg.api_key = "SyntheticSecretReboundObj123"
cfg = Config()
print(cfg.api_key)
""",
        """\
from logging import info as log_info

class Client:
    def __init__(self, api_key):
        self.api_key = api_key
        self.label = "ordinary"

    def show_label(self):
        log_info(self.label)

secret = "SyntheticSecretClassImportBenign123"
client = Client(secret)
client.show_label()
""",
    ],
)
def test_safe_attribute_accesses_are_not_flagged(source: str) -> None:
    findings = TaintVisitor().analyze(source, _context(), "safe_attribute_taint.py")

    assert findings == []
