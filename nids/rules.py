"""Loads rules.yaml and checks by hand that it has no mistakes.

Sources: PyYAML (yaml.safe_load); Python stdlib (math).
"""
import math

import yaml

SEVERITIES = ("low", "medium", "high", "critical")
COMMON_FIELDS = ("id", "name", "type", "severity", "mitre")

# Required numeric fields for each rule type
NUMBER_FIELDS = {
    "portscan": ("window_sec", "threshold"),
    "stealth_scan": (),
    "syn_flood": ("window_sec", "threshold", "min_syn_ack_ratio"),
    "icmp_sweep": ("window_sec", "threshold"),
}

DEFAULT_SETTINGS = {"cooldown_sec": 10, "max_keys": 10000}


class RulesError(Exception):
    """Error in the rules file. The text can be shown to the user as is."""


def check_positive(value, field, where):
    # bool is a subclass of int in Python, so "threshold: true" is rejected separately
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RulesError(f"{where}: field '{field}' must be a number, not {value!r}")
    if not math.isfinite(value) or value <= 0:
        raise RulesError(f"{where}: field '{field}' must be greater than 0, not {value!r}")


def check_whole(value, field, where):
    check_positive(value, field, where)
    if not isinstance(value, int):
        raise RulesError(f"{where}: field '{field}' must be a whole number")


def check_common_fields(rule, where):
    for field in COMMON_FIELDS:
        if field not in rule:
            raise RulesError(f"{where}: missing required field '{field}'")
    check_whole(rule["id"], "id", where)
    for field in ("name", "type", "severity", "mitre"):
        if not isinstance(rule[field], str) or not rule[field].strip():
            raise RulesError(f"{where}: field '{field}' must be a non-empty string")


def check_rule(rule, number):
    where = f"Rule #{number}"
    if not isinstance(rule, dict):
        raise RulesError(f"{where}: expected a set of 'key: value' fields")
    check_common_fields(rule, where)

    where = f"Rule id={rule['id']}"
    if rule["type"] not in NUMBER_FIELDS:
        known = ", ".join(NUMBER_FIELDS)
        raise RulesError(f"{where}: unknown type '{rule['type']}'. Allowed: {known}")
    if rule["severity"] not in SEVERITIES:
        raise RulesError(f"{where}: severity must be one of: {', '.join(SEVERITIES)}")

    for field in NUMBER_FIELDS[rule["type"]]:
        if field not in rule:
            raise RulesError(f"{where}: missing required field '{field}'")
        check_positive(rule[field], field, where)
    if "threshold" in rule:
        check_whole(rule["threshold"], "threshold", where)


def check_settings(data):
    user_settings = data.get("settings") or {}
    if not isinstance(user_settings, dict):
        raise RulesError("settings: expected a set of 'key: value' fields")
    settings = dict(DEFAULT_SETTINGS)
    for field, value in user_settings.items():
        if field not in DEFAULT_SETTINGS:
            raise RulesError(f"settings: unknown field '{field}'")
        settings[field] = value
    check_positive(settings["cooldown_sec"], "cooldown_sec", "settings")
    check_whole(settings["max_keys"], "max_keys", "settings")
    return settings


def load_rules(path):
    """Return (list of rules, settings) or raise RulesError."""
    try:
        with open(path, encoding="utf-8") as file:
            # safe_load: plain load can run code from an untrusted YAML file
            data = yaml.safe_load(file)
    except (OSError, UnicodeDecodeError) as error:
        raise RulesError(f"Could not read rules file {path}: {error}")
    except yaml.YAMLError as error:
        raise RulesError(f"YAML error in {path}: {error}")

    if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
        raise RulesError(f"{path}: the file must contain a 'rules:' list")
    if not data["rules"]:
        raise RulesError(f"{path}: the 'rules' list is empty")

    seen_ids = set()
    for number, rule in enumerate(data["rules"], start=1):
        check_rule(rule, number)
        if rule["id"] in seen_ids:
            raise RulesError(f"Rule id={rule['id']} appears twice")
        seen_ids.add(rule["id"])
    return data["rules"], check_settings(data)
