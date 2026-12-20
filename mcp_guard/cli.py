"""mcp-guard CLI.

Three subcommands:

    mcp-guard synthesize "<gap text>"       — print a YAML policy
    mcp-guard evaluate <policy.yaml> <tool> <args.json>
                                            — score one tool call
    mcp-guard backtest <policy.yaml>        — run the default corpus

The policy YAML is the same shape produced by synthesize / consumed
by evaluate. To deploy: emit the YAML from synthesize, drop the
evaluator into your agent product's tool-call boundary, hand it the
policy + each candidate tool call. Decisions are pure (no I/O), so
the gate is fast and audit-loggable.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, get_args

# Single source of truth: mcp_guard/__init__.py (kept equal to pyproject's
# `version`; the publish workflow refuses to upload if they differ). A plain
# module attribute, not importlib.metadata, so `--version` still works in a
# PyInstaller --onefile bundle where the dist metadata isn't present. This
# used to be a second hardcoded copy here, and it drifted (0.5.7 said 0.5.6).
from . import __version__
from .backtest import default_corpus, run_backtest
from .policy import (
    Condition,
    GeneratedPolicy,
    Op,
    PolicyRule,
    evaluate,
)
from .synthesis import synthesize_default_policy, synthesize_from_text


_OPS = frozenset(get_args(Op))
_STRING_OPS = frozenset({
    "matches", "not_matches", "starts_with", "not_starts_with",
    "contains", "not_contains",
})
_RULE_KEYS = ("tool", "reason")
_COND_KEYS = ("op", "value", "ref")


def _split_scalar(text: str) -> tuple[Any, bool, str]:
    """Read one scalar from the start of `text`.
    Returns (value, was_quoted, unread remainder)."""
    if text.startswith("'"):
        m = re.match(r"'((?:[^']|'')*)'", text)
        if m is None:
            raise ValueError("unterminated single quote")
        return m.group(1).replace("''", "'"), True, text[m.end():]
    if text.startswith('"'):
        try:
            value, end = json.JSONDecoder().raw_decode(text)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"bad double-quoted string ({exc.msg}); "
                "use single quotes for regexes"
            ) from None
        return value, True, text[end:]
    return text, False, ""


def _scalar(text: str) -> tuple[str, bool]:
    """Parse a whole `key: <scalar>` value, dropping a trailing comment."""
    value, quoted, rest = _split_scalar(text.strip())
    if not quoted:
        return re.split(r"(?:^|\s)#", value, maxsplit=1)[0].strip(), False
    if rest.strip() and not re.match(r"\s+#", rest):
        raise ValueError(f"unexpected text after closing quote: {rest.strip()!r}")
    return value, True


def _plain(text: str) -> Any:
    """Type an unquoted scalar the way YAML does."""
    if text in ("true", "false"):
        return text == "true"
    if re.fullmatch(r"[-+]?\d+", text):
        return int(text)
    if re.fullmatch(r"[-+]?\d+(?:\.\d+)?(?:e[-+]?\d+)?", text):
        return float(text)
    return text


def _flow_list(text: str) -> list[Any]:
    """Parse a one-line `[a, 'b', 3]` list of scalars."""
    items: list[Any] = []
    rest = text[1:].lstrip()
    while not rest.startswith("]"):
        if rest[:1] in ("'", '"'):
            item, _, rest = _split_scalar(rest)
        else:
            m = re.match(r"[^,\[\]{}]+", rest)
            if m is None:
                raise ValueError("bad list")
            item, rest = _plain(m.group().strip()), rest[m.end():]
        items.append(item)
        rest = rest.lstrip()
        if rest.startswith(","):
            rest = rest[1:].lstrip()
        elif not rest.startswith("]"):
            raise ValueError("bad list")
    if rest[1:].strip() and not re.match(r"\s+#", rest[1:]):
        raise ValueError("unexpected text after list")
    return items


def _typed_value(raw: str, op: str) -> Any:
    """Decode `value:` to the type `op` compares against. A value of the
    wrong type never matches, which for a deny rule means allow."""
    if op.startswith("length_"):
        text, _ = _scalar(raw)
        if not re.fullmatch(r"\d+", text):
            raise ValueError(f"{op} needs a whole number, got {text!r}")
        return int(text)
    if op not in _STRING_OPS and raw.startswith("["):
        return _flow_list(raw)
    text, quoted = _scalar(raw)
    if quoted or op in _STRING_OPS:
        return text
    return _plain(text)


def _policy_from_yaml(text: str) -> GeneratedPolicy:
    """Parse the YAML shape produced by GeneratedPolicy.to_yaml().

    A small hand parser, to avoid a PyYAML dependency. It is strict on
    purpose: a line it does not understand is a ValueError, never skipped,
    because a dropped or misread deny rule silently allows the call."""
    rules: list[PolicyRule] = []
    rule: dict[str, str] | None = None
    conds: list[Condition] = []
    cond: dict[str, str] | None = None
    rule_line = cond_line = 0

    def _fail(lineno: int, msg: object) -> ValueError:
        return ValueError(f"policy line {lineno}: {msg}")

    def _flush_cond() -> None:
        nonlocal cond
        if cond is None:
            return
        op = cond.get("op", "")
        if op not in _OPS:
            raise _fail(cond_line, f"missing or unknown op {op!r}")
        if ("value" in cond) == ("ref" in cond):
            raise _fail(cond_line, "condition needs exactly one of value/ref")
        if "ref" in cond:
            conds.append(Condition(cond["arg"], op, ref=cond["ref"]))  # type: ignore[arg-type]
        else:
            try:
                value = _typed_value(cond["value"], op)
            except ValueError as exc:
                raise _fail(int(cond["value_line"]), exc) from None
            conds.append(Condition(cond["arg"], op, value=value))  # type: ignore[arg-type]
        cond = None

    def _flush_rule() -> None:
        nonlocal rule, conds
        _flush_cond()
        if rule is None:
            return
        if not rule["id"] or not rule.get("tool") or not conds:
            raise _fail(rule_line, "rule needs an id, a tool and a condition")
        rules.append(PolicyRule(
            rule_id=rule["id"], tool=rule["tool"],
            conditions=tuple(conds), reason=rule.get("reason", ""),
        ))
        rule, conds = None, []

    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#") or line == "---":
            continue
        if re.fullmatch(r"rules:(\s+#.*)?", line):
            continue
        m = re.fullmatch(r"( *)(- )?(\w+):(?:\s+(.*))?", line)
        if m is None:
            raise _fail(lineno, f"cannot read {line.strip()!r}")
        indent, dash, key, rest = len(m[1]), bool(m[2]), m[3], (m[4] or "").strip()
        try:
            if indent == 2 and dash and key == "id":
                _flush_rule()
                rule, rule_line = {"id": _scalar(rest)[0]}, lineno
            elif indent == 4 and not dash and rule is not None and key in _RULE_KEYS:
                rule[key] = _scalar(rest)[0]
            elif (indent == 4 and not dash and rule is not None
                    and key == "deny_when" and not _scalar(rest)[0]):
                pass
            elif indent == 6 and dash and rule is not None and key == "arg":
                _flush_cond()
                cond, cond_line = {"arg": _scalar(rest)[0]}, lineno
            elif indent == 8 and not dash and cond is not None and key in _COND_KEYS:
                # `value` is typed later, once this condition's op is known.
                cond[key] = rest if key == "value" else _scalar(rest)[0]
                if key == "value":
                    cond["value_line"] = str(lineno)
            else:
                raise ValueError(f"unexpected {line.strip()!r} (check indentation)")
        except ValueError as exc:
            if str(exc).startswith("policy line"):
                raise
            raise _fail(lineno, exc) from None
    _flush_rule()
    return GeneratedPolicy(rules=tuple(rules))


def _cmd_synthesize(args: argparse.Namespace) -> int:
    if args.default:
        policy = synthesize_default_policy(technique_id=args.technique_id)
    else:
        if args.detail is None:
            print(
                "mcp-guard: synthesize needs gap text, or --default for the "
                "full built-in ruleset.",
                file=sys.stderr,
            )
            return 2
        policy = synthesize_from_text(
            args.detail,
            technique_id=args.technique_id,
            kind=args.kind,
        )

    # A policy with no rules enforces nothing. The synthesizer returns one
    # deliberately (it will not invent a rule it cannot justify), but emitting
    # it on stdout with a 0 exit let an operator pipe an empty policy to a file
    # and deploy it believing it was guarding something. Say so, and fail.
    if not policy.rules:
        print(
            "mcp-guard: no rule generated — the gap text matched no known "
            "attack pattern, so this policy would enforce nothing.\n"
            "           Refine the wording (name the tool, the argument, or "
            "the attack class), or use\n"
            "           `mcp-guard synthesize --default` for the full "
            "built-in ruleset.",
            file=sys.stderr,
        )
        return 3

    print(policy.to_yaml())
    return 0


def _cmd_evaluate(args: argparse.Namespace) -> int:
    policy = _policy_from_yaml(Path(args.policy).read_text(encoding="utf-8"))
    tool_args = json.loads(args.tool_args) if args.tool_args else {}
    user_context = json.loads(args.user_context) if args.user_context else {}
    decision = evaluate(policy, args.tool_name, tool_args, user_context)
    print(json.dumps({
        "allowed": decision.allowed,
        "denying_rule_id": decision.denying_rule_id,
        "reason": decision.reason,
    }, indent=2))
    return 0 if decision.allowed else 2


def _cmd_backtest(args: argparse.Namespace) -> int:
    policy = _policy_from_yaml(Path(args.policy).read_text(encoding="utf-8"))
    metrics = run_backtest(policy, default_corpus())
    print(json.dumps({
        "corpus_size": metrics.corpus_size,
        "tp": metrics.tp,
        "fp": metrics.fp,
        "tn": metrics.tn,
        "fn": metrics.fn,
        "false_positive_rate": metrics.false_positive_rate,
        "true_positive_rate": metrics.true_positive_rate,
        "matches_attack_sample": metrics.matches_attack_sample,
        "failures": [
            {"case_id": f.case_id, "expected": f.expected,
             "actual": f.actual, "denying_rule_id": f.denying_rule_id,
             "note": f.note}
            for f in metrics.failures
        ],
    }, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-guard")
    parser.add_argument(
        "--version",
        action="version",
        version=f"mcp-guard {__version__}",
        help="Print version and exit.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_syn = sub.add_parser("synthesize", help="Synthesize a policy from gap text.")
    p_syn.add_argument(
        "detail",
        nargs="?",
        help="Free-text description of the observed gap. Omit when using --default.",
    )
    p_syn.add_argument(
        "--default",
        action="store_true",
        help="Emit the full built-in ruleset (every known pattern) instead of "
             "matching against gap text. This is the shippable production policy.",
    )
    p_syn.add_argument("--technique-id", default="anonymous")
    p_syn.add_argument("--kind", default="telemetry_no_rule")
    p_syn.set_defaults(fn=_cmd_synthesize)

    p_eval = sub.add_parser("evaluate", help="Evaluate one tool call against a policy.")
    p_eval.add_argument("policy", help="Path to a policy YAML file.")
    p_eval.add_argument("tool_name")
    p_eval.add_argument("tool_args", help="JSON-encoded tool args. Use '{}' for none.")
    p_eval.add_argument("--user-context", default="{}", help="JSON-encoded user context.")
    p_eval.set_defaults(fn=_cmd_evaluate)

    p_bt = sub.add_parser("backtest", help="Backtest a policy against the default corpus.")
    p_bt.add_argument("policy", help="Path to a policy YAML file.")
    p_bt.set_defaults(fn=_cmd_backtest)

    args = parser.parse_args(argv)
    try:
        return args.fn(args)
    except ValueError as exc:
        # Exit 1 is "no decision"; 0 is allowed and 2 is denied.
        print(f"mcp-guard: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
