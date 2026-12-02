"""What the whole scanned tree says about one unit -- computed by the program, never by a model.

A lens is shown one function.  Three things it cannot see from there decide many verdicts, and a model
that is not told them makes them up (seen on core_cm23.h, where a verify answered "Cortex-M23 always has
VTOR, so the #else arm is dead code" while the file's own fallback defines ``__VTOR_PRESENT`` as ``0U``):

* does any translation unit reach this file through ``#include`` -- is it part of what is built at all;
* which ``#if`` arms enclose the shown lines from above them, out of sight;
* where the macros those conditions (and the candidate's own lines) name are defined, and as what.

Everything is read off the directives as written (llm/index.py): no preprocessor runs, no ``-I`` search
path is applied and no condition is evaluated.  So the facts are stated as exactly what was established:

* a header is **included** when a translation unit reaches it through includes that each name one file
  (a count of such units is a lower bound: an include two files could satisfy is not followed);
  **unreferenced** when no translation unit reaches it even if every include is resolved as generously as
  its text allows (any file whose path ends with the target); and **unknown** otherwise -- two files share
  the name, or the tree is too small to be a whole build (an uploaded snippet);
* an ``#include MACRO`` is followed through every definition the tree has of the macro; where the tree has
  none, the target can only come from the compiler's command line, and "unreferenced" then carries that
  caveat with the macros' names instead of claiming the file is not built;
* macro definitions are listed with the condition they sit under, never chosen between.

"Unreferenced" is a statement about the scanned tree, shown to the evaluator beside the entry.  It is not
a verdict and no lens may turn it into one: a defect in a file the product does not build is still a
defect in that file, and the entry stays on the list.
"""
from __future__ import annotations

import re
from collections import deque
from collections.abc import Iterable
from typing import Any

from ..i18n import join, tr
from ..includes import normalize_include, resolve_include

FACTS_VERSION = 1
# Only a verify is given the project facts.  A first look was tried with them (2026-12-02, de-labelled sample,
# one model, the 7 first looks that had found a defect): no gain was measured, and each of two runs with the
# facts block under the unit found 2 fewer of the 7 -- on a model that also answers one request differently
# from run to run, so that is not shown to be the block's doing.  Left out to keep a first look's prompt
# byte for byte what it was; a first look can still ask for a macro (need).
FOR_CONTRACTS = ("verdict",)
# Below this many translation units a tree is taken to be a snippet, not a build: "nothing includes this
# header" is then true of every header uploaded on its own, and says nothing.
WHOLE_TREE_MIN_UNITS = 10
MAX_CONDITION = 200
MAX_PRIOR = 4
MAX_DEFINITION = 160
MAX_OUTER = 6
MAX_MACROS = 8
MAX_INNER = 4
MAX_CAVEAT_MACROS = 3
GUARD_WITHIN = 3
GUARD_MIN_LINES = 10
MAX_SHOWN_DEFINITIONS = 3
MAX_FOCUS_LINES = 6
MAX_DIRECT = 3
MAX_FACTS_CHARS = 2200

_OPENERS = {"if", "ifdef", "ifndef"}
_IDENT = re.compile(r"(?<![\w.])[A-Za-z_]\w*")     # not the U of 1U
_VALUE = re.compile(r"#\s*define\s+\w+\b(\([^)]*\))?\s*\S")
_COMMENT = re.compile(r"/\*.*?\*/|//.*$")
_NOT_MACROS = frozenset({"defined", "__has_include", "__has_include_next", "sizeof", "true", "false", "and",
                         "or", "not"})
_LITERAL_TARGET = re.compile(r"[<\"]([^>\"]+)[>\"]\s*$")


# -- extraction: the part of the full index the facts need ---------------------------------------------

def extract(full: dict[str, Any]) -> dict[str, Any]:
    """The slim, cacheable form: per file its includes and conditional arms, per macro every definition."""
    files: dict[str, Any] = {}
    macros: dict[str, list[list[Any]]] = {}
    for path in sorted(full.get("files", {})):
        record = full["files"][path]
        arms = _arms(record.get("conditionals") or ())
        includes = [[str(item.get("target") or ""), int(item.get("line") or 0), str(item.get("macro") or "")]
                    for item in record.get("includes") or ()]
        files[path] = {"header": bool(record.get("is_header")), "includes": includes, "arms": arms}
        defined = [(str(macro["name"]), int(macro.get("line") or 0), _text(macro))
                   for macro in record.get("macros") or ()]
        guards = {arm[0] for arm in arms if _is_guard(arm, defined)}
        for name, line, text in defined:
            guard = _label(_innermost([arm for arm in arms if arm[0] not in guards], line)) if arms else ""
            macros.setdefault(name, []).append([path, line, text[:MAX_DEFINITION], guard])
    return {"version": FACTS_VERSION, "files": files, "macros": macros}


def _arms(conditionals: Iterable[dict[str, Any]]) -> list[list[Any]]:
    """``[directive line, last body line, kind, condition, [[kind, condition] of the arms before it]]``.

    An ``#else`` says nothing by itself: what it means is that the arms before it in its chain were not
    taken, so each arm carries them."""
    out: list[list[Any]] = []
    chains: dict[int, list[list[str]]] = {}
    for arm in conditionals:
        kind, depth = str(arm.get("kind") or ""), int(arm.get("depth") or 0)
        condition = " ".join(str(arm.get("condition") or "").split())[:MAX_CONDITION]
        if kind in _OPENERS:
            chains[depth] = []
        prior = list(chains.setdefault(depth, []))
        chains[depth].append([kind, condition])
        out.append([int(arm.get("line_start") or 0), int(arm.get("line_end") or 0), kind, condition,
                    prior[-MAX_PRIOR:]])
    return out


def _text(macro: dict[str, Any]) -> str:
    """A definition as one line without its comments."""
    return " ".join(_COMMENT.sub("", str(macro.get("definition") or "")).split())


def _is_guard(arm: list[Any], defined: Iterable[tuple[str, int, str]]) -> bool:
    """``#ifndef X`` / ``#define X`` (no value) around a long stretch of a file: an include guard, which
    says nothing about a build.  ``#ifndef X`` / ``#define X 0U`` / ``#endif`` is the opposite -- a
    fallback value, and the one fact a reader of the code below it needs."""
    if arm[2] != "ifndef" or arm[4] or arm[1] - arm[0] < GUARD_MIN_LINES:
        return False
    name = arm[3].strip()
    return any(item == name and arm[0] < line <= arm[0] + GUARD_WITHIN and not _VALUE.search(text)
               for item, line, text in defined)


def _innermost(arms: list[list[Any]], line: int) -> list[Any] | None:
    inside = [arm for arm in arms if arm[0] < line <= arm[1]]
    return max(inside, key=lambda arm: arm[0]) if inside else None


def _label(arm: list[Any] | None) -> str:
    """One arm in words: ``#ifndef X``, ``#else branch of: #if A``, ``#elif B, after: #if A``."""
    if arm is None:
        return ""
    _, _, kind, condition, prior = arm
    text = f"#{kind} {condition}".strip()
    if not prior:
        return text
    before = "; ".join(f"#{k} {c}".strip() for k, c in prior)
    return f"#else branch of: {before}" if kind == "else" else f"{text}, after: {before}"


def _names(condition: str) -> list[str]:
    return [name for name in dict.fromkeys(_IDENT.findall(condition)) if name not in _NOT_MACROS]


# -- the facts -----------------------------------------------------------------------------------------

class ProjectFacts:
    def __init__(self, data: dict[str, Any], *, defines: Iterable[str] = ()) -> None:
        self.files: dict[str, Any] = data.get("files", {})
        self.macros: dict[str, list[list[Any]]] = data.get("macros", {})
        # ``NAME`` or ``NAME=VALUE`` given to the analysers on the command line (the build context).
        self.defines: dict[str, str] = {}
        for item in defines:
            name, _, value = str(item).partition("=")
            if name.strip():
                self.defines[name.strip()] = value.strip()
        self.units = sorted(path for path, record in self.files.items() if not record["header"])
        self._by_suffix: dict[str, list[str]] | None = None
        self._edges: dict[bool, dict[str, set[str]]] = {}
        self._reach: dict[bool, set[str]] = {}
        self._reverse: dict[bool, dict[str, set[str]]] = {}
        self._unresolved: list[tuple[str, int, str]] | None = None

    @classmethod
    def from_index(cls, full: dict[str, Any], *, defines: Iterable[str] = ()) -> ProjectFacts:
        return cls(extract(full), defines=defines)

    # -- the include graph, twice: as surely as the text allows, and as generously ----------------
    def _suffixes(self) -> dict[str, list[str]]:
        if self._by_suffix is None:
            table: dict[str, list[str]] = {}
            for path in self.files:
                parts = path.split("/")
                for depth in range(len(parts)):
                    table.setdefault("/".join(parts[depth:]), []).append(path)
            self._by_suffix = table
        return self._by_suffix

    def _macro_targets(self, name: str) -> list[str]:
        """The literal targets a macro used as an include target is defined as, anywhere in the tree."""
        texts = [str(item[2]) for item in self.macros.get(name, ())]
        if name in self.defines:
            texts.append(self.defines[name])
        found = [match.group(1).strip() for text in texts if (match := _LITERAL_TARGET.search(text))]
        return list(dict.fromkeys(found))

    def _graph(self, sure: bool) -> dict[str, set[str]]:
        if sure in self._edges:
            return self._edges[sure]
        suffixes = self._suffixes()
        by_path = {path: path for path in self.files}
        edges: dict[str, set[str]] = {}
        unresolved: list[tuple[str, int, str]] = []
        for path, record in self.files.items():
            directory = path.rsplit("/", 1)[0] if "/" in path else ""
            found: set[str] = set()
            for target, line, macro in record["includes"]:
                targets = [target] if target else self._macro_targets(macro) if macro else []
                if not targets:
                    unresolved.append((path, int(line), str(macro)))
                    continue
                if sure and len(targets) > 1:
                    continue      # a macro defined two ways names two files: not a sure edge
                for item in targets:
                    if sure:
                        one = resolve_include(item, directory, by_path, suffixes)
                        if one is not None:
                            found.add(one)
                        continue
                    relative = normalize_include(f"{directory}/{item}" if directory else item)
                    if relative in by_path:
                        found.add(relative)
                    found.update(suffixes.get(normalize_include(item), ()))
            found.discard(path)
            if found:
                edges[path] = found
        self._edges[sure] = edges
        self._unresolved = unresolved
        return edges

    def _closure(self, starts: Iterable[str], edges: dict[str, set[str]]) -> set[str]:
        seen = set(starts)
        queue = deque(seen)
        while queue:
            for nxt in edges.get(queue.popleft(), ()):
                if nxt not in seen:
                    seen.add(nxt)
                    queue.append(nxt)
        return seen

    def _reached(self, sure: bool) -> set[str]:
        if sure not in self._reach:
            self._reach[sure] = self._closure(self.units, self._graph(sure))
        return self._reach[sure]

    def _includers(self, sure: bool = True) -> dict[str, set[str]]:
        if sure not in self._reverse:
            reverse: dict[str, set[str]] = {}
            for path, targets in self._graph(sure).items():
                for target in targets:
                    reverse.setdefault(target, set()).add(path)
            self._reverse[sure] = reverse
        return self._reverse[sure]

    def unresolved_includes(self) -> list[tuple[str, int, str]]:
        """Include directives, in files a translation unit may reach, whose target nothing in the tree gives."""
        reached = self._reached(False)
        return [item for item in self._unresolved or () if item[0] in reached]

    # -- one file ---------------------------------------------------------------------------------
    def inclusion(self, path: str) -> dict[str, Any]:
        """Is this file part of what the tree builds?  ``state`` is ``unit`` (a translation unit: the tree
        does not say whether the build compiles it), ``included``, ``unreferenced`` or ``unknown``.
        ``computed`` on an unreferenced header: includes whose target only a command line could give."""
        record = self.files.get(path)
        base = {"files": len(self.files), "units_total": len(self.units)}
        if record is None:
            return {**base, "state": "unknown", "why": "not-indexed"}
        if not record["header"]:
            return {**base, "state": "unit"}
        direct = sorted(self._includers().get(path, ()))
        reaching = self._closure([path], self._includers())
        units = sum(1 for item in reaching if item in self.files and not self.files[item]["header"])
        if units:
            return {**base, "state": "included", "units": units, "direct": direct[:MAX_DIRECT],
                    "direct_n": len(direct)}
        name = path.rsplit("/", 1)[-1]
        named_by = sorted(source for source, targets in self._graph(False).items() if path in targets)
        if path in self._reached(False):
            # Named along some chain from a translation unit, but not surely this file: another has its name.
            return {**base, "state": "unknown", "why": "ambiguous", "name": name}
        if len(self.units) < WHOLE_TREE_MIN_UNITS:
            return {**base, "state": "unknown", "why": "small"}
        out = {**base, "state": "unreferenced", "name": name, "named_by": len(named_by)}
        unresolved = self.unresolved_includes()
        if unresolved:
            # Its target can only come from the command line: said, with the macros, instead of guessed at.
            out["computed"] = len(unresolved)
            out["computed_macros"] = list(dict.fromkeys(m for _, _, m in unresolved if m))[:MAX_CAVEAT_MACROS]
        return out

    def _connected(self, path: str) -> set[str]:
        """The files a definition could reach this one from: everything the translation units that reach
        ``path`` include (generously), or, when none does, what it includes and what includes it."""
        edges = self._graph(False)
        above = self._closure([path], self._includers(False))
        roots = [item for item in above if not self.files[item]["header"]]
        return self._closure(roots or above, edges) | above

    def definitions(self, name: str, path: str, connected: set[str] | None = None) -> dict[str, Any]:
        """Every ``#define`` of ``name`` in the tree: those in this file or connected to it are shown, the
        rest are counted.  Nothing is chosen: which one a build sees is the preprocessor's to say."""
        connected = self._connected(path) if connected is None else connected
        near, far = [], 0
        for where, line, definition, guard in self.macros.get(name, ()):
            if where == path or where in connected:
                near.append({"path": where, "line": int(line), "text": str(definition), "guard": str(guard)})
            else:
                far += 1
        near.sort(key=lambda item: (item["path"] != path, item["path"], item["line"]))
        out: dict[str, Any] = {"name": name, "shown": near[:MAX_SHOWN_DEFINITIONS],
                               "more": max(0, len(near) - MAX_SHOWN_DEFINITIONS), "elsewhere": far}
        if name in self.defines:
            out["given"] = self.defines[name]
        return out

    def for_unit(self, path: str, line_start: int, line_end: int, focus: tuple[int, int] | None = None,
                 focus_text: Iterable[str] = ()) -> dict[str, Any]:
        """The facts about one unit, as data: what the prompt renders and what the page shows.

        ``focus``: the lines a candidate is about.  ``focus_text``: those lines' text, when the macros they
        name should be looked up too (a verify; a first look at a whole function names too many)."""
        record = self.files.get(path)
        if record is None:
            return {}
        first, last = focus or (line_start, line_end)
        arms = record["arms"]
        outer = sorted((arm for arm in arms if arm[0] < line_start and arm[1] >= line_start
                        and not self._include_guard(path, arm)), key=lambda arm: arm[0])
        # The arms inside the shown lines are in sight; what the model lacks is the value of what they test.
        # Nearest the candidate first, then the candidate's own lines, then the arms out of sight.
        inner = sorted((arm for arm in arms if line_start <= arm[0] <= line_end),
                       key=lambda arm: (0 if arm[0] <= last and arm[1] >= first else min(abs(arm[0] - first),
                                                                                         abs(arm[0] - last)), arm[0]))

        def tested(chosen: Iterable[list[Any]]) -> list[str]:
            return [name for arm in chosen for _, condition in [*arm[4], [arm[2], arm[3]]]
                    for name in _names(condition)]

        names = tested(inner[:MAX_INNER])
        on_lines = [name for text in list(focus_text)[:MAX_FOCUS_LINES] for name in _IDENT.findall(text)
                    if name in self.macros or name in self.defines]
        behind = tested(reversed(outer))
        conditional = set(names) | set(behind)
        names = list(dict.fromkeys([*names, *on_lines, *behind]))
        connected = self._connected(path) if names else set()
        macros = []
        for name in names[:MAX_MACROS]:
            entry = self.definitions(name, path, connected)
            entry["in_condition"] = name in conditional
            macros.append(entry)
        return {"path": path, "inclusion": self.inclusion(path),
                "outer": [{"line": arm[0], "text": _label(arm)} for arm in outer[-MAX_OUTER:]],
                "macros": macros, "macros_more": max(0, len(names) - MAX_MACROS)}

    def _include_guard(self, path: str, arm: list[Any]) -> bool:
        return _is_guard(arm, [(arm[3].strip(), int(line), str(text)) for where, line, text, _ in
                               self.macros.get(arm[3].strip(), ()) if where == path])

    def macro_text(self, name: str, path: str = "") -> str:
        """A macro a lens asked to see (``need``): its definitions, as ``for_unit`` would list them."""
        if name not in self.macros and name not in self.defines:
            return ""
        return "\n".join(_macro_lines(self.definitions(name, path) if path in self.files
                                      else self.definitions(name, path, set(self.files))))


# -- the words a model reads ---------------------------------------------------------------------------

HEADING = ("Project facts for this unit, computed by the program from the {files} files of the scanned tree "
           "(#include, #if and #define directives as written; no preprocessor was run, no condition was "
           "evaluated):")


def _inclusion_line(inclusion: dict[str, Any]) -> str:
    state = inclusion.get("state")
    total = f"{inclusion.get('units_total', 0)} translation units"
    if state == "included":
        direct = ", ".join(inclusion.get("direct") or ())
        extra = inclusion.get("direct_n", 0) - len(inclusion.get("direct") or ())
        direct += f" and {extra} more" if extra > 0 else ""
        return (f"This file is a header. At least {inclusion['units']} of the {total} in the scanned tree reach it "
                f"through #include" + (f" (included directly by {direct})." if direct else "."))
    if state == "unreferenced":
        named = (f"it is named only by {inclusion['named_by']} file(s) that no translation unit reaches"
                 if inclusion.get("named_by") else f"no #include directive in the tree names {inclusion['name']}")
        text = f"This file is a header. None of the {total} in the scanned tree reaches it through #include: {named}."
        if inclusion.get("computed"):
            macros = ", ".join(inclusion.get("computed_macros") or ())
            return (f"{text} ({inclusion['computed']} #include directive(s) take their target from a macro the tree "
                    f"does not define{': ' + macros if macros else ''}; only a file named on the compiler's command "
                    "line could bring it in.)")
        return f"{text} As far as the tree shows, it is not part of what is built."
    if state == "unknown" and inclusion.get("why") == "ambiguous":
        return (f"This file is a header. An #include names {inclusion['name']}, but more than one file in the tree "
                "has that name: whether a translation unit reaches this one is not known.")
    return ""


def _macro_lines(entry: dict[str, Any]) -> list[str]:
    lines = [f"  {entry['name']}"]
    if "given" in entry:
        lines.append(f"    given to the analysers on the command line as {entry['name']}"
                     + (f"={entry['given']}" if entry["given"] else ""))
    for item in entry["shown"]:
        lines.append(f"    {item['path']}:{item['line']}  {item['text']}"
                     + (f"   (inside {item['guard']})" if item["guard"] else ""))
    if entry["more"]:
        lines.append(f"    and {entry['more']} more #define(s) in files connected to this one by #include")
    if entry["elsewhere"]:
        lines.append(f"    {'and ' if entry['shown'] else ''}{entry['elsewhere']} #define(s) in files this one is "
                     "not connected to by #include")
    if not entry["shown"] and not entry["elsewhere"] and "given" not in entry:
        lines.append("    no #define anywhere in the scanned tree, and none on the analysers' command line "
                     "(a compiler or a build command line may still define it)")
    return lines


def render(facts: dict[str, Any], *, limit: int = MAX_FACTS_CHARS) -> str:
    """The facts as the lines of a prompt block, or "" when there is nothing to say.  Bounded: what does
    not fit is left out and said to be, so facts never cost a unit its place in the model's window."""
    if not facts:
        return ""
    lines: list[str] = []
    statement = _inclusion_line(facts.get("inclusion") or {})
    if statement:
        lines.append(statement)
    if facts.get("outer"):
        lines.append("The shown lines sit inside these conditions, opened above them:")
        lines += [f"  line {arm['line']}: {arm['text']}" for arm in facts["outer"]]
    if facts.get("macros"):
        lines.append("Macros named by the conditions around the shown lines and on the candidate's lines, with "
                     "every definition the tree has:")
        for entry in facts["macros"]:
            lines += _macro_lines(entry)
        if facts.get("macros_more"):
            lines.append(f"  ({facts['macros_more']} more macro(s) not listed)")
    out: list[str] = []
    used = 0
    for index, line in enumerate(lines):
        if used + len(line) + 1 > limit:
            out.append(f"({len(lines) - index} more line(s) of facts not shown: the limit was reached)")
            break
        out.append(line)
        used += len(line) + 1
    return "\n".join(out)


# -- the words a person reads (the page, in its language) ------------------------------------------------

def inclusion_words(inclusion: dict[str, Any], lang: str = "zh") -> str:
    """One sentence on whether the tree builds this file; "" when the tree does not say."""
    state, total = inclusion.get("state"), inclusion.get("units_total", 0)
    if state == "included":
        return tr(lang, "这是头文件。扫描的 {total} 个翻译单元里至少有 {n} 个通过 #include 包含它。",
                  total=total, n=inclusion["units"])
    if state == "unreferenced":
        text = (tr(lang, "这是头文件。扫描的 {total} 个翻译单元都没有通过 #include 包含它：只有 {n} 个同样没被包含的文件提到它。",
                   total=total, n=inclusion["named_by"]) if inclusion.get("named_by")
                else tr(lang, "这是头文件。扫描的 {total} 个翻译单元都没有通过 #include 包含它：源码里没有任何 #include 提到 {name}。",
                        total=total, name=inclusion["name"]))
        if inclusion.get("computed"):
            text += tr(lang, "另有 {n} 处 #include 的目标取自源码树里没有定义的宏（{macros}），只有编译命令行指定的文件才可能把它带进来。",
                       n=inclusion["computed"], macros=join(lang, list(inclusion.get("computed_macros") or [])))
        return text
    if state == "unknown" and inclusion.get("why") == "ambiguous":
        return tr(lang, "这是头文件。有 #include 提到 {name}，但源码树里不止一个文件叫这个名字，无法确定翻译单元包含的是不是这一个。",
                  name=inclusion["name"])
    return ""


def describe(facts: dict[str, Any], lang: str = "zh") -> dict[str, Any]:
    """The facts as the page shows them: the same data ``render`` gives a model, worded for a person."""
    if not facts:
        return {}
    inclusion = facts.get("inclusion") or {}
    macros = []
    for entry in facts.get("macros") or ():
        notes = []
        if "given" in entry:
            notes.append(tr(lang, "分析工具的命令行给出：{value}",
                            value=entry["name"] + (f"={entry['given']}" if entry["given"] else "")))
        if entry["more"]:
            notes.append(tr(lang, "另有 {n} 处定义在与本文件有 #include 关系的文件里", n=entry["more"]))
        if entry["elsewhere"]:
            notes.append(tr(lang, "另有 {n} 处定义在与本文件没有 #include 关系的文件里", n=entry["elsewhere"]))
        if not entry["shown"] and not entry["elsewhere"] and "given" not in entry:
            notes.append(tr(lang, "源码树里没有任何 #define，分析工具的命令行也没有给出（编译器或编译命令行仍可能定义它）"))
        macros.append({"name": entry["name"], "in_condition": bool(entry.get("in_condition")),
                       "definitions": entry["shown"], "notes": notes})
    statement = inclusion_words(inclusion, lang)
    if not (statement or facts.get("outer") or macros):
        return {}
    return {"state": inclusion.get("state", ""), "statement": statement, "outer": facts.get("outer") or [],
            "macros": macros, "macros_more": facts.get("macros_more", 0),
            "note": tr(lang, "以上由程序读取整棵源码树的 #include、#if、#define 得出：没有运行预处理器，也不是判定，条目仍在清单里。")}
