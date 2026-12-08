"""Data-flow (taint) analysis of decompiled Java: attacker-controlled input of exported components -> sinks.

The analysis is deliberately small and predictable:

- per class, flow-insensitive for fields and flow-sensitive enough for locals (statements in source order,
  repeated until nothing new is tainted, so loops are covered);
- calls to methods of the same class (or an enclosing class) are followed with the tainted arguments, and the
  callee's return value carries taint back;
- ``new Task().execute(x)`` is followed into ``doInBackground`` (AsyncTask), a common way decompiled apps move
  intent data to the network or disk.

It parses with tree-sitter, which tolerates the odd syntax JADX emits for code it could not fully decompile.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path

import tree_sitter_java as tsj
from tree_sitter import Language, Node, Parser

from d3x_core.domain.entities import (
    AppPackage,
    Component,
    ComponentType,
    Finding,
    FindingCategory,
    Severity,
    TraceStep,
)
from d3x_core.services.security_scanner import LIBRARY_PREFIXES, is_strong_permission

_JAVA = Language(tsj.language())
MAX_FILE_BYTES = 1_500_000
MAX_CHAIN = 8
MAX_DEPTH = 4
MAX_ROUNDS = 3

# --- sources -------------------------------------------------------------------------------------------------
# Entry points whose parameters come from other apps, per component type: method name -> tainted parameter indexes
# (None = all parameters).
_ENTRY_PARAMS: dict[ComponentType, dict[str, tuple[int, ...] | None]] = {
    ComponentType.ACTIVITY: {"onNewIntent": (0,)},
    ComponentType.SERVICE: {
        "onStartCommand": (0,),
        "onStart": (0,),
        "onBind": (0,),
        "onRebind": (0,),
        "onUnbind": (0,),
        "onHandleIntent": (0,),
        "onHandleWork": (0,),
    },
    ComponentType.RECEIVER: {"onReceive": (1,)},
    ComponentType.PROVIDER: {
        "query": None,
        "insert": None,
        "update": None,
        "delete": None,
        "openFile": None,
        "openAssetFile": None,
        "openTypedAssetFile": None,
        "call": None,
        "bulkInsert": None,
    },
}
_ENTRY_PARAMS[ComponentType.ACTIVITY_ALIAS] = _ENTRY_PARAMS[ComponentType.ACTIVITY]

_SOURCE_NOTE = {
    ComponentType.ACTIVITY: "Intent sent by another app",
    ComponentType.ACTIVITY_ALIAS: "Intent sent by another app",
    ComponentType.SERVICE: "Intent sent by another app",
    ComponentType.RECEIVER: "broadcast sent by another app",
    ComponentType.PROVIDER: "argument from another app's ContentResolver call",
}

# --- propagation ---------------------------------------------------------------------------------------------
# Calls whose result no longer carries attacker-controlled text.
_SANITIZERS = frozenset(
    {
        "equals",
        "equalsIgnoreCase",
        "startsWith",
        "endsWith",
        "contains",
        "matches",
        "isEmpty",
        "length",
        "size",
        "hashCode",
        "compareTo",
        "hasExtra",
        "getBooleanExtra",
        "getIntExtra",
        "getLongExtra",
        "getFloatExtra",
        "getDoubleExtra",
        "getShortExtra",
        "getByteExtra",
        "getBoolean",
        "getInt",
        "getLong",
        "getFloat",
        "getDouble",
        "parseInt",
        "parseLong",
        "parseFloat",
        "parseDouble",
        "parseBoolean",
        "intValue",
        "longValue",
        "booleanValue",
        "getCallingPackage",
        "getCallingUid",
        "checkCallingPermission",
        "checkCallingOrSelfPermission",
        "quote",
        "escape",
        "sqlEscapeString",
    }
)
_PREDICATE = re.compile(r"^(is|has|can|should|check|validate|verify)[A-Z_]")
_PARCELABLE_GETTERS = frozenset({"getParcelableExtra", "getParcelable", "getSelector", "getParcelableArrayExtra"})
_BUILDER_MUTATORS = frozenset({"append", "insert", "put", "putString", "add", "addAll", "concat"})


@dataclass(frozen=True, slots=True)
class _Step:
    line: int
    code: str
    note: str
    file: str = ""


@dataclass(frozen=True, slots=True)
class _Taint:
    chain: tuple[_Step, ...]
    kind: str = "data"  # data | intent | parcelable

    def then(self, step: _Step, kind: str | None = None) -> _Taint:
        if self.chain and self.chain[-1].line == step.line and self.chain[-1].file == step.file:
            return _Taint(self.chain, kind or self.kind)
        chain = (*self.chain, step)
        if len(chain) > MAX_CHAIN:
            chain = (chain[0], *chain[-(MAX_CHAIN - 1) :])
        return _Taint(chain, kind or self.kind)

    def as_kind(self, kind: str) -> _Taint:
        return self if kind == self.kind else _Taint(self.chain, kind)


# --- sinks ---------------------------------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class _Sink:
    rule: str
    what: str
    severity: Severity
    category: FindingCategory
    cwe: str
    masvs: str
    args: tuple[int, ...] | None = None  # tainted argument positions that matter; None = any
    kinds: frozenset[str] | None = None  # taint kinds that make it exploitable; None = any
    receiver: re.Pattern[str] | None = None  # receiver text / declared type must match
    advice: str = ""


_DATA = frozenset({"data"})
_NESTED_INTENT = frozenset({"parcelable"})

_WEB = _Sink(
    "D3X-FLOW-WEB",
    "WebView loads attacker-controlled content",
    Severity.HIGH,
    FindingCategory.WEBVIEW,
    "CWE-749",
    "MASVS-PLATFORM-2",
    args=(0,),
    advice="Load only allow-listed URLs (check scheme and host with Uri parsing, not string prefixes).",
)
_SQL = _Sink(
    "D3X-FLOW-SQL",
    "SQL query built from attacker-controlled input",
    Severity.HIGH,
    FindingCategory.INJECTION,
    "CWE-89",
    "MASVS-CODE-4",
    args=(0,),
    kinds=_DATA,
    advice="Use selection arguments (`?` placeholders) instead of concatenating input into SQL.",
)
_PATH = _Sink(
    "D3X-FLOW-PATH",
    "File path built from attacker-controlled input",
    Severity.HIGH,
    FindingCategory.STORAGE,
    "CWE-22",
    "MASVS-STORAGE-2",
    kinds=_DATA,
    advice="Canonicalise the path and check it stays inside the intended directory; reject `..` segments.",
)
_URI_READ = _Sink(
    "D3X-FLOW-URI",
    "App opens a URI chosen by another app",
    Severity.HIGH,
    FindingCategory.ATTACK_SURFACE,
    "CWE-610",
    "MASVS-PLATFORM-1",
    args=(0,),
    advice="Reject file:// URIs and content:// URIs that point at this app's own providers or private files.",
)
_REDIRECT = _Sink(
    "D3X-FLOW-REDIRECT",
    "Intent from another app is forwarded (intent redirection)",
    Severity.HIGH,
    FindingCategory.ATTACK_SURFACE,
    "CWE-926",
    "MASVS-PLATFORM-1",
    args=(0,),
    kinds=_NESTED_INTENT,
    advice="Do not launch Intents taken from extras; rebuild an explicit Intent and check its target component.",
)
_EXEC = _Sink(
    "D3X-FLOW-CMD",
    "OS command built from attacker-controlled input",
    Severity.CRITICAL,
    FindingCategory.INJECTION,
    "CWE-78",
    "MASVS-CODE-4",
    kinds=_DATA,
    advice="Never pass external input to a shell; use fixed commands with validated arguments.",
)
_CODE = _Sink(
    "D3X-FLOW-CODE",
    "Code loaded from an attacker-controlled path",
    Severity.HIGH,
    FindingCategory.CODE,
    "CWE-94",
    "MASVS-CODE-4",
    args=(0,),
    kinds=_DATA,
    advice="Load code only from app-private, integrity-checked locations.",
)
_REFLECT = _Sink(
    "D3X-FLOW-REFLECT",
    "Class chosen by attacker-controlled input (unsafe reflection)",
    Severity.MEDIUM,
    FindingCategory.CODE,
    "CWE-470",
    "MASVS-CODE-4",
    args=(0,),
    kinds=_DATA,
    advice="Map external values to an allow-list of classes instead of loading them by name.",
)
_FETCH = _Sink(
    "D3X-FLOW-URL",
    "App fetches a URL chosen by another app",
    Severity.MEDIUM,
    FindingCategory.NETWORK,
    "CWE-918",
    "MASVS-NETWORK-1",
    args=(0,),
    kinds=_DATA,
    advice="Fetch only allow-listed hosts over HTTPS, and treat the response as untrusted.",
)

_RESOLVER = re.compile(r"ContentResolver|getContentResolver\(\)|resolver", re.I)
_DATABASE = re.compile(r"SQLiteDatabase|Database|\bdb\b|getWritableDatabase|getReadableDatabase", re.I)
_RUNTIME = re.compile(r"Runtime|getRuntime\(\)")
_REQUEST = re.compile(r"Builder|Request", re.I)
_CLASSLOADER = re.compile(r"ClassLoader|getClassLoader\(\)", re.I)

_METHOD_SINKS: dict[str, list[_Sink]] = {
    "loadUrl": [_WEB],
    "postUrl": [_WEB],
    "loadData": [_WEB],
    "loadDataWithBaseURL": [replace(_WEB, args=(0, 1))],
    "evaluateJavascript": [_WEB],
    "rawQuery": [_SQL],
    "execSQL": [_SQL],
    "rawQueryWithFactory": [replace(_SQL, args=(1,))],
    "query": [replace(_SQL, args=(2,), receiver=_DATABASE), replace(_URI_READ, receiver=_RESOLVER)],
    "openInputStream": [_URI_READ],
    "openOutputStream": [_URI_READ],
    "openFileDescriptor": [_URI_READ],
    "openAssetFileDescriptor": [_URI_READ],
    "openFileOutput": [replace(_PATH, args=(0,))],
    "openFileInput": [replace(_PATH, args=(0,))],
    "startActivity": [_REDIRECT],
    "startActivityForResult": [_REDIRECT],
    "startActivities": [_REDIRECT],
    "startService": [_REDIRECT],
    "startForegroundService": [_REDIRECT],
    "bindService": [_REDIRECT],
    "sendBroadcast": [_REDIRECT],
    "sendOrderedBroadcast": [_REDIRECT],
    "exec": [replace(_EXEC, receiver=_RUNTIME)],
    "forName": [_REFLECT],
    "loadClass": [replace(_REFLECT, receiver=_CLASSLOADER)],
    "url": [replace(_FETCH, receiver=_REQUEST)],
}

_CTOR_SINKS: dict[str, _Sink] = {
    "File": _PATH,
    "FileInputStream": _PATH,
    "FileOutputStream": _PATH,
    "FileReader": _PATH,
    "FileWriter": _PATH,
    "RandomAccessFile": replace(_PATH, args=(0,)),
    "ProcessBuilder": _EXEC,
    "DexClassLoader": _CODE,
    "PathClassLoader": _CODE,
    "URL": _FETCH,
}


# --- analysis ------------------------------------------------------------------------------------------------
_COMMENTS = frozenset({"line_comment", "block_comment"})
_STATEMENT = re.compile(r"_statement$|^local_variable_declaration$|^field_declaration$")


def _text(node: Node | None) -> str:
    if node is None or node.text is None:
        return ""
    return node.text.decode("utf-8", "replace")


def _line(node: Node) -> int:
    return node.start_point[0] + 1


def _snippet(node: Node) -> str:
    """The statement around a node, on one line, as a reader would quote it."""
    cur: Node | None = node
    for _ in range(8):
        if cur is None or _STATEMENT.search(cur.type):
            break
        cur = cur.parent
    text = " ".join(_text(cur or node).split())
    return text if len(text) <= 160 else text[:157] + "..."


def _named(node: Node | None) -> list[Node]:
    return [c for c in node.named_children if c.type not in _COMMENTS] if node is not None else []


def _args(call: Node) -> list[Node]:
    return _named(call.child_by_field_name("arguments"))


def _simple_type(type_text: str) -> str:
    return re.sub(r"<.*>", "", type_text).split(".")[-1].replace("[]", "").replace("...", "").strip()


def _params(method: Node) -> list[tuple[str, str, Node]]:
    out: list[tuple[str, str, Node]] = []
    for p in _named(method.child_by_field_name("parameters")):
        if p.type == "formal_parameter":
            out.append((_text(p.child_by_field_name("name")), _text(p.child_by_field_name("type")), p))
        elif p.type == "spread_parameter":
            decl = next((c for c in p.named_children if c.type == "variable_declarator"), None)
            name = _text(decl.child_by_field_name("name")) if decl is not None else ""
            typ = next((_text(c) for c in p.named_children if c.type.endswith("type")), "")
            out.append((name, typ + "[]", p))
    return out


@dataclass(slots=True)
class _Class:
    fqcn: str
    simple: str
    node: Node
    outer: _Class | None
    methods: dict[str, list[Node]] = field(default_factory=dict)
    field_types: dict[str, str] = field(default_factory=dict)
    fields: dict[str, _Taint] = field(default_factory=dict)
    component: Component | None = None

    def owner_component(self) -> Component | None:
        cls: _Class | None = self
        while cls is not None:
            if cls.component is not None:
                return cls.component
            cls = cls.outer
        return None

    def reads_intent(self) -> bool:
        comp = self.owner_component()
        return comp is not None and comp.type in (ComponentType.ACTIVITY, ComponentType.ACTIVITY_ALIAS)


@dataclass(slots=True)
class _Frame:
    cls: _Class
    method: str
    depth: int
    origin: Component | None
    env: dict[str, _Taint] = field(default_factory=dict)
    types: dict[str, str] = field(default_factory=dict)
    ret: _Taint | None = None


@dataclass(frozen=True, slots=True)
class Flow:
    sink: _Sink
    file: str
    line: int
    code: str
    trace: tuple[_Step, ...]
    component: str | None
    method: str


class _FileAnalysis:
    def __init__(self, project: _Project, source: bytes, rel_path: str) -> None:
        self.project = project
        self.rel_path = rel_path
        tree = Parser(_JAVA).parse(source)
        root = tree.root_node
        pkg_node = next((c for c in root.named_children if c.type == "package_declaration"), None)
        self.pkg = next((_text(c) for c in _named(pkg_node) if "identifier" in c.type), "") if pkg_node else ""
        self.imports: dict[str, str] = {}
        for imp in (c for c in root.named_children if c.type == "import_declaration"):
            name = next((_text(c) for c in _named(imp) if "identifier" in c.type), "")
            self.imports[name.rsplit(".", 1)[-1]] = name
        self.classes: list[_Class] = []
        self._collect(root, self.pkg, None)
        for cls in self.classes:
            cls.component = project.entries.get(cls.fqcn)
        self.by_simple = {c.simple: c for c in self.classes}
        self._memo: dict[tuple[int, frozenset[int], str], _Taint | None] = {}
        self._active: set[tuple[int, frozenset[int], str]] = set()

    def _step(self, line: int, code: str, note: str) -> _Step:
        return _Step(line, code, note, self.rel_path)

    def resolve(self, simple: str) -> tuple[_FileAnalysis, _Class] | None:
        if simple in self.by_simple:
            return self, self.by_simple[simple]
        fqcn = self.imports.get(simple) or (f"{self.pkg}.{simple}" if self.pkg else simple)
        return self.project.load_class(fqcn)

    # -- structure -------------------------------------------------------------------------------------------
    def _collect(self, node: Node, pkg: str, outer: _Class | None) -> None:
        for child in _named(node):
            if child.type in ("class_declaration", "enum_declaration"):
                name = _text(child.child_by_field_name("name"))
                fqcn = f"{outer.fqcn}${name}" if outer else (f"{pkg}.{name}" if pkg else name)
                cls = _Class(fqcn=fqcn, simple=name, node=child, outer=outer)
                self.classes.append(cls)
                body = child.child_by_field_name("body")
                for member in _named(body):
                    if member.type in ("method_declaration", "constructor_declaration"):
                        mname = _text(member.child_by_field_name("name"))
                        cls.methods.setdefault(mname, []).append(member)
                    elif member.type == "field_declaration":
                        ftype = _text(member.child_by_field_name("type"))
                        for d in member.children_by_field_name("declarator"):
                            cls.field_types[_text(d.child_by_field_name("name"))] = ftype
                if body is not None:
                    self._collect(body, pkg, cls)
            elif child.type in ("program", "class_body"):
                self._collect(child, pkg, outer)

    # -- driver ----------------------------------------------------------------------------------------------
    def run(self) -> None:
        for _ in range(MAX_ROUNDS):
            before = sum(len(c.fields) for c in self.classes)
            self._memo.clear()
            for cls in self.classes:
                comp = cls.owner_component()
                for name, nodes in cls.methods.items():
                    for method in nodes:
                        params = self._entry_params(cls, comp, name, method)
                        if params is None and not cls.reads_intent():
                            continue
                        self._analyze(cls, method, params or {}, 0, comp)
            if sum(len(c.fields) for c in self.classes) == before:
                break

    def _entry_params(self, cls: _Class, comp: Component | None, name: str, method: Node) -> dict[int, _Taint] | None:
        params = _params(method)
        modifiers = next((c for c in method.children if c.type == "modifiers"), None)
        if "JavascriptInterface" in _text(modifiers):
            note = "argument passed from JavaScript in a WebView"
            return {
                i: _Taint((self._step(_line(p), _snippet(method).split("{")[0], note),))
                for i, (_, _, p) in enumerate(params)
            }
        if comp is None or cls.component is None:
            return None
        spec = _ENTRY_PARAMS.get(comp.type, {})
        if name not in spec:
            return None
        idxs = spec[name]
        out: dict[int, _Taint] = {}
        for i, (_, ptype, p) in enumerate(params):
            if idxs is None or i in idxs:
                kind = "intent" if _simple_type(ptype) == "Intent" else "data"
                header = _snippet(method).split("{")[0].strip()
                out[i] = _Taint((self._step(_line(p), header, _SOURCE_NOTE[comp.type]),), kind)
        return out or None

    def _analyze(
        self, cls: _Class, method: Node, params: dict[int, _Taint], depth: int, origin: Component | None
    ) -> _Taint | None:
        origin = origin or cls.owner_component()
        key = (method.id, frozenset(params), origin.name if origin else "")
        if key in self._memo:
            return self._memo[key]
        if key in self._active or depth > MAX_DEPTH:
            return None
        self._active.add(key)
        frame = _Frame(cls=cls, method=_text(method.child_by_field_name("name")), depth=depth, origin=origin)
        for i, (pname, ptype, _) in enumerate(_params(method)):
            frame.types[pname] = ptype
            if i in params:
                frame.env[pname] = params[i]
        body = method.child_by_field_name("body")
        if body is not None:
            for _ in range(2):  # second pass picks up values tainted later in a loop body
                self._visit(body, frame)
        self._active.discard(key)
        self._memo[key] = frame.ret
        return frame.ret

    # -- statements ------------------------------------------------------------------------------------------
    def _visit(self, node: Node, f: _Frame) -> None:
        t = node.type
        if t in _COMMENTS:
            return
        if t == "local_variable_declaration":
            typ = _text(node.child_by_field_name("type"))
            for d in node.children_by_field_name("declarator"):
                name = _text(d.child_by_field_name("name"))
                f.types[name] = typ
                value = d.child_by_field_name("value")
                if value is not None:
                    self._visit(value, f)
                    if (tv := self._taint(value, f)) is not None:
                        f.env[name] = tv.then(self._step(_line(node), _snippet(node), f"stored in `{name}`"))
            return
        if t == "assignment_expression":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if right is not None:
                self._visit(right, f)
                if left is not None and (tv := self._taint(right, f)) is not None:
                    self._assign(
                        left, tv.then(self._step(_line(node), _snippet(node), f"stored in `{_text(left)}`")), f
                    )
            return
        if t == "enhanced_for_statement":
            value, body = node.child_by_field_name("value"), node.child_by_field_name("body")
            name = _text(node.child_by_field_name("name"))
            if value is not None:
                self._visit(value, f)
                if (tv := self._taint(value, f)) is not None:
                    f.env[name] = tv.then(self._step(_line(node), _snippet(node), f"iterated as `{name}`"))
            if body is not None:
                self._visit(body, f)
            return
        if t == "return_statement":
            for c in _named(node):
                self._visit(c, f)
                if f.ret is None and (tv := self._taint(c, f)) is not None:
                    f.ret = tv.then(self._step(_line(node), _snippet(node), f"returned by {f.method}()"))
            return
        if t == "method_invocation":
            self._check_call(node, f)
        elif t == "object_creation_expression":
            self._check_new(node, f)
        for c in _named(node):
            self._visit(c, f)

    def _assign(self, left: Node, tv: _Taint, f: _Frame) -> None:
        if left.type == "identifier":
            name = _text(left)
            if name not in f.env and name not in f.types and (owner := self._field_owner(f.cls, name)) is not None:
                owner.fields[name] = tv
            else:
                f.env[name] = tv
        elif left.type == "field_access":
            name = _text(left.child_by_field_name("field"))
            owner = self._field_owner(f.cls, name) or f.cls
            owner.fields[name] = tv
        elif left.type == "array_access" and (arr := left.child_by_field_name("array")) is not None:
            self._assign(arr, tv, f)

    def _field_owner(self, cls: _Class, name: str) -> _Class | None:
        cur: _Class | None = cls
        while cur is not None:
            if name in cur.field_types:
                return cur
            cur = cur.outer
        return None

    def _field_taint(self, cls: _Class, name: str) -> _Taint | None:
        owner = self._field_owner(cls, name)
        return owner.fields.get(name) if owner is not None else None

    # -- expressions -----------------------------------------------------------------------------------------
    def _taint(self, n: Node | None, f: _Frame) -> _Taint | None:
        if n is None:
            return None
        t = n.type
        if t == "identifier":
            name = _text(n)
            return f.env.get(name) or (None if name in f.types else self._field_taint(f.cls, name))
        if t == "field_access":
            obj = n.child_by_field_name("object")
            name = _text(n.child_by_field_name("field"))
            if obj is not None and (obj.type == "this" or _text(obj).endswith("this") or "this$" in _text(obj)):
                return self._field_taint(f.cls, name)
            return self._taint(obj, f) or self._field_taint(f.cls, name)
        if t in ("parenthesized_expression", "array_initializer", "array_creation_expression"):
            return next((tv for c in _named(n) if (tv := self._taint(c, f)) is not None), None)
        if t == "cast_expression":
            return self._taint(n.child_by_field_name("value"), f)
        if t == "ternary_expression":
            return self._taint(n.child_by_field_name("consequence"), f) or self._taint(
                n.child_by_field_name("alternative"), f
            )
        if t == "binary_expression":
            op = n.child_by_field_name("operator")
            if op is None or op.type != "+":
                return None
            tv = self._taint(n.child_by_field_name("left"), f) or self._taint(n.child_by_field_name("right"), f)
            return tv.as_kind("data") if tv else None
        if t == "array_access":
            return self._taint(n.child_by_field_name("array"), f)
        if t == "assignment_expression":
            return self._taint(n.child_by_field_name("right"), f)
        if t == "method_invocation":
            return self._call_taint(n, f)
        if t == "object_creation_expression":
            tv = next((tv for a in _args(n) if (tv := self._taint(a, f)) is not None), None)
            if tv is None:
                return None
            return tv if _simple_type(_text(n.child_by_field_name("type"))) == "Intent" else tv.as_kind("data")
        return None

    def _is_local(self, obj: Node | None) -> bool:
        return obj is None or obj.type == "this" or _text(obj).endswith(".this")

    def _call_taint(self, n: Node, f: _Frame) -> _Taint | None:
        name = _text(n.child_by_field_name("name"))
        obj = n.child_by_field_name("object")
        if name == "getIntent" and self._is_local(obj) and f.cls.reads_intent():
            return _Taint((self._step(_line(n), _snippet(n), "Intent sent by another app (getIntent)"),), "intent")
        if name in _SANITIZERS or _PREDICATE.match(name):
            return None
        args = _args(n)
        if self._is_local(obj):
            found, ret = self._call_local(n, name, args, f)
            if found:
                return ret
        elif (ot := self._taint(obj, f)) is not None:
            if name in _PARCELABLE_GETTERS:
                return ot.as_kind("parcelable")
            return ot.as_kind("intent" if name in ("getExtras", "getBundleExtra") and ot.kind == "intent" else "data")
        tainted = next((tv for a in args if (tv := self._taint(a, f)) is not None), None)
        if tainted is None:
            return None
        if name in _BUILDER_MUTATORS and obj is not None and obj.type == "identifier":
            self._assign(obj, tainted.then(self._step(_line(n), _snippet(n), f"added to `{_text(obj)}`")), f)
            return tainted.as_kind("data")
        static_call = obj is not None and obj.type in ("identifier", "field_access") and _text(obj)[:1].isupper()
        return tainted.as_kind("data") if static_call or obj is None else None

    def _call_local(self, n: Node, name: str, args: list[Node], f: _Frame) -> tuple[bool, _Taint | None]:
        """Follow a call to a method of this class or an enclosing one. Returns (method found, return taint)."""
        cls: _Class | None = f.cls
        while cls is not None:
            for method in cls.methods.get(name, []):
                if len(_params(method)) != len(args):
                    continue
                params = {}
                for i, a in enumerate(args):
                    if (tv := self._taint(a, f)) is not None:
                        params[i] = tv.then(self._step(_line(n), _snippet(n), f"passed to {name}()"))
                if not params:
                    return True, None
                return True, self._analyze(cls, method, params, f.depth + 1, f.origin)
            cls = cls.outer
        return False, None

    # -- sinks -----------------------------------------------------------------------------------------------
    def _check_call(self, n: Node, f: _Frame) -> None:
        name = _text(n.child_by_field_name("name"))
        obj = n.child_by_field_name("object")
        args = _args(n)
        if self._is_local(obj):
            self._call_local(n, name, args, f)
        if name in ("execute", "executeOnExecutor"):
            self._async_task(n, obj, args[1:] if name == "executeOnExecutor" else args, f)
        for spec in _METHOD_SINKS.get(name, ()):
            if spec.receiver is not None:
                recv = _text(obj)
                if obj is not None and obj.type == "identifier":
                    recv += " " + (
                        f.types.get(recv)
                        or (owner.field_types.get(recv, "") if (owner := self._field_owner(f.cls, recv)) else "")
                    )
                if obj is None or not spec.receiver.search(recv):
                    continue
            if self._match(spec, n, args, f):
                return

    def _check_new(self, n: Node, f: _Frame) -> None:
        spec = _CTOR_SINKS.get(_simple_type(_text(n.child_by_field_name("type"))))
        if spec is not None:
            self._match(spec, n, _args(n), f)

    def _match(self, spec: _Sink, n: Node, args: list[Node], f: _Frame) -> bool:
        for i in spec.args if spec.args is not None else range(len(args)):
            if i >= len(args):
                continue
            tv = self._taint(args[i], f)
            if tv is not None and (spec.kinds is None or tv.kind in spec.kinds):
                line = _line(n)
                comp = f.origin
                trace = tv.then(self._step(line, _snippet(n), spec.what)).chain
                self.project.flows.setdefault(
                    (spec.rule, self.rel_path, line),
                    Flow(spec, self.rel_path, line, _snippet(n), trace, comp.name if comp else None, f.method),
                )
                return True
        return False

    def _async_task(self, n: Node, obj: Node | None, args: list[Node], f: _Frame) -> None:
        if obj is None:
            return
        if obj.type == "object_creation_expression":
            type_name = _simple_type(_text(obj.child_by_field_name("type")))
        else:
            ident = _text(obj)
            owner = self._field_owner(f.cls, ident)
            type_name = _simple_type(f.types.get(ident) or (owner.field_types.get(ident, "") if owner else ""))
        tainted = next((tv for a in args if (tv := self._taint(a, f)) is not None), None)
        if tainted is None or not type_name or (found := self.resolve(type_name)) is None:
            return
        fa, task = found
        step = self._step(_line(n), _snippet(n), f"passed to {type_name}.doInBackground() (AsyncTask)")
        for method in task.methods.get("doInBackground", []):
            fa._analyze(task, method, {0: tainted.then(step).as_kind("data")}, f.depth + 1, f.origin)


# --- entry point ---------------------------------------------------------------------------------------------
@dataclass(slots=True)
class TaintStats:
    files: int = 0
    flows: int = 0
    errors: int = 0


def _top_level_file(sources_dir: Path, cls: str) -> Path:
    return sources_dir / (cls.split("$", 1)[0].replace(".", "/") + ".java")


def _entry_components(package: AppPackage) -> dict[str, Component]:
    """Exported components another app can reach, keyed by the class that runs their code."""
    out: dict[str, Component] = {}
    for comp in package.exported_components:
        guards = (comp.permission, comp.read_permission) if comp.type is ComponentType.PROVIDER else (comp.permission,)
        if any(is_strong_permission(g, package) for g in guards if g):
            continue
        out.setdefault(comp.target_activity or comp.name, comp)
    return out


class _Project:
    def __init__(self, sources_dir: Path, entries: dict[str, Component]) -> None:
        self.sources_dir = sources_dir
        self.entries = entries
        self.flows: dict[tuple[str, str, int], Flow] = {}
        self._files: dict[Path, _FileAnalysis | None] = {}

    def file(self, path: Path) -> _FileAnalysis | None:
        if path not in self._files:
            self._files[path] = None
            try:
                source = path.read_bytes()
                if len(source) <= MAX_FILE_BYTES:
                    self._files[path] = _FileAnalysis(self, source, path.relative_to(self.sources_dir).as_posix())
            except (OSError, ValueError):
                pass
        return self._files[path]

    def load_class(self, fqcn: str) -> tuple[_FileAnalysis, _Class] | None:
        path = _top_level_file(self.sources_dir, fqcn)
        if not path.is_file() or path.relative_to(self.sources_dir).as_posix().startswith(LIBRARY_PREFIXES):
            return None
        fa = self.file(path)
        cls = next((c for c in fa.classes if c.fqcn == fqcn), None) if fa else None
        return (fa, cls) if fa and cls else None


def find_flows(
    package: AppPackage, sources_dir: Path, candidates: Iterable[Path] = ()
) -> tuple[list[Flow], TaintStats]:
    """Run the analysis on exported components' classes and any file with a @JavascriptInterface method."""
    entries = _entry_components(package)
    files: dict[Path, None] = {}
    for cls in entries:
        path = _top_level_file(sources_dir, cls)
        if path.is_file() and not path.relative_to(sources_dir).as_posix().startswith(LIBRARY_PREFIXES):
            files[path] = None
    for path in candidates:
        rel = path.relative_to(sources_dir).as_posix() if path.is_relative_to(sources_dir) else ""
        if not rel or rel.startswith(LIBRARY_PREFIXES) or path in files:
            continue
        try:
            if path.stat().st_size <= MAX_FILE_BYTES and b"JavascriptInterface" in path.read_bytes():
                files[path] = None
        except OSError:
            continue

    project = _Project(sources_dir, entries)
    stats = TaintStats()
    for path in files:
        fa = project.file(path)
        if fa is None:
            stats.errors += 1
            continue
        try:
            fa.run()
            stats.files += 1
        except RecursionError:
            stats.errors += 1
    flows = list(project.flows.values())
    stats.flows = len(flows)
    return flows, stats


def flows_to_findings(flows: list[Flow]) -> list[Finding]:
    findings = []
    for flow in flows:
        spec = flow.sink
        source = flow.trace[0]
        short = flow.component.rsplit(".", 1)[-1] if flow.component else flow.file.rsplit("/", 1)[-1]
        hops = len(flow.trace) - 1
        severity = spec.severity
        extra = ""
        if spec.rule == _SQL.rule and source.note == _SOURCE_NOTE[ComponentType.PROVIDER]:
            # Callers are meant to pass a selection; the risk is reaching other tables through it.
            severity = Severity.MEDIUM
            extra = (
                " A provider caller is expected to pass a selection, but concatenated into SQL without "
                "SQLiteQueryBuilder.setStrict(true) it can read other tables through subqueries."
            )
        findings.append(
            Finding(
                rule_id=spec.rule,
                title=f"{spec.what} in {short}",
                severity=severity,
                category=spec.category,
                description=(
                    f"Data from {source.note} (line {source.line}) reaches `{flow.code}` in {flow.method}() "
                    f"after {hops} step{'s' if hops != 1 else ''}, with no check that stops it on the way." + extra
                ),
                recommendation=spec.advice,
                component=flow.component,
                file=flow.file,
                line=flow.line,
                evidence=flow.code,
                cwe=spec.cwe,
                masvs=spec.masvs,
                confidence=0.8,
                trace=[TraceStep(line=s.line, code=s.code, note=s.note, file=s.file) for s in flow.trace],
            )
        )
    return findings
