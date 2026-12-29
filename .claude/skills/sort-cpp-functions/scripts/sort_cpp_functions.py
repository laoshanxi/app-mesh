#!/usr/bin/env python3
"""Reorder C++ out-of-line function definitions to match header declaration order.

Uses libclang through ctypes (no pip packages required). A definition is
sortable when its canonical declaration lives in a different file (a header).
Only contiguous runs of sortable definitions in the same scope, preprocessing
conditional branch, and header are reordered. Everything else (file-local
helpers, globals, classes, macros) stays anchored and breaks runs.

Usage:
    sort_cpp_functions.py [--check | --write] [options] [files...]

Exit codes:
    0  ok (or --write finished)
    1  --check found unsorted runs
    2  error
"""

import argparse
import bisect
import ctypes
import ctypes.util
import glob
import os
import shlex
import sys
from concurrent.futures import ProcessPoolExecutor

# ---------------------------------------------------------------------------
# libclang ctypes bindings (only what we need)
# ---------------------------------------------------------------------------

CXChildVisit_Continue = 1


class CXCursor(ctypes.Structure):
    _fields_ = [("kind", ctypes.c_uint), ("xdata", ctypes.c_int), ("data", ctypes.c_void_p * 3)]


class CXSourceLocation(ctypes.Structure):
    _fields_ = [("ptr_data", ctypes.c_void_p * 2), ("int_data", ctypes.c_uint)]


class CXSourceRange(ctypes.Structure):
    _fields_ = [
        ("ptr_data", ctypes.c_void_p * 2),
        ("begin_int_data", ctypes.c_uint),
        ("end_int_data", ctypes.c_uint),
    ]


class CXString(ctypes.Structure):
    _fields_ = [("data", ctypes.c_void_p), ("private_flags", ctypes.c_uint)]


VISITOR = ctypes.CFUNCTYPE(ctypes.c_uint, CXCursor, CXCursor, ctypes.c_void_p)

KIND_NAMESPACE = 22
KIND_LINKAGE_SPEC = 23
FUNCTION_KINDS = {
    8,  # FunctionDecl
    21,  # CXXMethod
    24,  # Constructor
    25,  # Destructor
    26,  # ConversionFunction
    30,  # FunctionTemplate
}
KIND_NAMES = {
    22: "Namespace",
    23: "LinkageSpec",
    8: "FunctionDecl",
    21: "CXXMethod",
    24: "Constructor",
    25: "Destructor",
    26: "ConversionFunction",
    30: "FunctionTemplate",
}


class LibClang:
    def __init__(self, path):
        lib = ctypes.CDLL(path)
        self.lib = lib
        cp = ctypes.c_void_p
        cs = ctypes.c_char_p
        lib.clang_createIndex.argtypes = [ctypes.c_int, ctypes.c_int]
        lib.clang_createIndex.restype = cp
        lib.clang_disposeIndex.argtypes = [cp]
        lib.clang_parseTranslationUnit2.argtypes = [
            cp, cs, ctypes.POINTER(cs), ctypes.c_int, cp, ctypes.c_uint, ctypes.c_uint, ctypes.POINTER(cp)
        ]
        lib.clang_parseTranslationUnit2.restype = ctypes.c_int
        lib.clang_disposeTranslationUnit.argtypes = [cp]
        lib.clang_getTranslationUnitCursor.argtypes = [cp]
        lib.clang_getTranslationUnitCursor.restype = CXCursor
        lib.clang_visitChildren.argtypes = [CXCursor, VISITOR, cp]
        lib.clang_visitChildren.restype = ctypes.c_uint
        lib.clang_getCursorKind.argtypes = [CXCursor]
        lib.clang_getCursorKind.restype = ctypes.c_uint
        lib.clang_isCursorDefinition.argtypes = [CXCursor]
        lib.clang_isCursorDefinition.restype = ctypes.c_uint
        lib.clang_Cursor_isNull.argtypes = [CXCursor]
        lib.clang_Cursor_isNull.restype = ctypes.c_int
        lib.clang_getCursorLocation.argtypes = [CXCursor]
        lib.clang_getCursorLocation.restype = CXSourceLocation
        lib.clang_getCursorExtent.argtypes = [CXCursor]
        lib.clang_getCursorExtent.restype = CXSourceRange
        lib.clang_getRangeStart.argtypes = [CXSourceRange]
        lib.clang_getRangeStart.restype = CXSourceLocation
        lib.clang_getRangeEnd.argtypes = [CXSourceRange]
        lib.clang_getRangeEnd.restype = CXSourceLocation
        lib.clang_getFileLocation.argtypes = [
            CXSourceLocation, ctypes.POINTER(cp), ctypes.POINTER(ctypes.c_uint),
            ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint),
        ]
        lib.clang_getFileName.argtypes = [cp]
        lib.clang_getFileName.restype = CXString
        lib.clang_getCString.argtypes = [CXString]
        lib.clang_getCString.restype = cs
        lib.clang_disposeString.argtypes = [CXString]
        lib.clang_getCanonicalCursor.argtypes = [CXCursor]
        lib.clang_getCanonicalCursor.restype = CXCursor
        lib.clang_getCursorSpelling.argtypes = [CXCursor]
        lib.clang_getCursorSpelling.restype = CXString
        lib.clang_getNumDiagnostics.argtypes = [cp]
        lib.clang_getNumDiagnostics.restype = ctypes.c_uint
        lib.clang_getDiagnostic.argtypes = [cp, ctypes.c_uint]
        lib.clang_getDiagnostic.restype = cp
        lib.clang_getDiagnosticSeverity.argtypes = [cp]
        lib.clang_getDiagnosticSeverity.restype = ctypes.c_uint
        lib.clang_formatDiagnostic.argtypes = [cp, ctypes.c_uint]
        lib.clang_formatDiagnostic.restype = CXString
        lib.clang_disposeDiagnostic.argtypes = [cp]

    def _string(self, cxstr):
        raw = self.lib.clang_getCString(cxstr)
        value = raw.decode("utf-8", "replace") if raw else ""
        self.lib.clang_disposeString(cxstr)
        return value

    def file_name(self, cxfile):
        if not cxfile:
            return ""
        return self._string(self.lib.clang_getFileName(cxfile))

    def cursor_spelling(self, cursor):
        return self._string(self.lib.clang_getCursorSpelling(cursor))

    def location(self, loc):
        f = ctypes.c_void_p()
        line = ctypes.c_uint()
        col = ctypes.c_uint()
        off = ctypes.c_uint()
        self.lib.clang_getFileLocation(loc, ctypes.byref(f), ctypes.byref(line), ctypes.byref(col), ctypes.byref(off))
        return (self.file_name(f), off.value)

    def children(self, cursor):
        out = []

        def cb(child, _parent, _data):
            out.append(child)
            return CXChildVisit_Continue

        visitor = VISITOR(cb)
        self.lib.clang_visitChildren(cursor, visitor, None)
        return out

    def diagnostics(self, tu, limit=5):
        msgs = []
        for i in range(min(self.lib.clang_getNumDiagnostics(tu), 20)):
            diag = self.lib.clang_getDiagnostic(tu, i)
            if self.lib.clang_getDiagnosticSeverity(diag) >= 3:
                msgs.append(self._string(self.lib.clang_formatDiagnostic(diag, 0)))
            self.lib.clang_disposeDiagnostic(diag)
            if len(msgs) >= limit:
                break
        return msgs


_CLIENTS = {}


def get_client(libclang_path):
    client = _CLIENTS.get(libclang_path)
    if client is None:
        client = LibClang(libclang_path)
        _CLIENTS[libclang_path] = client
    return client


def find_libclang(explicit):
    candidates = []
    if explicit:
        candidates.append(explicit)
    for env in ("LIBCLANG_LIBRARY_FILE", "LIBCLANG_PATH", "LIBCLANG_LIBRARY"):
        val = os.environ.get(env)
        if not val:
            continue
        if os.path.isdir(val):
            for pattern in ("libclang.dylib", "libclang.so", "libclang.so.*", "libclang-*.so"):
                candidates += sorted(glob.glob(os.path.join(val, pattern)), reverse=True)
        else:
            candidates.append(val)
    for name in ("clang", "libclang"):
        found = ctypes.util.find_library(name)
        if found:
            candidates.append(found)
    patterns = [
        "/opt/homebrew/opt/llvm/lib/libclang.dylib",
        "/usr/local/opt/llvm/lib/libclang.dylib",
        "/opt/homebrew/opt/llvm*/lib/libclang.dylib",
        "/usr/local/opt/llvm*/lib/libclang.dylib",
        "/opt/homebrew/Cellar/llvm/*/lib/libclang.dylib",
        "/usr/local/Cellar/llvm/*/lib/libclang.dylib",
        "/Library/Developer/CommandLineTools/usr/lib/libclang.dylib",
        "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/libclang.dylib",
        "/usr/lib/llvm-*/lib/libclang.so*",
        "/usr/lib/*/libclang.so*",
        "/usr/lib64/libclang.so*",
        "/usr/lib/libclang.so*",
    ]
    for pattern in patterns:
        candidates += sorted(glob.glob(pattern), reverse=True)
    seen = set()
    for cand in candidates:
        if not cand or cand in seen:
            continue
        seen.add(cand)
        try:
            ctypes.CDLL(cand)
            return cand
        except OSError:
            continue
    return None


def guess_resource_dir(libclang_path):
    libdir = os.path.dirname(os.path.realpath(libclang_path)) if os.path.sep in libclang_path else ""
    if not libdir:
        return None
    base = os.path.join(libdir, "clang")
    if not os.path.isdir(base):
        return None
    versions = sorted(
        (d for d in os.listdir(base) if os.path.isdir(os.path.join(base, d, "include"))),
        key=lambda s: [int(p) if p.isdigit() else 0 for p in s.split(".")],
        reverse=True,
    )
    return os.path.join(base, versions[0]) if versions else None


# ---------------------------------------------------------------------------
# Compile database and parse arguments
# ---------------------------------------------------------------------------

RELATIVE_PATH_FLAGS = {"-I", "-isystem", "-iquote", "-idirafter", "-include", "-imacros"}
DROP_WITH_VALUE = {"-o", "-MF", "-MT", "-MQ", "-MJ"}


def find_compile_commands(args):
    if args.compile_commands:
        return os.path.realpath(args.compile_commands)
    root = os.path.realpath(args.root)
    candidates = [os.path.join(root, "compile_commands.json")]
    candidates += sorted(glob.glob(os.path.join(root, "build*", "compile_commands.json")))
    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def load_compile_commands(path):
    import json

    db = {}
    if not path or not os.path.isfile(path):
        return db
    with open(path, "r", encoding="utf-8") as fh:
        entries = json.load(fh)
    for entry in entries:
        key = os.path.realpath(os.path.join(entry.get("directory", ""), entry["file"]))
        db[key] = entry
    return db


def parse_args_for(source, db):
    entry = db.get(os.path.realpath(source))
    if not entry:
        return None
    if "arguments" in entry:
        tokens = list(entry["arguments"])
    else:
        tokens = shlex.split(entry.get("command", ""))
    tokens = tokens[1:]  # compiler
    directory = entry.get("directory") or os.getcwd()
    out = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("-c", "-S", "-E"):
            i += 1
            continue
        if tok in DROP_WITH_VALUE:
            i += 2
            continue
        if tok == source or os.path.realpath(os.path.join(directory, tok)) == os.path.realpath(source):
            i += 1
            continue
        if tok in RELATIVE_PATH_FLAGS:
            out.append(tok)
            if i + 1 < len(tokens):
                nxt = tokens[i + 1]
                if not os.path.isabs(nxt):
                    nxt = os.path.join(directory, nxt)
                out.append(nxt)
            i += 2
            continue
        if tok.startswith("-I") and len(tok) > 2 and not os.path.isabs(tok[2:]):
            out.append("-I" + os.path.join(directory, tok[2:]))
            i += 1
            continue
        out.append(tok)
        i += 1
    return out


def fallback_args(source, args):
    result = ["-std=c++17", "-x", "c++"]
    for inc in args.include_dir or []:
        result += ["-I", os.path.abspath(inc)]
    result += list(args.clang_arg or [])
    return result


# ---------------------------------------------------------------------------
# AST extraction (runs in worker processes)
# ---------------------------------------------------------------------------

def cond_context(lines):
    stack = []
    out = []
    for line in lines:
        s = line.strip()
        if s.startswith(b"#"):
            directive = s[1:].strip()
            parts = directive.split(None, 1)
            kw = parts[0].decode("utf-8", "replace") if parts else ""
            if kw in ("if", "ifdef", "ifndef"):
                out.append(tuple(stack))
                stack.append((directive, b"then"))
                continue
            if kw in ("elif", "else"):
                if stack:
                    out.append(tuple(stack[:-1]))
                    stack[-1] = (stack[-1][0], b"alt:" + directive)
                else:
                    out.append(tuple(stack))
                continue
            if kw == "endif":
                if stack:
                    stack.pop()
                out.append(tuple(stack))
                continue
        out.append(tuple(stack))
    return out


def parse_unit(task):
    source, parse_args, libclang_path, resource_dir = task
    client = get_client(libclang_path)
    argv = list(parse_args)
    if resource_dir and "-resource-dir" not in argv:
        argv += ["-resource-dir", resource_dir]
    source_real = os.path.realpath(source)
    index = client.lib.clang_createIndex(0, 0)
    c_args = (ctypes.c_char_p * len(argv))(*[a.encode("utf-8") for a in argv])
    tu = ctypes.c_void_p()
    err = client.lib.clang_parseTranslationUnit2(
        index, source_real.encode("utf-8"), c_args, len(argv), None, 0, 0, ctypes.byref(tu)
    )
    if err != 0 or not tu:
        client.lib.clang_disposeIndex(index)
        return {"file": source, "error": "libclang parse failed (code %d)" % err, "items": []}
    try:
        diags = client.diagnostics(tu)
        items = []
        root = client.lib.clang_getTranslationUnitCursor(tu)

        def file_real_of(cursor):
            fname, _ = client.location(client.lib.clang_getCursorLocation(cursor))
            return os.path.realpath(fname) if fname else ""

        def extent(cursor):
            rng = client.lib.clang_getCursorExtent(cursor)
            _, start = client.location(client.lib.clang_getRangeStart(rng))
            _, end = client.location(client.lib.clang_getRangeEnd(rng))
            return start, end

        def record_item(cursor, scope_id, kind_name=None, sortable=False, hfile="", hoff=0):
            start, end = extent(cursor)
            if end <= start:
                return
            name = client.cursor_spelling(cursor)
            items.append({
                "name": name, "kind": kind_name or KIND_NAMES.get(client.lib.clang_getCursorKind(cursor), "Decl"),
                "start": start, "end": end, "sortable": sortable, "hfile": hfile, "hoff": hoff,
                "scope": scope_id,
            })

        def walk(cursor, scope_id):
            for child in client.children(cursor):
                if client.lib.clang_Cursor_isNull(child):
                    continue
                kind = client.lib.clang_getCursorKind(child)
                if file_real_of(child) != source_real:
                    continue
                if kind in (KIND_NAMESPACE, KIND_LINKAGE_SPEC):
                    start, end = extent(child)
                    if end > start:
                        walk(child, start)
                    continue
                if kind in FUNCTION_KINDS and client.lib.clang_isCursorDefinition(child):
                    canonical = client.lib.clang_getCanonicalCursor(child)
                    cfname, coff = client.location(client.lib.clang_getCursorLocation(canonical))
                    cfreal = os.path.realpath(cfname) if cfname else ""
                    if cfreal and cfreal != source_real:
                        record_item(child, scope_id, sortable=True, hfile=cfreal, hoff=coff)
                    else:
                        record_item(child, scope_id)
                else:
                    record_item(child, scope_id)

        walk(root, 0)

        with open(source, "rb") as fh:
            src = fh.read()
        lines = src.splitlines(keepends=True)
        ctx = cond_context(lines)
        offs = []
        pos = 0
        for line in lines:
            offs.append(pos)
            pos += len(line)

        def ctx_at(offset):
            idx = bisect.bisect_right(offs, offset) - 1
            return ctx[idx] if 0 <= idx < len(ctx) else ()

        items.sort(key=lambda x: (x["start"], -x["end"]))
        deduped = []
        for item in items:
            if deduped and item["start"] >= deduped[-1]["start"] and item["end"] <= deduped[-1]["end"]:
                continue
            deduped.append(item)
        for item in deduped:
            item["ctx"] = ctx_at(item["start"])
        return {"file": source, "error": None, "diags": diags, "items": deduped}
    finally:
        client.lib.clang_disposeTranslationUnit(tu)
        client.lib.clang_disposeIndex(index)


# ---------------------------------------------------------------------------
# Rewriting
# ---------------------------------------------------------------------------

def classify_lines(lines):
    """Per-line label: 'blank', 'comment' (comment-only) or 'other'."""
    labels = []
    in_block = False
    for line in lines:
        s = line.strip()
        if in_block:
            if b"*/" in s:
                in_block = False
                rest = s.split(b"*/", 1)[1].strip()
                labels.append("comment" if rest == b"" else "other")
            else:
                labels.append("comment")
            continue
        if s == b"":
            labels.append("blank")
        elif s.startswith(b"//"):
            labels.append("comment")
        elif s.startswith(b"/*"):
            if b"*/" in s:
                labels.append("comment" if s.split(b"*/", 1)[1].strip() == b"" else "other")
            else:
                in_block = True
                labels.append("comment")
        else:
            labels.append("other")
    return labels


def analyze_file(parsed):
    """Compute unsorted runs and the rewritten content for one file.

    Returns (new_src_bytes_or_None, changes) where changes is a list of dicts
    describing each reordered run.
    """
    if parsed.get("error"):
        return None, []
    path = parsed["file"]
    with open(path, "rb") as fh:
        src = fh.read()
    lines = src.splitlines(keepends=True)
    labels = classify_lines(lines)
    offs = []
    pos = 0
    for line in lines:
        offs.append(pos)
        pos += len(line)

    def line_of(offset):
        return bisect.bisect_right(offs, offset) - 1

    items = parsed["items"]
    for item in items:
        item["l0"] = line_of(item["start"])
        item["l1"] = line_of(max(item["start"], item["end"] - 1))

    runs = []
    i = 0
    n = len(items)
    while i < n:
        a = items[i]
        if not a["sortable"]:
            i += 1
            continue
        j = i
        while j + 1 < n:
            prev, nxt = items[j], items[j + 1]
            if not nxt["sortable"]:
                break
            if nxt["scope"] != a["scope"] or nxt["ctx"] != a["ctx"] or nxt["hfile"] != a["hfile"]:
                break
            if nxt["l0"] <= prev["l1"]:
                break
            if any(lbl == "other" for lbl in labels[prev["l1"] + 1:nxt["l0"]]):
                break
            j += 1
        run = items[i:j + 1]
        if len(run) >= 2:
            keys = [x["hoff"] for x in run]
            if any(keys[k] > keys[k + 1] for k in range(len(keys) - 1)):
                runs.append((i, j))
        i = j + 1

    changes = []
    for ri, rj in reversed(runs):
        run = items[ri:rj + 1]
        count = len(run)
        slots = []
        blocks = []
        for k, item in enumerate(run):
            gap_start = (items[ri - 1]["l1"] + 1) if (k == 0 and ri > 0) else (
                0 if k == 0 else run[k - 1]["l1"] + 1)
            gap = lines[gap_start:item["l0"]]
            gap_labels = labels[gap_start:item["l0"]]
            last_blank = -1
            for idx in range(len(gap) - 1, -1, -1):
                if gap_labels[idx] == "blank":
                    last_blank = idx
                    break
            tail = gap[last_blank + 1:]
            tail_labels = gap_labels[last_blank + 1:]
            if tail and all(lbl == "comment" for lbl in tail_labels):
                pre = tail
                slot = gap[:last_blank + 1]
            else:
                pre = []
                slot = gap
            slots.append(slot)
            blocks.append(pre + lines[item["l0"]:item["l1"] + 1])
        order = sorted(range(count), key=lambda k: run[k]["hoff"])
        if order == list(range(count)):
            continue
        new_lines = []
        for position, k in enumerate(order):
            new_lines += slots[position]
            new_lines += blocks[k]
        region_start = (items[ri - 1]["l1"] + 1) if ri > 0 else 0
        region_end = run[-1]["l1"] + 1
        old_region = lines[region_start:region_end]
        rebuilt = []
        for k in range(count):
            rebuilt += slots[k]
            rebuilt += blocks[k]
        if rebuilt != old_region:  # pragma: no cover - safety invariant
            raise RuntimeError("internal partition mismatch in %s" % path)
        if sorted(tuple(b) for b in blocks) != sorted(tuple(b) for b in (blocks[k] for k in order)):
            raise RuntimeError("internal reorder mismatch in %s" % path)
        if len(new_lines) != len(old_region):  # pragma: no cover
            raise RuntimeError("internal line-count mismatch in %s" % path)
        lines[region_start:region_end] = new_lines
        changes.append({
            "run_size": count,
            "moved": sum(run[k]["hoff"] > run[k + 1]["hoff"] for k in range(count - 1)),
            "functions": [run[k]["name"] for k in order],
        })
    if not changes:
        return None, []
    return b"".join(lines), changes


# ---------------------------------------------------------------------------
# Discovery and CLI
# ---------------------------------------------------------------------------

EXCLUDED_DIRS = {".git", ".hg", ".svn", "target", "node_modules", ".claude", ".codegraph", "__pycache__"}


def discover_files(args, db):
    if args.files:
        return [os.path.realpath(f) for f in args.files]
    root = os.path.realpath(args.root)
    if db:
        return sorted(f for f in db if f.startswith(root + os.sep) and os.path.isfile(f))
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d for d in dirnames
            if d not in EXCLUDED_DIRS and not d.startswith("build") and not d.startswith(".")
        ]
        for name in filenames:
            if name.endswith((".cpp", ".cc", ".cxx")):
                found.append(os.path.realpath(os.path.join(dirpath, name)))
    return sorted(found)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="report only; exit 1 if any file needs sorting")
    mode.add_argument("--write", action="store_true", help="rewrite files in place")
    parser.add_argument("files", nargs="*", help="source files (default: all .cpp discovered under --root)")
    parser.add_argument("--root", default=".", help="project root (default: current directory)")
    parser.add_argument("--compile-commands", help="path to compile_commands.json (auto-detected if omitted)")
    parser.add_argument("--include-dir", action="append", help="include dir for files without compile_commands entry")
    parser.add_argument("--clang-arg", action="append", help="extra argument for libclang fallback parsing")
    parser.add_argument("--libclang", help="path to libclang shared library (or set LIBCLANG_PATH)")
    parser.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 1))
    parser.add_argument("--json", action="store_true", help="machine-readable summary")
    args = parser.parse_args()

    libclang_path = find_libclang(args.libclang)
    if not libclang_path:
        print("error: libclang shared library not found; pass --libclang PATH or set LIBCLANG_PATH", file=sys.stderr)
        return 2
    resource_dir = guess_resource_dir(libclang_path)

    cc_path = find_compile_commands(args)
    db = load_compile_commands(cc_path)

    files = discover_files(args, db)
    if not files:
        print("no C++ source files found", file=sys.stderr)
        return 2

    tasks = []
    skipped = []
    for source in files:
        parse_args = parse_args_for(source, db)
        if parse_args is None:
            parse_args = fallback_args(source, args)
            skipped.append(source)
        tasks.append((source, parse_args, libclang_path, resource_dir))

    results = []
    if args.jobs > 1 and len(tasks) > 1:
        with ProcessPoolExecutor(max_workers=args.jobs) as pool:
            results = list(pool.map(parse_unit, tasks))
    else:
        results = [parse_unit(t) for t in tasks]

    root = os.path.realpath(args.root)
    report = []
    errors = 0
    for parsed in results:
        rel = os.path.relpath(parsed["file"], root)
        if parsed.get("error"):
            errors += 1
            report.append({"file": rel, "error": parsed["error"]})
            continue
        new_src, changes = analyze_file(parsed)
        if changes and args.write:
            with open(parsed["file"], "wb") as fh:
                fh.write(new_src)
        entry = {"file": rel, "changes": changes, "diags": parsed.get("diags", [])}
        if parsed.get("diags"):
            entry["diags"] = parsed["diags"]
        report.append(entry)

    changed_files = [r for r in report if r.get("changes")]
    failed_files = [r for r in report if r.get("error")]
    if args.json:
        import json

        print(json.dumps({
            "libclang": libclang_path, "compile_commands": cc_path, "files_scanned": len(files),
            "files_with_changes": len(changed_files), "errors": len(failed_files), "report": report,
        }, indent=2))
    else:
        for r in changed_files:
            runs = r["changes"]
            verb = "sorted" if args.write else "needs sorting"
            total = sum(x["run_size"] for x in runs)
            print("%s: %s (%d run(s), %d functions)" % (r["file"], verb, len(runs), total))
            for run in runs:
                print("   - %d functions: %s" % (run["run_size"], ", ".join(run["functions"][:6]) + (
                    " ..." if len(run["functions"]) > 6 else "")))
        for f in failed_files:
            print("error: %s: %s" % (f["file"], f["error"]), file=sys.stderr)
        print("Scanned %d file(s): %d %s, %d parse error(s)." % (
            len(files), len(changed_files), "file(s) sorted" if args.write else "file(s) need sorting", len(failed_files)))
        if skipped:
            print("Note: %d file(s) had no compile_commands entry and used fallback arguments." % len(skipped))

    if failed_files:
        return 2
    if args.check and changed_files:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
