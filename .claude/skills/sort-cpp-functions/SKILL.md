---
name: sort-cpp-functions
description: Reorder out-of-line C++ function definitions in .cpp/.cc files to match the declaration order in their headers, and verify whether files are already sorted. Use when asked to sort functions in .cpp files, order implementations like the header, 按头文件声明顺序排序 .cpp 函数定义, or keep implementation order consistent with declarations. Works on any C++ project via libclang with no pip dependencies.
---

# Sort C++ Functions

`scripts/sort_cpp_functions.py` reorders out-of-line function definitions in a `.cpp` so they follow the declaration order of their headers. It uses libclang (via ctypes) to resolve each definition's canonical declaration and its byte offset in the header, then reorders only safe contiguous runs. Mainline `clang-format` has no `SortFunctions` option, so this script provides the behavior directly.

## Requirements

- Python 3.8+ (stdlib only, no pip packages).
- A libclang shared library. Auto-discovered from `LIBCLANG_PATH`, `LIBCLANG_LIBRARY_FILE`, `ctypes.util.find_library`, Homebrew/Cellar LLVM, Xcode CommandLineTools, and common Linux paths. Override with `--libclang /path/to/libclang.dylib` (or `.so`).
- Include flags for parsing. The script reads `compile_commands.json` automatically (project root, then `build*/compile_commands.json`, or `--compile-commands PATH`). Files without an entry fall back to `-std=c++17` plus `--include-dir`/`--clang-arg`.

## Quick start

Run from the project root:

```bash
S=.claude/skills/sort-cpp-functions/scripts/sort_cpp_functions.py

# 1. Report what is out of order (exit code 1 if anything needs sorting)
python3 "$S" --check

# 2. Apply the reordering
python3 "$S" --write

# 3. Confirm everything is sorted now (exit code 0)
python3 "$S" --check

# 4. Rebuild and run tests, then review and commit the diff
```

Limit to specific files or a subtree by passing paths as positional arguments:

```bash
python3 "$S" --check src/daemon
python3 "$S" --write src/daemon/process/AppProcess.cpp
```

Default mode (no `--check`/`--write`) reports without modifying files and exits 0. `--json` prints a machine-readable report. `--jobs N` controls parallel parsing (default: min(8, CPUs)).

## What gets reordered

- A definition is **sortable** when its canonical declaration is in another file (typically the class header included by the `.cpp`). Its sort key is the byte offset of that declaration in the header.
- Only contiguous runs of sortable definitions are reordered. A run breaks at any blocker: file-local/anonymous-namespace functions, static helpers, globals, classes/structs, macros, a different namespace scope, a different header, a different `#if`/`#ifdef` branch, or any non-blank/non-comment line between definitions.
- Comment blocks directly above a definition move with it. Comments separated from the next definition by a blank line stay at their position (section dividers).
- Files are processed as bytes, so non-ASCII comments do not shift offsets.
- Definitions stay in-scope and preprocessor-conditional placement is preserved. The script asserts an exact partition of the old region before writing, and does not reformat code.

Blockers are deliberately conservative: moving header-declared functions across anonymous-namespace helpers could break calls that rely on definition-before-use, so those spots are left untouched.

## Workflow notes

- Run `--check` before `--write`. If the project has no `compile_commands.json`, configure a build first or pass include flags; without headers resolvable, definitions look non-sortable and nothing is reordered.
- After `--write`, run `--check` again — it should report 0 files needing sorting.
- Always rebuild (and run tests) after writing, because reordering can expose an undeclared dependency even though header-declared symbols are safe.
- `--write` can be re-run safely; sorted files are left unchanged.
- If libclang reports parse errors, the file is skipped and counted as a parse error (exit code 2). Fix include flags via `--compile-commands` or `--clang-arg`.
