# csec-lint

Security checks for C that run on **Clang's own AST** (through libclang), not on regexes over text. Macros, typedefs, implicit casts and the `_FORTIFY_SOURCE` rewrites (`strcpy` → `__builtin___strcpy_chk`) are resolved the way the compiler sees them. Output is plain text or **SARIF 2.1.0** for GitHub code scanning.

```
$ python -m csec httpd.c
httpd.c:272:9: error: [C001 CWE-120] sprintf() writes a %s or unbounded conversion into a 255-byte buffer; use a bounded alternative
```

## Rules

| ID | CWE | Finds | How it decides |
|---|---|---|---|
| C001 | 120 | `gets`, `strcpy`, `strcat`, `sprintf`, `vsprintf` that can overflow | **Size-aware**: stays quiet when the destination is a fixed array and the worst-case output provably fits (string literals, numeric conversions at 21 chars, `%s` of another fixed array at its size − 1) |
| C002 | 134 | `printf`-family calls whose format is not a string literal | Format position per function, including fortified `_chk` argument layouts |
| C003 | 805 | A length from untrusted input reaching `memcpy`/`memmove`/`strncpy`/`read`/`recv`/`fread` with no bounds check first | Intra-procedural taint (below) |
| C004 | 690 | `malloc`/`calloc`/`realloc` result dereferenced (`p[i]`, `*p`, `p->x`, `memcpy(p, …)`) before any NULL check | Source order inside the function; `sizeof *p` is ignored because it is never evaluated |
| C005 | 190 | `malloc(n * size)` where `n` is untrusted and unchecked | Taint; `calloc` is exempt because it checks the multiplication itself |
| C006 | 78 | `system`/`popen` with a non-literal command | AST literal check |

**Taint**: `argv`, `getenv()`, buffers and counts filled by `read`/`recv`/`fread`/`fgets`/`scanf`, and anything assigned from them (including `atoi`/`strtol`/`strtoul`). A tainted value counts as **checked** if it appears in an `if`/`while`/`for` condition or a comparison between the point it became tainted and the sink. That is a heuristic: it proves a check exists, not that the check is right.

## Results

**Test corpus** (`tests/fixtures/*.c`): every vulnerable line is annotated `// expect: C00X`, and each file also contains the safe version of the same code. The test asserts the findings match the annotations **exactly**, so a missed bug and a false alarm both fail CI.

| Rule | Vulnerable lines | Caught | False alarms on safe code |
|---|---|---|---|
| C001–C006 | 17 | **17** | **0** |

**Real code**: [Tinyhttpd](https://github.com/EZLippi/Tinyhttpd) (commit `fbd25cf`, a small HTTP server used to teach socket programming). The code was only parsed, never compiled or run.

| Version of C001 | Findings | Confirmed overflows | Notes |
|---|---|---|---|
| Naive (flag every `sprintf`/`strcpy`) | 37 | 2 | 35 were fixed text written into 1024-byte buffers |
| Size-aware (current) | **4** | **2** | the other 2 are `strcat` of a literal after a `sprintf` the tool cannot bound; manual review says they fit |

The two confirmed bugs:

- `httpd.c:272` `sprintf(meth_env, "REQUEST_METHOD=%s", method)`: `meth_env` is 255 bytes; `method` is copied from the request line into a 255-byte buffer, so 15 + 254 bytes can be written: a stack overflow controlled by the client.
- `httpd.c:275` `sprintf(query_env, "QUERY_STRING=%s", query_string)`: same pattern with the query string.

`simpleclient.c` from the same repo is **refused** in strict mode: it calls `exit()` without including `<stdlib.h>` (an error in C99+). An AST with errors silently drops the broken code, and a security linter must not report "clean" for code it never parsed. `--no-strict` scans it anyway with a warning.

## Usage

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
python -m csec src/ --sarif csec.sarif        # exit 0 clean, 1 findings, 2 parse failure
python -m csec file.c -I include -D DEBUG=1   # pass include dirs / macros like the compiler
pytest -q
```

On macOS the Xcode SDK path is found with `xcrun`; on Linux libclang uses the system headers. Both add Clang's resource directory so `<stddef.h>` and friends resolve.

## Limitations

- **Intra-procedural**: taint does not follow values across function calls or through struct fields and globals.
- "Checked" means "appears in a condition", not "correctly bounded" (`if (n > 0)` counts).
- C004 follows source order, not control flow, so a NULL check on only one branch still counts.
- `strcat` can never be proven safe without knowing the destination's current length, so it is always reported.
- C only (parsed as `-std=gnu11`, the dialect GCC and Clang default to); C++ would need different rules.

## License

MIT
