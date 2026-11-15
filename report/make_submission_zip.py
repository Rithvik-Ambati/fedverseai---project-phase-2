"""Build dist/aegis_fl_submission.zip: code, tests, results, figures, paper. Excludes chain/node_modules, chain/besu-dist, .git, caches."""
import os
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {".git", "node_modules", "besu-dist", "__pycache__", ".pytest_cache", "dist", ".venv", "venv", "Claude outputs", "artifacts", "cache", "database"}
SKIP_EXT = {".pyc", ".zip"}
out = os.path.join(ROOT, "dist", "aegis_fl_submission.zip")
os.makedirs(os.path.dirname(out), exist_ok=True)
n = 0
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for d, dirs, files in os.walk(ROOT):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
        for f in files:
            if os.path.splitext(f)[1] in SKIP_EXT:
                continue
            p = os.path.join(d, f)
            try:
                z.write(p, os.path.relpath(p, ROOT))
                n += 1
            except PermissionError:
                print('skipped (locked):', p)
print(n, "files,", round(os.path.getsize(out) / 1e6, 1), "MB ->", out)
