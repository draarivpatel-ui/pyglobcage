"""Basic pyglobcage matching, auditing, expansion, and escaping."""
from pyglobcage import audit_glob, compile_glob, escape_glob, expand_braces, filter_paths

pattern = "src/**/*.py"
report = audit_glob(pattern, preset="workspace")
print("safe:", report.safe)
print("states:", report.stats.states)

compiled = compile_glob(pattern, preset="workspace")
print("match:", compiled.match("src/pyglobcage/matcher.py"))

print("filter:", filter_paths("*.py", ["main.py", "notes.txt", ".env"], preset="gitignore"))
print("expand:", expand_braces("artifact-{linux,windows}-{1..2}"))
print("escape:", escape_glob("literal*[x]"))
