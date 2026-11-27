"""Root-scoped file permission check for an automation agent."""
from pyglobcage import escape_glob, is_safe_glob, match_within_root

root = "/srv/workspace"
permission_glob = "src/**/*.py"
candidates = [
    "src/main.py",
    "src/../README.md",
    "../outside.py",
    "/srv/workspace/src/tools/build.py",
    "/etc/passwd",
]

print("pattern safe:", is_safe_glob(permission_glob, preset="workspace"))
print("allowed:", match_within_root(root, permission_glob, candidates, preset="workspace"))

untrusted_name = "report*[final].py"
print("escaped literal:", escape_glob(untrusted_name))
