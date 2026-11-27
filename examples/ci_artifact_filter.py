"""CI artifact selection with hostile candidates omitted fail-closed."""
from pyglobcage import audit_glob, filter_paths_detailed

candidates = [
    "dist/app-linux.tar.gz",
    "dist/app-windows.tar.gz",
    "dist/checksums.txt",
    "../outside.tar.gz",
    "dist/.env",
    "dist/keys/prod.pem",
]

pattern = "dist/*.tar.gz"
report = audit_glob(pattern, preset="workspace")
print("audit safe:", report.safe)

result = filter_paths_detailed(pattern, candidates, preset="workspace")
print("selected:", result.paths)
print("rejections:", [finding.code for finding in result.findings])
print("stats:", result.stats.to_dict())
