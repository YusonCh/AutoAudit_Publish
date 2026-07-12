"""Debug primary regex matches."""
import re
text = open("c4_data/raw_reports/2023-10-wildcat/report.md", encoding="utf-8").read()
pat = re.compile(
    r"^#{2,4}\s+\[+\[?(?P<id>[HMSIL])-(?P<iid>\d+)\][^\n]*?(?:\)\s*$|$)",
    re.MULTILINE,
)
matches = list(pat.finditer(text))
print(f"total matches: {len(matches)}")
for m in matches[:15]:
    print(f"  {m.group('id')}-{m.group('iid'):>4}  header: {text[m.start():m.end()][:100]}")