"""
Query all ChromaDB records where metadata["vuln_type"] == "Logic Flaw".
Prints id, vuln_type, protocol_name, and description for each match.
"""

import chromadb
from pathlib import Path

CHROMA_DIR = Path(__file__).parent / "chroma_db"
COLLECTION_NAME = "autoaudit_poc_knowledge"

client = chromadb.PersistentClient(path=str(CHROMA_DIR))
try:
    collection = client.get_collection(name=COLLECTION_NAME)
except Exception as e:
    print(f"Collection '{COLLECTION_NAME}' not found: {e}")
    print("Available collections:")
    for c in client.list_collections():
        print(f"  - {c.name} ({c.metadata})")
    exit(1)

print(f"Total records in collection: {collection.count()}")
print(f"Querying: vuln_type == 'Logic Flaw'\n")

results = collection.get(
    where={"vuln_type": "Logic Flaw"},
    include=["metadatas", "documents"],
)

print(f"Found {len(results['metadatas'])} records:\n")
print(f"{'#':<4} {'ID':<50} {'Protocol':<20} {'Description snippet'}")
print("-" * 120)
for i, (meta, doc) in enumerate(zip(results["metadatas"], results["documents"]), 1):
    doc_id = meta.get("id", f"record_{i}")
    protocol = meta.get("protocol_name", "N/A")
    snippet = (doc or "")[:80].replace("\n", " ")
    print(f"{i:<4} {doc_id:<50} {protocol:<20} {snippet}")
