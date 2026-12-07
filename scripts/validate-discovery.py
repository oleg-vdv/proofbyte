"""Validate generated CBOM and SARIF using pinned upstream schema snapshots."""
import json
import sys
from pathlib import Path
from urllib.request import urlopen

from jsonschema import Draft7Validator
from referencing import Registry, Resource

CDX = "https://raw.githubusercontent.com/CycloneDX/specification/268705713f7096049b94bff0ad7a069ed693c350/schema/"
SARIF = ("https://raw.githubusercontent.com/SchemaStore/schemastore/"
         "2920f2449f8b69c25f3d7a9504ccd3105c380806/src/schemas/json/sarif-2.1.0.json")


def fetch(url):
    with urlopen(url, timeout=20) as response:
        return json.load(response)


bom = fetch(CDX + "bom-1.6.schema.json")
dependencies = [fetch(CDX + name) for name in ("spdx.schema.json", "jsf-0.82.schema.json")]
registry = Registry().with_resources((schema["$id"], Resource.from_contents(schema)) for schema in dependencies)
for schema, path in zip((bom, fetch(SARIF)), sys.argv[1:], strict=True):
    Draft7Validator(schema, registry=registry).validate(json.loads(Path(path).read_text(encoding="utf-8")))
    print(f"Validated {path}")
