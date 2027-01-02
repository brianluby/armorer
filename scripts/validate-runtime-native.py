"""Validate native schema shapes; never authenticate or execute the examples."""
from copy import deepcopy
from schema_checks import ROOT, coverage, document, positive, rejection, validator

cases = [("native-catalog-v2", "catalog.json"), ("runtime-distribution-v1", "runtime-distribution.json"), ("verification-context-v3", "context-v3.json")]
negative = 0
for kind, filename in cases:
    check = validator(kind + ".json")
    example = document(ROOT / "examples/runtime-native-v2" / filename)
    positive(check, example, filename)
    rejection(check, example, filename + " unsupported version", lambda v: v.update(schema_version=999), "maximum", ["schema_version"])
    rejection(check, example, filename + " caller shell", lambda v: v.update(command="arbitrary caller shell"), "additionalProperties", [])
    negative += 2
members = document(ROOT / "examples/runtime-native-v2/runtime-distribution.json")
rejection(validator("runtime-distribution-v1.json"), members, "empty runtime members", lambda v: v.update(members={}), "minProperties", ["members"])
negative += 1
# Independent structural fixtures only. No approval digest is recomputed from offered bytes.
linux = document(ROOT / "examples/runtime-native-v2/runtime-distribution.json")
linux["schema_version"] = 2
linux["members"].pop("aarch64-apple-darwin")
check = validator("runtime-distribution-v2.json")
positive(check, linux, "two-host runtime")
rejection(check, linux, "missing ARM64", lambda v: v["members"].pop("aarch64-unknown-linux-gnu"), "required", ["members"])
rejection(check, linux, "extra Mac", lambda v: v.update(members=members["members"]), "additionalProperties", ["members"])
catalog = document(ROOT / "examples/runtime-native-v2/catalog.json")
catalog.update(schema_version=3, runtime=linux)
positive(validator("native-catalog-v3.json"), catalog, "Linux catalog")
context = document(ROOT / "examples/runtime-native-v2/context-v3.json")
context["schema_version"] = 4
context["root_features"] = {"app--"+target+"--baseline": [] for target in linux["members"]}
original, = context["release"]["selections"]
context["release"]["selections"] = []
for target in linux["members"]:
    selected = deepcopy(original)
    selected["selection"].update(target=target, feature_set="baseline")
    selected["evidence_requirements"]["selection"] = selected["selection"]
    context["release"]["selections"].append(selected)
positive(validator("verification-context-v4.json"), context, "Linux context")
manifest = document(ROOT / "examples/release-inputs/manifest-linux.example.json")
check = validator("release-inputs-manifest-v2.json")
positive(check, manifest, "Linux manifest")
rejection(check, manifest, "mixed edition", lambda v: v.update(context_kind="native-v3"), "const", ["context_kind"])
coverage("native examples", len(cases)+4, negative+3, 7, 10)
print("7 synthetic native schema examples; 10 rejections; no runtime approval or provenance claim")
