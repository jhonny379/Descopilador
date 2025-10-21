from typing import Any, Dict, List, Set


def _list_diff(a: List[str], b: List[str]) -> Dict[str, List[str]]:
    sa: Set[str] = set(a or [])
    sb: Set[str] = set(b or [])
    return {
        "added": sorted(list(sb - sa)),
        "removed": sorted(list(sa - sb)),
        "common": sorted(list(sa & sb)),
    }


def compare(apk_a: Dict[str, Any], apk_b: Dict[str, Any]) -> Dict[str, Any]:
    """Return a human-friendly diff between two APK analyses."""
    out: Dict[str, Any] = {
        "summary": {},
        "package": {},
        "sdk": {},
        "permissions": {},
        "components": {},
        "files": {},
        "dex": {},
        "signature": {},
    }

    # Summary
    out["summary"] = {
        "package_a": apk_a["meta"].get("package"),
        "package_b": apk_b["meta"].get("package"),
        "same_package": apk_a["meta"].get("package") == apk_b["meta"].get("package"),
        "version_a": apk_a["meta"].get("versionName") or apk_a["meta"].get("versionCode"),
        "version_b": apk_b["meta"].get("versionName") or apk_b["meta"].get("versionCode"),
    }

    # Package block
    out["package"] = {
        "a": apk_a["meta"],
        "b": apk_b["meta"],
    }

    # SDK diff
    out["sdk"] = {
        "a": apk_a.get("sdk"),
        "b": apk_b.get("sdk"),
    }

    # Permissions diff
    out["permissions"] = _list_diff(apk_a.get("permissions", []), apk_b.get("permissions", []))

    # Components diff per type
    comps_a = apk_a.get("components", {})
    comps_b = apk_b.get("components", {})
    out["components"] = {
        t: _list_diff(comps_a.get(t, []), comps_b.get(t, []))
        for t in ["activity", "service", "receiver", "provider"]
    }

    # Files counts and notable folders
    files_a = apk_a.get("files", {})
    files_b = apk_b.get("files", {})
    counts_a = files_a.get("counts", {})
    counts_b = files_b.get("counts", {})
    out["files"]["counts"] = {
        k: {
            "a": counts_a.get(k),
            "b": counts_b.get(k),
        }
        for k in ["total", "dex_files", "native_libs", "assets", "resources"]
    }

    # File list diff (flattened, no folder grouping)
    out["files"]["list"] = _list_diff(files_a.get("all", []), files_b.get("all", []))

    # Dex aggregate comparison
    dex_a = apk_a.get("dex", {}).get("aggregate", {})
    dex_b = apk_b.get("dex", {}).get("aggregate", {})
    out["dex"]["aggregate"] = {
        m: {
            "a": dex_a.get(m),
            "b": dex_b.get(m),
        }
        for m in ["classes", "methods", "fields"]
    }

    # Signature comparison
    sig_a = apk_a.get("signature", {})
    sig_b = apk_b.get("signature", {})
    out["signature"] = {
        "present_a": sig_a.get("present"),
        "present_b": sig_b.get("present"),
        "same_sha256": (sig_a.get("fingerprints", {}).get("sha256")
                         == sig_b.get("fingerprints", {}).get("sha256")),
        "a": sig_a,
        "b": sig_b,
    }

    return out