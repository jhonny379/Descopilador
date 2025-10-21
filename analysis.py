import io
import json
import zipfile
from typing import Any, Dict, List, Optional, Callable

from apkutils import APK
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import pkcs7


def _safe_list(value):
    if isinstance(value, list):
        return value
    if value is None:
        return []
    return [value]


def _extract_certificate_info(z: zipfile.ZipFile) -> Dict[str, Any]:
    cert_info: Dict[str, Any] = {}
    # Common cert files: CERT.RSA, ANDROID_.RSA, *.RSA
    rsa_files = [n for n in z.namelist() if n.upper().startswith('META-INF/') and n.upper().endswith('.RSA')]
    if not rsa_files:
        cert_info["present"] = False
        return cert_info
    try:
        data = z.read(rsa_files[0])
        certs = pkcs7.load_der_pkcs7_certificates(data)
        if not certs:
            cert_info["present"] = False
            return cert_info
        cert = certs[0]
        cert_info["present"] = True
        cert_info["subject"] = cert.subject.rfc4514_string()
        cert_info["issuer"] = cert.issuer.rfc4514_string()
        cert_info["not_before"] = cert.not_valid_before.isoformat()
        cert_info["not_after"] = cert.not_valid_after.isoformat()
        cert_info["fingerprints"] = {
            "sha1": cert.fingerprint(hashes.SHA1()).hex(),
            "sha256": cert.fingerprint(hashes.SHA256()).hex(),
        }
    except Exception as ex:
        cert_info["present"] = False
        cert_info["error"] = str(ex)
    return cert_info


def analyze_apk(apk_path: str, progress_cb: Optional[Callable[[Dict[str, Any]], None]] = None) -> Dict[str, Any]:
    """Analyze an APK: manifest, components, permissions, files, dex stats, signature.
    Returns a dictionary suitable for diffing.
    """
    def report(ev: Dict[str, Any]):
        if progress_cb:
            try:
                progress_cb(ev)
            except Exception:
                pass

    result: Dict[str, Any] = {
        "meta": {},
        "sdk": {},
        "permissions": [],
        "components": {},
        "files": {
            "all": [],
            "counts": {},
        },
        "dex": {
            "files": [],
            "aggregate": {},
        },
        "signature": {},
    }

    # Parse manifest and basic info
    report({"progress": 5, "message": "Abrindo APK", "phase": "init"})
    apk = APK(apk_path)
    manifest = apk.get_manifest() or {}

    result["meta"]["package"] = manifest.get("@package")
    result["meta"]["versionName"] = manifest.get("@android:versionName")
    result["meta"]["versionCode"] = manifest.get("@android:versionCode")

    # SDK levels
    uses_sdk = manifest.get("uses-sdk", {})
    if isinstance(uses_sdk, list) and uses_sdk:
        uses_sdk = uses_sdk[0]
    result["sdk"]["min"] = uses_sdk.get("@android:minSdkVersion")
    result["sdk"]["target"] = uses_sdk.get("@android:targetSdkVersion")
    result["sdk"]["compile"] = manifest.get("@android:compileSdkVersion")

    # Permissions
    permissions = manifest.get("uses-permission", [])
    permissions = _safe_list(permissions)
    result["permissions"] = sorted([p.get("@android:name") for p in permissions if isinstance(p, dict) and p.get("@android:name")])

    report({
        "progress": 20,
        "message": "Manifesto analisado",
        "phase": "manifest",
        "details": {
            "permissions": len(result["permissions"]),
            "package": result["meta"].get("package"),
        }
    })

    # Components
    app = manifest.get("application", {})
    components: Dict[str, List[str]] = {}
    for comp in ["activity", "service", "receiver", "provider"]:
        items = app.get(comp, [])
        items = _safe_list(items)
        names = [x.get("@android:name") for x in items if isinstance(x, dict) and x.get("@android:name")]
        components[comp] = sorted(names)
    result["components"] = components

    report({
        "progress": 25,
        "message": "Componentes mapeados",
        "phase": "components",
        "details": {k: len(v) for k, v in components.items()}
    })

    # Files and counts
    report({"progress": 28, "message": "Lendo arquivos do APK", "phase": "files"})
    with zipfile.ZipFile(apk_path, 'r') as z:
        names = z.namelist()
        result["files"]["all"] = names
        counts = {
            "total": len(names),
            "dex_files": len([n for n in names if n.endswith('.dex')]),
            "native_libs": len([n for n in names if n.startswith('lib/') and n.endswith('.so')]),
            "assets": len([n for n in names if n.startswith('assets/')]),
            "resources": len([n for n in names if n.startswith('res/')]),
        }
        result["files"]["counts"] = counts
        report({"progress": 35, "message": "Arquivos identificados", "phase": "files", "details": counts})

        # Signature / certificate details
        report({"progress": 38, "message": "Coletando assinatura/certificado", "phase": "signature"})
        result["signature"] = _extract_certificate_info(z)
        sig_details = {
            "present": result["signature"].get("present"),
            "issuer": result["signature"].get("issuer"),
        }
        report({"progress": 42, "message": "Assinatura processada", "phase": "signature", "details": sig_details})

        # Dex stats
        dex_files = [n for n in names if n.endswith('.dex')]
        aggregate_classes = 0
        aggregate_methods = 0
        aggregate_fields = 0
        dex_details = []
        total_dex = len(dex_files)
        report({"progress": 45, "message": "Analisando DEX", "phase": "dex", "details": {"total_dex": total_dex}})
        if ANDROGUARD_AVAILABLE:
            for i, dn in enumerate(dex_files):
                try:
                    buf = z.read(dn)
                    vm = dvm.DalvikVMFormat(buf)
                    classes = vm.get_classes()
                    class_count = len(classes)
                    method_count = sum(len(c.get_methods()) for c in classes)
                    field_count = sum(len(c.get_fields()) for c in classes)
                    aggregate_classes += class_count
                    aggregate_methods += method_count
                    aggregate_fields += field_count
                    dex_details.append({
                        "name": dn,
                        "classes": class_count,
                        "methods": method_count,
                        "fields": field_count,
                    })
                    # Dynamic progress between 45 -> 90 based on dex index
                    prog = 45 + int(((i + 1) / max(total_dex, 1)) * 45)
                    report({
                        "progress": prog,
                        "message": f"DEX {i+1}/{total_dex}: {dn}",
                        "phase": "dex",
                        "details": {
                            "dex_current": i + 1,
                            "dex_total": total_dex,
                            "classes": class_count,
                            "methods": method_count,
                        }
                    })
                except Exception as dex_ex:
                    dex_details.append({"name": dn, "error": str(dex_ex)})
        else:
            dex_details = [{"name": dn, "error": "Androguard não disponível"} for dn in dex_files]

        result["dex"]["files"] = dex_details
        result["dex"]["aggregate"] = {
            "classes": aggregate_classes,
            "methods": aggregate_methods,
            "fields": aggregate_fields,
        }
        report({
            "progress": 92,
            "message": "DEX concluído",
            "phase": "dex",
            "details": result["dex"]["aggregate"],
        })

    report({"progress": 95, "message": "Análise do APK concluída", "phase": "done"})
    return result

try:
    from androguard.core.bytecodes import dvm
    ANDROGUARD_AVAILABLE = True
except Exception:
    ANDROGUARD_AVAILABLE = False