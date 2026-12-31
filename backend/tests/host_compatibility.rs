use gateway_plugin_sdk::{Capability, Manifest, PROTOCOL_VERSION};
use semver::Version;

#[test]
fn host_manifest_requires_cpr_370_rpc_v9() {
    let manifest = Manifest::from_author_slice(include_bytes!("../../plugin.json")).unwrap();
    assert_eq!(PROTOCOL_VERSION, 9);
    assert_eq!(manifest.manifest_version, 2);
    assert!(manifest.contributes.contains_key(&Capability::Management));
    assert!(manifest.contributes.contains_key(&Capability::Maintenance));
    assert!(manifest.secret_fields.is_empty());
    // Ensure serialized normalized manifest matches verify_artifact.py expectations
    let source: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../plugin.json")).unwrap();
    let normalized = serde_json::to_value(&manifest).unwrap();
    for field in [
        "publisher",
        "name",
        "version",
        "engines",
        "main",
        "runtime",
        "state",
    ] {
        assert_eq!(normalized[field], source[field], "field mismatch: {field}");
    }
    assert_eq!(normalized["contributes"]["management"]["version"], 2);
    assert_eq!(
        normalized["contributes"]["management"]["stages"],
        serde_json::json!(["management"])
    );
    assert_eq!(normalized["contributes"]["maintenance"]["version"], 1);
    assert_eq!(
        normalized["contributes"]["maintenance"]["stages"],
        serde_json::json!(["maintenance"])
    );
    let requirement = manifest.engines.codex_proxy_rs;
    assert!(!requirement.comparators.is_empty());
    for supported in [
        "3.70.0-rc.4",
        "3.70.0+build.1",
        "3.70.0",
        "3.70.1",
        "3.71.0",
        "3.99.0",
        "4.0.0",
    ] {
        assert!(
            requirement.matches(&Version::parse(supported).unwrap()),
            "{supported}"
        );
    }
    for unsupported in ["3.69.0", "3.70.0-rc.3"] {
        assert!(
            !requirement.matches(&Version::parse(unsupported).unwrap()),
            "{unsupported}"
        );
    }
}
