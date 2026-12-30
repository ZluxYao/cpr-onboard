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
    let requirement = manifest.engines.codex_proxy_rs;
    for supported in ["3.70.0-rc.4", "3.70.0+build.1", "3.70.0"] {
        assert!(
            requirement.matches(&Version::parse(supported).unwrap()),
            "{supported}"
        );
    }
    for unsupported in ["3.69.0", "3.70.0-rc.3", "3.70.1"] {
        assert!(
            !requirement.matches(&Version::parse(unsupported).unwrap()),
            "{unsupported}"
        );
    }
}
