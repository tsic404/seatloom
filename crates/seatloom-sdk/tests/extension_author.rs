#![cfg(feature = "extension-author")]

use seatloom_sdk::extension_author::*;

#[test]
fn sdk_only_author_validates_exports_and_previews_with_the_facade() {
    let limits = HostLimits::default();
    let manifest = manifest_template(
        PackageId::new("example.decoration").expect("valid package id"),
        EntryCategory::Decoration,
    );
    let report = validate_candidate(&manifest, &limits);
    assert!(report.passed(), "{:?}", report.failed().collect::<Vec<_>>());
    let export = export_package(manifest, report);
    assert!(export.test_install_default_disabled);

    let mut session = SimulatedSession::new(limits);
    let InstallOutcome::Disabled(receipt) = session.install_for_test(export.manifest) else {
        panic!("test install must stay disabled");
    };
    assert_eq!(receipt.state, InstanceState::Disabled);
    session
        .enable_install(receipt.instance)
        .expect("simulated enable");
    let entry = EntryId::new("decoration.main").expect("template entry");
    let binding = session
        .bind_entry(receipt.instance, &entry)
        .expect("simulated bind");
    let plan = ExtensionPlan::Decoration(DecorationPlan {
        border: Some(BorderSpec {
            width: 2.0,
            color: String::from("#336699"),
        }),
        params: ParamMap::new(),
    });
    let outcome = session.preview_plan(&binding, 1, plan).expect("preview");
    assert!(matches!(outcome, ApplyOutcome::Applied(_)));
}
