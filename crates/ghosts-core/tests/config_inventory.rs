//! Opt-in local source audit. Normal offline tests need no parent checkout.
use ghosts_core::config::DESTINATION_OPTIONS;
use ghosts_core::config::KNOWN_OPTIONS;
use std::collections::BTreeSet;

#[test]
#[ignore = "requires GHOSTS_REFERENCE_ROOT pointing to the pinned i2pd checkout"]
fn catalog_exactly_matches_all_conditional_config_cpp_option_names() {
    let root = std::env::var_os("GHOSTS_REFERENCE_ROOT").expect("explicit reference root");
    let source =
        std::fs::read_to_string(std::path::Path::new(&root).join("libi2pd/Config.cpp")).unwrap();
    let actual: BTreeSet<_> = source
        .lines()
        .filter_map(|line| {
            line.trim_start()
                .strip_prefix("(\"")
                .and_then(|tail| tail.split('"').next())
        })
        .filter(|name| !name.starts_with("bob."))
        .collect();
    let expected: BTreeSet<_> = KNOWN_OPTIONS.lines().collect();
    assert_eq!(expected, actual);
    println!("audited {} unique baseline options", actual.len());
}

#[test]
#[ignore = "requires GHOSTS_REFERENCE_ROOT pointing to the pinned i2pd checkout"]
fn catalog_exactly_matches_destination_h_i2cp_parameter_names() {
    let root = std::env::var_os("GHOSTS_REFERENCE_ROOT").expect("explicit reference root");
    let source =
        std::fs::read_to_string(std::path::Path::new(&root).join("libi2pd/Destination.h")).unwrap();
    let actual: BTreeSet<_> = source
        .lines()
        .filter(|line| line.trim_start().starts_with("const char I2CP_PARAM_"))
        .filter_map(|line| line.split('"').nth(1))
        .collect();
    let expected: BTreeSet<_> = DESTINATION_OPTIONS.lines().collect();
    assert_eq!(expected, actual);
    println!("audited {} destination parameters", actual.len());
}
