//! Checks that mac/OmLib/OMBuiltins.h is what the runtime's schemas give. When this test fails,
//! run tools/genbuiltins.sh and commit the new header.

use om_runtime::header::{builtins_header, PERIOD};
use om_runtime::Registry;

const FILE: &str = include_str!("../../mac/OmLib/OMBuiltins.h");

#[test]
fn the_header_matches_the_schemas() {
    let header = builtins_header(&Registry::standard());
    assert!(
        FILE.starts_with(&header.before_period),
        "OMBuiltins.h differs from the schemas. Run tools/genbuiltins.sh."
    );
    if cfg!(feature = "period") {
        assert_eq!(FILE, header.all(), "OMBuiltins.h differs from the schemas. Run tools/genbuiltins.sh.");
    }
}

#[cfg(feature = "period")]
#[test]
fn the_period_list_names_the_period_built_ins() {
    let registry = Registry::standard();
    for name in PERIOD {
        assert!(registry.position(name.as_bytes(), 1).is_some(), "{name} isn't registered");
    }
    // The built-ins from hash.md5.init on are the period ones, and they come last.
    let first = registry.position(b"hash.md5.init", 1).unwrap();
    let rest: Vec<&str> = registry.entries()[first..].iter().map(|b| b.name).collect();
    assert_eq!(rest, PERIOD);
}

#[cfg(not(feature = "period"))]
#[test]
fn a_device_without_period_has_none_of_them() {
    let registry = Registry::standard();
    for name in PERIOD {
        assert!(registry.position(name.as_bytes(), 1).is_none(), "{name} is registered");
    }
}
