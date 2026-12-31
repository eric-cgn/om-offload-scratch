//! Writes `mac/OmLib/OMBuiltins.h`, the C header that has one struct for the arguments of each
//! built-in. The header comes from the schemas in a registry, so it can't drift from them.
//! `tools/genbuiltins.sh` writes the file, and a test fails when the file and the schemas differ.
//!
//! A struct is named `OM`, the built-in's name in camel case and `Args`. The word `hash` that
//! starts the names of the hash built-ins is left out, so `hash.sha256.update` gives
//! `OMSha256UpdateArgs`, as docs/interface.md names it. Each field has the name the schema
//! gives its argument, in camel case, and the fields come in the schema's order. A built-in
//! without arguments has no struct.

use alloc::format;
use alloc::string::String;

use crate::builtins::Registry;
use crate::schema::Ty;

/// The built-ins that only a device built with the `period` feature has
pub const PERIOD: &[&str] = &[
    "hash.md5.init",
    "hash.md5.update",
    "hash.md5.final",
    "hash.md5.copy",
    "hash.sha1.init",
    "hash.sha1.update",
    "hash.sha1.final",
    "hash.sha1.copy",
    "kex.rsa.wrap",
    "sig.rsa.sha1.verify",
    "prf.tls10",
    "prf.tls10.out",
    "hmac.md5",
    "cipher.rc4.init",
    "cipher.rc4.apply",
];

/// The header in three pieces. The first is everything before the period section, the second
/// is the period section, and the third closes the header.
pub struct Header {
    pub before_period: String,
    pub period: String,
    pub end: String,
}

impl Header {
    pub fn all(&self) -> String {
        format!("{}{}{}", self.before_period, self.period, self.end)
    }
}

fn camel(word: &str, first_up: bool) -> String {
    let mut out = String::new();
    let mut up = first_up;
    for c in word.chars() {
        if c == '_' || c == '.' {
            up = true;
        } else if up {
            out.extend(c.to_uppercase());
            up = false;
        } else {
            out.push(c);
        }
    }
    out
}

fn struct_name(builtin: &str) -> String {
    let words = builtin.split('.').filter(|w| *w != "hash" || !builtin.starts_with("hash."));
    let mut name = String::from("OM");
    for w in words {
        name.push_str(&camel(w, true));
    }
    name.push_str("Args");
    name
}

/// The argument names of a schema, in order. A schema is `name(type name, type name) -> result`.
fn arg_names(schema: &str) -> alloc::vec::Vec<&str> {
    let open = schema.find('(').expect("a schema has a parenthesis");
    let close = schema[open..].find(')').expect("a schema closes it") + open;
    schema[open + 1..close]
        .split(',')
        .filter(|a| !a.trim().is_empty())
        .map(|a| a.trim().rsplit(' ').next().unwrap())
        .collect()
}

fn section(registry: &Registry, period: bool) -> String {
    let mut out = String::new();
    for (i, b) in registry.entries().iter().enumerate() {
        if PERIOD.contains(&b.name) != period {
            continue;
        }
        let schema = registry.schema(i);
        if schema.args.is_empty() {
            continue;
        }
        let names = arg_names(b.schema);
        assert_eq!(names.len(), schema.args.len(), "{}", b.name);
        out.push_str(&format!("/* {} */\ntypedef struct {{\n", b.schema));
        for (ty, name) in schema.args.iter().zip(&names) {
            let c_type = match ty {
                Ty::U32 => "unsigned long",
                Ty::I32 => "long",
                Ty::Mem(_) => "OMMem",
            };
            out.push_str(&format!("    {} {};\n", c_type, camel(name, false)));
        }
        out.push_str(&format!("}} {};\n\n", struct_name(b.name)));
    }
    out
}

/// A comment that names the built-ins of a section that take no arguments, or nothing when
/// there are none.
fn without_arguments(registry: &Registry, period: bool) -> String {
    let names: alloc::vec::Vec<&str> = registry
        .entries()
        .iter()
        .enumerate()
        .filter(|(i, b)| registry.schema(*i).args.is_empty() && PERIOD.contains(&b.name) == period)
        .map(|(_, b)| b.name)
        .collect();
    if names.is_empty() {
        return String::new();
    }
    format!("/* These built-ins take no arguments, so they have no struct: {}. */\n\n", names.join(", "))
}

/// Writes the header for the built-ins in `registry`. A registry without the period built-ins
/// gives an empty period section.
pub fn builtins_header(registry: &Registry) -> Header {
    let mut before = String::new();
    before.push_str(
        "/*
 * OMBuiltins.h has one struct for the arguments of each built-in. It is written by
 * tools/genbuiltins.sh from the schemas in the runtime, so don't change it by hand. A test
 * in the runtime fails when this file and the schemas differ.
 *
 * A program fills in a struct and launches the built-in with OMLaunch. The fields come in the
 * order of the built-in's schema, and they hold ordinary values of the Mac. The driver sends
 * them big-endian, and the call kernel on the device swaps them. A built-in that takes bytes
 * has the length of its bytes as the last field, and the bytes go after the struct in the
 * same launch. A built-in's results come back through the memory it names or through the
 * handle that OMLaunch creates, as its schema says.
 */
#ifndef OM_BUILTINS_H
#define OM_BUILTINS_H

#include \"OmTypes.h\"

",
    );
    before.push_str(&section(registry, false));
    before.push_str(&without_arguments(registry, false));
    let period_body = format!("{}{}", section(registry, true), without_arguments(registry, true));
    let period = if period_body.is_empty() {
        String::new()
    } else {
        format!(
            "/*
 * The period built-ins. A device has them only when it is built for old protocols, such as
 * TLS 1.0 with RC4, MD5 and SHA-1. These algorithms are broken today, and they protect nothing.
 */

{}",
            period_body
        )
    };
    Header { before_period: before, period, end: String::from("#endif\n") }
}
