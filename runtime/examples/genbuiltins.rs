//! Prints mac/OmLib/OMBuiltins.h. Run it through tools/genbuiltins.sh, which builds it with the
//! period built-ins.

fn main() {
    let header = om_runtime::header::builtins_header(&om_runtime::Registry::standard());
    print!("{}", header.all());
}
