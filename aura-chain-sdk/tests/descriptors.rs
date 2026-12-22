//! Zbiór opisów proto crate'a jest zbiorem jego dzisiejszych źródeł (korea-build).

#[test]
fn the_descriptors_are_of_the_proto_sources() {
    korea_build::check(env!("CARGO_MANIFEST_DIR")).unwrap();
}
