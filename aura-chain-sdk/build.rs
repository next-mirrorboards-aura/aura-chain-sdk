fn main() {
    let graph = korea_build::Graph::load().unwrap_or_else(|error| panic!("korea-build: {error}"));
    let files = graph.files();
    let generated = if std::env::var_os("CARGO_FEATURE_RPC").is_some() {
        graph.generate(&files)
    } else {
        graph.generate_messages(&files)
    };
    if let Err(error) = generated {
        panic!("korea-build: {error}");
    }
    responses(graph.descriptors(), &files);
}

/// Pisze do `OUT_DIR/msg_responses.rs` tabelę `MSG_RESPONSES`: dla każdej metody usługi `Msg`
/// w plikach crate'a `files` (`descriptors/files`) adres typu jej wejścia i wyjścia
/// (`/<pełna nazwa>`), posortowane po wejściu. Typ odpowiedzi transakcji bierze się z deskryptora usługi, a nie z nazwy wiadomości.
fn responses(descriptors: &std::path::Path, files: &[&str]) {
    use buffa::Message as _;
    use buffa_descriptor::generated::descriptor::FileDescriptorSet;

    let bytes = std::fs::read(descriptors).expect("the descriptors of the proto graph");
    let set = FileDescriptorSet::decode_from_slice(&bytes).expect("a FileDescriptorSet");
    let mut pairs = Vec::new();
    for file in &set.file {
        let name = file.name.as_deref().unwrap_or_default();
        if !files.contains(&name) {
            continue;
        }
        for service in &file.service {
            if service.name.as_deref() != Some("Msg") {
                continue;
            }
            for method in &service.method {
                let url = |name: &Option<String>| {
                    let name = name.as_deref().expect("a method with its types");
                    format!("/{}", name.strip_prefix('.').expect("a full type name"))
                };
                pairs.push((url(&method.input_type), url(&method.output_type)));
            }
        }
    }
    pairs.sort();
    pairs.dedup();
    assert!(
        pairs.windows(2).all(|pair| pair[0].0 != pair[1].0),
        "one input type of a Msg service with two output types"
    );
    let mut table = String::from(
        "/// Adresy typów wejścia i wyjścia metod usług `Msg`, posortowane po wejściu.\n\
         pub const MSG_RESPONSES: &[(&str, &str)] = &[\n",
    );
    for (input, output) in &pairs {
        table.push_str(&format!("    ({input:?}, {output:?}),\n"));
    }
    table.push_str("];\n");
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let path = out.join("msg_responses.rs");
    if std::fs::read_to_string(&path).ok().as_deref() != Some(table.as_str()) {
        std::fs::write(&path, table).expect("the table of Msg responses");
    }
}
