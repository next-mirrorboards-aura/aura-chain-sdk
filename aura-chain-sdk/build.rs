/// Pliki proto crate'a: z cechą `rpc` z kodem usług, bez niej same typy wiadomości.
const FILES: &[&str] = &[
    "akash/audit/v1/audit.proto",
    "akash/base/attributes/v1/attribute.proto",
    "akash/base/deposit/v1/deposit.proto",
    "akash/base/resources/v1beta4/cpu.proto",
    "akash/base/resources/v1beta4/endpoint.proto",
    "akash/base/resources/v1beta4/gpu.proto",
    "akash/base/resources/v1beta4/memory.proto",
    "akash/base/resources/v1beta4/resources.proto",
    "akash/base/resources/v1beta4/resourcevalue.proto",
    "akash/base/resources/v1beta4/storage.proto",
    "akash/cert/v1/cert.proto",
    "akash/deployment/v1/deployment.proto",
    "akash/deployment/v1beta4/deploymentmsg.proto",
    "akash/deployment/v1beta4/groupspec.proto",
    "akash/deployment/v1beta4/resourceunit.proto",
    "akash/escrow/id/v1/id.proto",
    "akash/escrow/types/v1/account.proto",
    "akash/escrow/types/v1/balance.proto",
    "akash/escrow/types/v1/deposit.proto",
    "akash/escrow/types/v1/state.proto",
    "akash/market/v1/bid.proto",
    "akash/market/v1/lease.proto",
    "akash/market/v1/reclamation.proto",
    "akash/market/v1/types.proto",
    "akash/market/v1beta5/leasemsg.proto",
    "akash/provider/v1beta4/provider.proto",
    "aura/catalog/v1/binding.proto",
    "aura/catalog/v1/catalog.proto",
    "aura/catalog/v1/genesis.proto",
    "aura/catalog/v1/pin.proto",
    "aura/catalog/v1/proof.proto",
    "aura/catalog/v1/query.proto",
    "aura/catalog/v1/tx.proto",
    "aura/deploy/v1/deploy.proto",
    "aura/guard/v1/guard.proto",
    "aura/mirrorlink/v1/genesis.proto",
    "aura/mirrorlink/v1/mirrorlink.proto",
    "aura/mirrorlink/v1/query.proto",
    "aura/mirrorlink/v1/tx.proto",
    "aura/policy/v1/head.proto",
    "aura/policy/v1/query.proto",
    "aura/policy/v1/tx.proto",
    "cosmos/base/query/v1beta1/pagination.proto",
    "cosmos/base/v1beta1/coin.proto",
    "cosmos/feegrant/v1beta1/feegrant.proto",
    "cosmos/feegrant/v1beta1/tx.proto",
];

fn main() {
    let graph = korea_build::Graph::build().unwrap_or_else(|error| panic!("korea-build: {error}"));
    let generated = if std::env::var_os("CARGO_FEATURE_RPC").is_some() {
        graph.generate(FILES)
    } else {
        graph.generate_messages(FILES)
    };
    if let Err(error) = generated {
        panic!("korea-build: {error}");
    }
    responses(graph.descriptors());
}

/// Pisze do `OUT_DIR/msg_responses.rs` tabelę `MSG_RESPONSES`: dla każdej metody usługi `Msg`
/// w plikach [`FILES`] adres typu jej wejścia i wyjścia (`/<pełna nazwa>`), posortowane po
/// wejściu. Typ odpowiedzi transakcji bierze się z deskryptora usługi, a nie z nazwy wiadomości.
fn responses(descriptors: &std::path::Path) {
    use buffa::Message as _;
    use buffa_descriptor::generated::descriptor::FileDescriptorSet;

    let bytes = std::fs::read(descriptors).expect("the descriptors of the proto graph");
    let set = FileDescriptorSet::decode_from_slice(&bytes).expect("a FileDescriptorSet");
    let mut pairs = Vec::new();
    for file in &set.file {
        let name = file.name.as_deref().unwrap_or_default();
        if !FILES.contains(&name) {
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
