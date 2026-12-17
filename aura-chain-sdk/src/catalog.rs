//! Katalog typów usług aury (AF-Q159, AF-Q180). Łańcuch przyjmuje wpis z kitu (zakodowany
//! `FileDescriptorSet` produktu) najwyżej [`MAX_DESCRIPTOR_SET_BYTES`]; tę samą stałą ma Go
//! (`catalogv1.MaxDescriptorSetBytes`), a wartość jest w `testdata/catalog/vectors.json`.

/// Najdłuższy wpis z kitu, który przyjmuje katalog: 256 KiB.
pub const MAX_DESCRIPTOR_SET_BYTES: usize = 256 * 1024;
