#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappingVersion {
    pub mapping_id: u64,
    pub generation: u64,
}
