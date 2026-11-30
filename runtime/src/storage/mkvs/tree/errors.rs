use thiserror::Error;

#[derive(Error, Debug)]
pub enum TreeError {
    #[error("mkvs: malformed node")]
    MalformedNode,
    #[error("mkvs: malformed key")]
    MalformedKey,
    #[error("mkvs: internal node's leaf node is not available")]
    LeafNodeMissing,
    #[error("mkvs: tree is in an inconsistent state")]
    Inconsistent,
}
