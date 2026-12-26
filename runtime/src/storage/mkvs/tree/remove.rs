use anyhow::Result;

use crate::storage::mkvs::{
    cache::Cache,
    tree::{
        Depth, Key, KeyTrait, NodeBox, NodeKind, NodePointer, NodePtrRef, Tree, TreeError, Value,
    },
};

use super::lookup::FetcherSyncGet;

/// Error returned by a failed removal.
struct RemoveError {
    /// Whether the in-memory tree has already been modified before the error occurred.
    changed: bool,
    error: anyhow::Error,
}

impl From<anyhow::Error> for RemoveError {
    fn from(error: anyhow::Error) -> Self {
        Self {
            changed: false,
            error,
        }
    }
}

/// Returns true iff the pointer refers to an existing node, without fetching it.
///
/// This must be consistent with `deref_node_ptr`, which returns no node for all other pointers.
fn has_node(ptr: &NodePtrRef) -> bool {
    let ptr = ptr.borrow();
    ptr.node.is_some() || (ptr.clean && !ptr.is_null())
}

impl Tree {
    /// Remove entry with given key, returning the value at the key if the key was previously
    /// in the database.
    ///
    /// In case the removal fails after it has already modified the tree, the tree becomes unusable
    /// and all subsequent operations fail.
    pub fn remove(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.check_usable()?;

        let boxed_key = key.to_vec();
        let pending_root = self.cache.borrow().get_pending_root();

        // Remember where the path from root to target node ends (will end).
        self.cache.borrow_mut().mark_position();

        let (new_root, _, old_val) = match self._remove(pending_root, 0, &boxed_key) {
            Ok(result) => result,
            Err(RemoveError {
                changed: true,
                error,
            }) => {
                // The removal failed after it has already modified the in-memory tree.
                self.inconsistent = true;
                return Err(error.context(TreeError::Inconsistent));
            }
            Err(RemoveError { error, .. }) => return Err(error),
        };
        self.cache.borrow_mut().set_pending_root(new_root);

        Ok(old_val)
    }

    fn _remove(
        &mut self,
        ptr: NodePtrRef,
        bit_depth: Depth,
        key: &Key,
    ) -> Result<(NodePtrRef, bool, Option<Value>), RemoveError> {
        let node_ref = self
            .cache
            .borrow_mut()
            .deref_node_ptr(ptr.clone(), Some(FetcherSyncGet::new(key, true)))?;

        match classify_noderef!(?node_ref) {
            NodeKind::None => {
                // Remove from nil node.
                Ok((NodePointer::null_ptr(), false, None))
            }
            NodeKind::Internal => {
                // Remove from internal node and recursively collapse the path, if needed.
                let node_ref = node_ref.unwrap();
                let mut parent = node_ref.borrow_mut();
                let NodeBox::Internal(ref mut n) = *parent else {
                    unreachable!("node kind is Internal");
                };

                let bit_length = bit_depth + n.label_bit_length;
                if key.bit_length() < bit_length {
                    return Ok((ptr, false, None));
                }
                // Modified labels may no longer follow the path on the remote tree.
                if !n.clean
                    && !key.has_prefix_at(key.bit_length(), bit_depth, &n.label, n.label_bit_length)
                {
                    return Ok((ptr, false, None));
                }

                let (child, depth) = if key.bit_length() == bit_length {
                    (&mut n.leaf_node, bit_depth)
                } else if key.get_bit(bit_length) {
                    (&mut n.right, bit_length)
                } else {
                    (&mut n.left, bit_length)
                };
                let (new_child, changed, old_val) = self._remove(child.clone(), depth, key)?;
                let child_emptied = !has_node(&new_child);
                *child = new_child;

                // An embedded leaf must always be present with its internal node.
                let leaf = n.leaf_node.borrow();
                if !leaf.is_null() && leaf.node.is_none() {
                    return Err(RemoveError {
                        changed,
                        error: TreeError::LeafNodeMissing.into(),
                    });
                }
                drop(leaf);
                if !changed {
                    return Ok((ptr, false, old_val));
                }

                let count = [&n.leaf_node, &n.left, &n.right]
                    .iter()
                    .filter(|ptr| has_node(ptr))
                    .count();
                if !child_emptied || count != 1 {
                    n.clean = false;
                    ptr.borrow_mut().clean = false;
                    self.cache
                        .borrow_mut()
                        .rollback_node(ptr.clone(), NodeKind::Internal);
                    return Ok((ptr, true, old_val));
                }

                // Fetch only the surviving child. Leave it attached until that succeeds.
                let slot = if has_node(&n.leaf_node) {
                    &mut n.leaf_node
                } else if has_node(&n.left) {
                    &mut n.left
                } else {
                    &mut n.right
                };
                let survivor = self
                    .cache
                    .borrow_mut()
                    .deref_node_ptr(slot.clone(), Some(FetcherSyncGet::new(key, true)))
                    .map_err(|error| RemoveError { changed, error })?
                    .ok_or_else(|| RemoveError {
                        changed,
                        error: TreeError::MalformedNode.into(),
                    })?;
                let child_ptr = std::mem::replace(slot, NodePointer::null_ptr());

                let kind = match *survivor.borrow_mut() {
                    NodeBox::Internal(ref mut inner) => {
                        inner.label =
                            n.label
                                .merge(n.label_bit_length, &inner.label, inner.label_bit_length);
                        inner.label_bit_length += n.label_bit_length;
                        inner.clean = false;
                        child_ptr.borrow_mut().clean = false;
                        NodeKind::Internal
                    }
                    NodeBox::Leaf(_) => NodeKind::Leaf,
                };
                drop(parent);

                // Keep the promoted node resident until the new path is committed.
                let mut cache = self.cache.borrow_mut();
                cache.rollback_node(child_ptr.clone(), kind);
                cache.remove_node(ptr);
                Ok((child_ptr, true, old_val))
            }
            NodeKind::Leaf => {
                // Remove from leaf node.
                let node_ref = node_ref.unwrap();
                if noderef_as!(node_ref, Leaf).key == *key {
                    let old_val = noderef_as!(node_ref, Leaf).value.clone();
                    self.cache.borrow_mut().remove_node(ptr);
                    return Ok((NodePointer::null_ptr(), true, Some(old_val)));
                }

                Ok((ptr, false, None))
            }
        }
    }
}
