use anyhow::Result;

use crate::storage::mkvs::{
    cache::Cache,
    tree::{
        Depth, Key, KeyTrait, NodeBox, NodeKind, NodePointer, NodePtrRef, NodeRef, Tree, TreeError,
        Value,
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
                let (changed, old_val): (bool, Option<Value>);
                let (remaining_leaf, remaining_left, remaining_right): (
                    Option<NodeRef>,
                    Option<NodeRef>,
                    Option<NodeRef>,
                );
                if let NodeBox::Internal(ref mut n) = *node_ref.borrow_mut() {
                    // Remove from internal node and recursively collapse the branch, if
                    // needed.
                    let bit_length = bit_depth + n.label_bit_length;

                    if !n.clean
                        && !key.has_prefix_at(
                            key.bit_length(),
                            bit_depth,
                            &n.label,
                            n.label_bit_length,
                        )
                    {
                        // A key that does not continue with the label of a node with local
                        // modifications is not stored in this subtree, and a remote syncer may not
                        // be able to locate its children with the key (see _get).
                        return Ok((ptr, false, None));
                    }

                    if key.bit_length() < bit_length {
                        // Lookup key is too short for the current n.Label, so it doesn't exist.
                        return Ok((ptr, false, None));
                    }

                    let (new_child, c, o) = if key.bit_length() == bit_length {
                        self._remove(n.leaf_node.clone(), bit_depth, key)?
                    } else if key.get_bit(bit_length) {
                        self._remove(n.right.clone(), bit_length, key)?
                    } else {
                        self._remove(n.left.clone(), bit_length, key)?
                    };

                    changed = c;
                    old_val = o;

                    if key.bit_length() == bit_length {
                        n.leaf_node = new_child;
                    } else if key.get_bit(bit_length) {
                        n.right = new_child;
                    } else {
                        n.left = new_child;
                    }

                    // NOTE: The leaf node is always included with the internal node.
                    let leaf_ptr = n.leaf_node.borrow();
                    if !leaf_ptr.is_null() && leaf_ptr.node.is_none() {
                        // Never treat an existing leaf as removed.
                        return Err(RemoveError {
                            changed,
                            error: TreeError::LeafNodeMissing.into(),
                        });
                    }
                    remaining_leaf = leaf_ptr.node.clone();
                    drop(leaf_ptr);

                    // The branch can only collapse when the removal emptied a child and at most
                    // one child remains, so avoid fetching the remaining children otherwise.
                    let child_emptied = if key.bit_length() == bit_length {
                        !has_node(&n.leaf_node)
                    } else if key.get_bit(bit_length) {
                        !has_node(&n.right)
                    } else {
                        !has_node(&n.left)
                    };
                    let children = [&n.leaf_node, &n.left, &n.right]
                        .iter()
                        .filter(|ptr| has_node(ptr))
                        .count();
                    if !changed || !child_emptied || children > 1 {
                        // Two or more children including leaf_node remain, just mark dirty bit.
                        if changed {
                            n.clean = false;
                            ptr.borrow_mut().clean = false;
                            // No longer eligible for eviction as it is dirty.
                            self.cache
                                .borrow_mut()
                                .rollback_node(ptr.clone(), NodeKind::Internal);
                        }
                        return Ok((ptr, changed, old_val));
                    }

                    // Fetch the remaining child, if any.
                    remaining_left = if has_node(&n.left) {
                        self.cache
                            .borrow_mut()
                            .deref_node_ptr(n.left.clone(), Some(FetcherSyncGet::new(key, true)))
                            .map_err(|error| RemoveError { changed, error })?
                    } else {
                        None
                    };
                    remaining_right = if has_node(&n.right) {
                        self.cache
                            .borrow_mut()
                            .deref_node_ptr(n.right.clone(), Some(FetcherSyncGet::new(key, true)))
                            .map_err(|error| RemoveError { changed, error })?
                    } else {
                        None
                    };
                } else {
                    unreachable!("node kind is Internal");
                }

                // If exactly one child including LeafNode remains, collapse it.
                match remaining_leaf {
                    Some(_) => {
                        if remaining_left.is_none() && remaining_right.is_none() {
                            let nd_leaf = noderef_as!(node_ref, Internal).leaf_node.clone();
                            noderef_as_mut!(node_ref, Internal).leaf_node = NodePointer::null_ptr();
                            self.cache.borrow_mut().remove_node(ptr);
                            return Ok((nd_leaf, true, old_val));
                        }
                    }
                    None => {
                        let mut nd_child: Option<NodeRef> = None;
                        let mut node_ptr: NodePtrRef = NodePointer::null_ptr();
                        let mut both_children = true;
                        match remaining_left {
                            Some(_) => {
                                if remaining_right.is_none() {
                                    node_ptr = noderef_as!(node_ref, Internal).left.clone();
                                    noderef_as_mut!(node_ref, Internal).left =
                                        NodePointer::null_ptr();
                                    nd_child = remaining_left;
                                    both_children = false;
                                }
                            }
                            None => {
                                if remaining_right.is_some() {
                                    node_ptr = noderef_as!(node_ref, Internal).right.clone();
                                    noderef_as_mut!(node_ref, Internal).right =
                                        NodePointer::null_ptr();
                                    nd_child = remaining_right;
                                    both_children = false;
                                }
                            }
                        }

                        if !both_children {
                            // If child is an internal node, also fix the label.
                            if let Some(nd_child) = nd_child {
                                if let NodeKind::Internal = classify_noderef!(nd_child) {
                                    if let NodeBox::Internal(ref mut inode) = *nd_child.borrow_mut()
                                    {
                                        inode.label = noderef_as!(node_ref, Internal).label.merge(
                                            noderef_as!(node_ref, Internal).label_bit_length,
                                            &inode.label,
                                            inode.label_bit_length,
                                        );
                                        inode.label_bit_length +=
                                            noderef_as!(node_ref, Internal).label_bit_length;
                                        inode.clean = false;
                                        node_ptr.borrow_mut().clean = false;
                                    }
                                    // No longer eligible for eviction as it is dirty.
                                    self.cache
                                        .borrow_mut()
                                        .rollback_node(node_ptr.clone(), NodeKind::Internal);
                                } else {
                                    // The leaf moves closer to the root, where a remote syncer
                                    // cannot locate it in the synced tree, so it must not be
                                    // evicted until it is committed.
                                    self.cache
                                        .borrow_mut()
                                        .rollback_node(node_ptr.clone(), NodeKind::Leaf);
                                }
                            }

                            self.cache.borrow_mut().remove_node(ptr);
                            return Ok((node_ptr, true, old_val));
                        }
                    }
                };

                // Two or more children including leaf_node remain, just mark dirty bit.
                if changed {
                    noderef_as_mut!(node_ref, Internal).clean = false;
                    ptr.borrow_mut().clean = false;
                    // No longer eligible for eviction as it is dirty.
                    self.cache
                        .borrow_mut()
                        .rollback_node(ptr.clone(), NodeKind::Internal);
                }

                Ok((ptr, changed, old_val))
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
