use anyhow::Result;

use crate::{
    common::{crypto::hash::Hash, namespace::Namespace},
    storage::mkvs::{
        cache::{Cache, CacheItem, LRUCache, UpdateList},
        tree::{Node, NodeBox, NodeKind, NodePtrRef, Root, Tree, TreeError},
    },
};

impl Tree {
    /// Commit tree updates to the underlying database and return
    /// the write log and new merkle root.
    pub fn commit(&mut self, namespace: Namespace, version: u64) -> Result<Hash> {
        self.check_usable()?;

        let mut update_list: UpdateList<LRUCache> = UpdateList::new();
        let pending_root = self.cache.borrow().get_pending_root();
        let new_hash = _commit(pending_root, &mut update_list)?;

        update_list.commit(&mut self.cache.borrow_mut());

        self.cache.borrow_mut().set_sync_root(Root {
            namespace,
            version,
            root_type: self.root_type,
            hash: new_hash,
        });

        Ok(new_hash)
    }
}

pub fn _commit<C: Cache>(ptr: NodePtrRef, update_list: &mut UpdateList<C>) -> Result<Hash> {
    commit_ptr(ptr, update_list, false)
}

/// Commit the given node pointer.
///
/// The `embedded` flag must be set for the leaf node of an internal node. Such a leaf is cached
/// together with its internal node and must never become eligible for eviction on its own.
fn commit_ptr<C: Cache>(
    ptr: NodePtrRef,
    update_list: &mut UpdateList<C>,
    embedded: bool,
) -> Result<Hash> {
    if embedded && ptr.borrow().node.is_none() && !ptr.borrow().is_null() {
        // The leaf node is always stored together with its internal node.
        return Err(TreeError::LeafNodeMissing.into());
    }
    if ptr.borrow().clean {
        let is_leaf = matches!(classify_noderef!(? ptr.borrow().node), NodeKind::Leaf);
        if is_leaf && !embedded && ptr.borrow().get_cache_extra().is_none() {
            // A leaf that is no longer stored on an internal node (e.g., because the internal
            // node was collapsed during removal) is not yet eligible for eviction.
            let closure_ptr = ptr.clone();
            update_list.push(Box::new(move |cache| {
                cache.commit_node(closure_ptr.clone())
            }));
        }
        return Ok(ptr.borrow().hash);
    }

    match classify_noderef!(? ptr.borrow().node) {
        NodeKind::None => {
            ptr.borrow_mut().hash = Hash::empty_hash();
        }
        NodeKind::Internal => {
            let some_node_ref = ptr.borrow().get_node();
            if some_node_ref.borrow().is_clean() {
                ptr.borrow_mut().hash = some_node_ref.borrow().get_hash();
            } else {
                let int_leaf_node = noderef_as!(some_node_ref, Internal).leaf_node.clone();
                let int_left = noderef_as!(some_node_ref, Internal).left.clone();
                let int_right = noderef_as!(some_node_ref, Internal).right.clone();

                commit_ptr(int_leaf_node, update_list, true)?;
                commit_ptr(int_left, update_list, false)?;
                commit_ptr(int_right, update_list, false)?;

                some_node_ref.borrow_mut().update_hash();
                ptr.borrow_mut().hash = some_node_ref.borrow().get_hash();

                update_list.push(Box::new(move |_| {
                    noderef_as_mut!(some_node_ref, Internal).clean = true
                }));
            }
        }
        NodeKind::Leaf => {
            let node_ref = ptr.borrow().get_node();
            if node_ref.borrow().is_clean() {
                ptr.borrow_mut().hash = node_ref.borrow().get_hash();
            } else {
                node_ref.borrow_mut().update_hash();
                ptr.borrow_mut().hash = node_ref.borrow().get_hash();

                update_list.push(Box::new(move |_| {
                    noderef_as_mut!(node_ref, Leaf).clean = true
                }));
            }
        }
    };

    let closure_ptr = ptr.clone();
    update_list.push(Box::new(move |cache| {
        closure_ptr.borrow_mut().clean = true;
        if !embedded {
            // Make node eligible for eviction.
            cache.commit_node(closure_ptr.clone());
        }
    }));

    Ok(ptr.borrow().hash)
}
