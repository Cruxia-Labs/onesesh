use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::error::EngineError;
use crate::types::{StructureNode, StructureNodeId};

// ---------------------------------------------------------------------------
// Structure validation
// ---------------------------------------------------------------------------

/// Validate that a structure tree (ordered forest) is well-formed:
/// - Every parent reference points to an existing node
/// - No cycles in parent references
/// - Siblings (same parent) have distinct positions
pub fn validate_structure(
    nodes: &BTreeMap<StructureNodeId, StructureNode>,
) -> Result<(), EngineError> {
    // Check parent references exist
    for (id, node) in nodes {
        if let Some(ref parent_id) = node.parent {
            if !nodes.contains_key(parent_id) {
                return Err(EngineError::InvalidStructure(format!(
                    "node {} references nonexistent parent {}",
                    id, parent_id
                )));
            }
        }
    }

    // Check for cycles in parent chain
    for id in nodes.keys() {
        let mut visited = BTreeSet::new();
        let mut current = Some(id.clone());
        while let Some(ref cid) = current {
            if !visited.insert(cid.clone()) {
                return Err(EngineError::InvalidStructure(format!(
                    "cycle detected in parent chain involving node {}",
                    id
                )));
            }
            current = nodes
                .get(cid)
                .and_then(|n| n.parent.clone());
        }
    }

    // Check sibling position uniqueness
    let mut positions_by_parent: HashMap<Option<StructureNodeId>, BTreeSet<u32>> = HashMap::new();
    for node in nodes.values() {
        let entry = positions_by_parent
            .entry(node.parent.clone())
            .or_default();
        if !entry.insert(node.position) {
            return Err(EngineError::InvalidStructure(format!(
                "duplicate position {} among siblings with parent {:?}",
                node.position, node.parent
            )));
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Kendall tau distance
// ---------------------------------------------------------------------------

/// Compute the normalized Kendall tau distance between two orderings.
///
/// Only elements present in both orderings are compared.
/// Returns 0.0 for identical order, 1.0 for fully reversed.
/// Returns 0.0 if fewer than 2 shared elements.
pub fn kendall_tau_distance(
    old_order: &[StructureNodeId],
    new_order: &[StructureNodeId],
) -> f64 {
    // Build position maps for shared elements only
    let old_positions: HashMap<&StructureNodeId, usize> = old_order
        .iter()
        .enumerate()
        .map(|(i, id)| (id, i))
        .collect();

    // Filter new_order to only shared elements, preserving new-order sequence
    let shared: Vec<usize> = new_order
        .iter()
        .filter_map(|id| old_positions.get(id).copied())
        .collect();

    let n = shared.len();
    if n < 2 {
        return 0.0;
    }

    // Count inversions (pairs where old-order positions are out of sequence)
    let inversions = count_inversions(&shared);
    let max_inversions = n * (n - 1) / 2;

    inversions as f64 / max_inversions as f64
}

/// Count inversions via merge sort. O(n log n).
fn count_inversions(arr: &[usize]) -> usize {
    if arr.len() <= 1 {
        return 0;
    }
    let mid = arr.len() / 2;
    let mut left = arr[..mid].to_vec();
    let mut right = arr[mid..].to_vec();

    let mut count = count_inversions(&left) + count_inversions(&right);

    // Merge
    let mut merged = Vec::with_capacity(arr.len());
    let (mut i, mut j) = (0, 0);
    while i < left.len() && j < right.len() {
        if left[i] <= right[j] {
            merged.push(left[i]);
            i += 1;
        } else {
            merged.push(right[j]);
            j += 1;
            count += left.len() - i; // all remaining in left are inversions
        }
    }
    merged.extend_from_slice(&left[i..]);
    merged.extend_from_slice(&right[j..]);

    // Copy back for recursive calls
    left.clear();
    left.extend_from_slice(&merged[..mid]);
    right.clear();
    right.extend_from_slice(&merged[mid..]);

    count
}

// ---------------------------------------------------------------------------
// Structure delta
// ---------------------------------------------------------------------------

/// Weights for structure delta computation (from STRUCTURE_MEMORY_DESIGN.md).
const ADD_WEIGHT: f64 = 0.15;
const REMOVE_WEIGHT: f64 = 0.20;
const RENAME_WEIGHT: f64 = 0.10;
const REORDER_WEIGHT: f64 = 0.30;

/// Compute the weighted structure delta between two structure snapshots.
///
/// Returns a value in [0.0, ~1.0] measuring the magnitude of structural change.
pub fn structure_delta(
    old: &BTreeMap<StructureNodeId, StructureNode>,
    new: &BTreeMap<StructureNodeId, StructureNode>,
) -> f64 {
    let old_ids: BTreeSet<&StructureNodeId> = old.keys().collect();
    let new_ids: BTreeSet<&StructureNodeId> = new.keys().collect();

    let added = new_ids.difference(&old_ids).count();
    let removed = old_ids.difference(&new_ids).count();
    let shared: Vec<&&StructureNodeId> = old_ids.intersection(&new_ids).collect();
    let total = old.len() + new.len();

    if total == 0 {
        return 0.0;
    }

    // Count renames among shared nodes
    let renamed = shared
        .iter()
        .filter(|id| {
            old.get(**id).map(|n| &n.title) != new.get(**id).map(|n| &n.title)
        })
        .count();

    // Compute Kendall tau on sibling orderings
    // Group by parent and compare position orders
    let tau = compute_sibling_tau(old, new);

    let shared_count = shared.len().max(1) as f64;

    let delta = ADD_WEIGHT * (added as f64 / total as f64)
        + REMOVE_WEIGHT * (removed as f64 / total as f64)
        + RENAME_WEIGHT * (renamed as f64 / shared_count)
        + REORDER_WEIGHT * tau;

    delta.min(1.0)
}

/// Compute average Kendall tau distance across all sibling groups.
fn compute_sibling_tau(
    old: &BTreeMap<StructureNodeId, StructureNode>,
    new: &BTreeMap<StructureNodeId, StructureNode>,
) -> f64 {
    // Group nodes by parent in both old and new
    let old_groups = group_by_parent(old);
    let new_groups = group_by_parent(new);

    // Compute tau for each parent group present in both
    let mut total_tau = 0.0;
    let mut group_count = 0;

    let all_parents: BTreeSet<_> = old_groups
        .keys()
        .chain(new_groups.keys())
        .collect();

    for parent in all_parents {
        if let (Some(old_children), Some(new_children)) =
            (old_groups.get(parent), new_groups.get(parent))
        {
            if old_children.len() >= 2 || new_children.len() >= 2 {
                let tau = kendall_tau_distance(old_children, new_children);
                total_tau += tau;
                group_count += 1;
            }
        }
    }

    if group_count == 0 {
        0.0
    } else {
        total_tau / group_count as f64
    }
}

/// Group structure nodes by parent, ordered by position within each group.
fn group_by_parent(
    nodes: &BTreeMap<StructureNodeId, StructureNode>,
) -> HashMap<Option<StructureNodeId>, Vec<StructureNodeId>> {
    let mut groups: HashMap<Option<StructureNodeId>, Vec<(u32, StructureNodeId)>> = HashMap::new();
    for (id, node) in nodes {
        groups
            .entry(node.parent.clone())
            .or_default()
            .push((node.position, id.clone()));
    }
    // Sort each group by position
    groups
        .into_iter()
        .map(|(parent, mut children)| {
            children.sort_by_key(|(pos, _)| *pos);
            let ids = children.into_iter().map(|(_, id)| id).collect();
            (parent, ids)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Tests (T-1.6)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Hash;

    fn make_node(
        id: StructureNodeId,
        title: &str,
        parent: Option<StructureNodeId>,
        position: u32,
    ) -> StructureNode {
        StructureNode {
            id,
            title: title.into(),
            node_type: "section".into(),
            parent,
            position,
            content_hash: Hash::zero(),
            concept_refs: vec![],
        }
    }

    // --- Validation ---

    #[test]
    fn validate_empty_structure_ok() {
        let nodes = BTreeMap::new();
        assert!(validate_structure(&nodes).is_ok());
    }

    #[test]
    fn validate_single_root_ok() {
        let mut nodes = BTreeMap::new();
        let id = StructureNodeId::new();
        nodes.insert(id.clone(), make_node(id, "Root", None, 0));
        assert!(validate_structure(&nodes).is_ok());
    }

    #[test]
    fn validate_parent_child_ok() {
        let mut nodes = BTreeMap::new();
        let parent_id = StructureNodeId::new();
        let child_id = StructureNodeId::new();
        nodes.insert(
            parent_id.clone(),
            make_node(parent_id.clone(), "Parent", None, 0),
        );
        nodes.insert(
            child_id.clone(),
            make_node(child_id, "Child", Some(parent_id), 0),
        );
        assert!(validate_structure(&nodes).is_ok());
    }

    #[test]
    fn validate_dangling_parent_fails() {
        let mut nodes = BTreeMap::new();
        let child_id = StructureNodeId::new();
        let missing_parent = StructureNodeId::new();
        nodes.insert(
            child_id.clone(),
            make_node(child_id, "Orphan", Some(missing_parent), 0),
        );
        let result = validate_structure(&nodes);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("nonexistent parent"));
    }

    #[test]
    fn validate_cycle_fails() {
        let mut nodes = BTreeMap::new();
        let id_a = StructureNodeId::new();
        let id_b = StructureNodeId::new();
        // A -> B -> A (cycle)
        nodes.insert(
            id_a.clone(),
            make_node(id_a.clone(), "A", Some(id_b.clone()), 0),
        );
        nodes.insert(
            id_b.clone(),
            make_node(id_b, "B", Some(id_a), 0),
        );
        let result = validate_structure(&nodes);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("cycle"));
    }

    #[test]
    fn validate_duplicate_sibling_position_fails() {
        let mut nodes = BTreeMap::new();
        let parent_id = StructureNodeId::new();
        let child1 = StructureNodeId::new();
        let child2 = StructureNodeId::new();
        nodes.insert(
            parent_id.clone(),
            make_node(parent_id.clone(), "Parent", None, 0),
        );
        nodes.insert(
            child1.clone(),
            make_node(child1, "Child 1", Some(parent_id.clone()), 0),
        );
        nodes.insert(
            child2.clone(),
            make_node(child2, "Child 2", Some(parent_id), 0), // duplicate position 0
        );
        let result = validate_structure(&nodes);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("duplicate position"));
    }

    // --- Kendall tau ---

    #[test]
    fn kendall_tau_identical_order_is_zero() {
        let ids: Vec<StructureNodeId> = (0..5).map(|_| StructureNodeId::new()).collect();
        let tau = kendall_tau_distance(&ids, &ids);
        assert!((tau - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn kendall_tau_fully_reversed_is_one() {
        let ids: Vec<StructureNodeId> = (0..5).map(|_| StructureNodeId::new()).collect();
        let reversed: Vec<StructureNodeId> = ids.iter().rev().cloned().collect();
        let tau = kendall_tau_distance(&ids, &reversed);
        assert!((tau - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn kendall_tau_single_swap() {
        let ids: Vec<StructureNodeId> = (0..4).map(|_| StructureNodeId::new()).collect();
        // Swap first two elements: 1 inversion out of C(4,2)=6
        let mut swapped = ids.clone();
        swapped.swap(0, 1);
        let tau = kendall_tau_distance(&ids, &swapped);
        assert!((tau - 1.0 / 6.0).abs() < f64::EPSILON);
    }

    #[test]
    fn kendall_tau_single_element_is_zero() {
        let ids = vec![StructureNodeId::new()];
        let tau = kendall_tau_distance(&ids, &ids);
        assert!((tau - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn kendall_tau_empty_is_zero() {
        let tau = kendall_tau_distance(&[], &[]);
        assert!((tau - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn kendall_tau_disjoint_elements_is_zero() {
        let a: Vec<StructureNodeId> = (0..3).map(|_| StructureNodeId::new()).collect();
        let b: Vec<StructureNodeId> = (0..3).map(|_| StructureNodeId::new()).collect();
        let tau = kendall_tau_distance(&a, &b);
        assert!((tau - 0.0).abs() < f64::EPSILON);
    }

    // --- Structure delta ---

    #[test]
    fn structure_delta_identical_is_zero() {
        let mut nodes = BTreeMap::new();
        let id = StructureNodeId::new();
        nodes.insert(id.clone(), make_node(id, "Ch 1", None, 0));
        let delta = structure_delta(&nodes, &nodes);
        assert!((delta - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn structure_delta_empty_to_empty_is_zero() {
        let delta = structure_delta(&BTreeMap::new(), &BTreeMap::new());
        assert!((delta - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn structure_delta_all_added() {
        let old = BTreeMap::new();
        let mut new = BTreeMap::new();
        let id = StructureNodeId::new();
        new.insert(id.clone(), make_node(id, "New Chapter", None, 0));
        let delta = structure_delta(&old, &new);
        // added=1, total=1, delta = 0.15 * (1/1) = 0.15
        assert!((delta - 0.15).abs() < 0.001);
    }

    #[test]
    fn structure_delta_all_removed() {
        let mut old = BTreeMap::new();
        let id = StructureNodeId::new();
        old.insert(id.clone(), make_node(id, "Old Chapter", None, 0));
        let new = BTreeMap::new();
        let delta = structure_delta(&old, &new);
        // removed=1, total=1, delta = 0.20 * (1/1) = 0.20
        assert!((delta - 0.20).abs() < 0.001);
    }

    #[test]
    fn structure_delta_rename() {
        let id = StructureNodeId::new();
        let mut old = BTreeMap::new();
        old.insert(id.clone(), make_node(id.clone(), "Chapter 1", None, 0));
        let mut new = BTreeMap::new();
        new.insert(id.clone(), make_node(id, "Prologue", None, 0));
        let delta = structure_delta(&old, &new);
        // renamed=1, shared=1, total=2, delta = 0.10 * (1/1) = 0.10
        assert!((delta - 0.10).abs() < 0.001);
    }
}
