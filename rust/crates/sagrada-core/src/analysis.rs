//! Epistemic analysis primitives for knowledge state and evolution records.
//!
//! All functions in this module are pure queries — they never mutate state
//! and have zero impact on chain hashes. They can be called at any time
//! without affecting the integrity of the evolution chain.
//!
//! # Modules
//!
//! - **Coherence**: Unresolved contradictions, aggregate coherence score, equilibrium detection
//! - **Stability**: Per-concept semantic versioning, volatility, definition arc
//! - **Direction**: Epistemic trajectory (broadening / deepening / restructuring)
//! - **Argumentation**: Dung-style attack graph, grounded extension
//! - **Impact**: Downstream concept reachability via DerivesFrom chains
//! - **Relations**: Type distribution, centrality, dead relations, connected components
//! - **Source**: OperationSource analytics (user-verified ratio, overrides, confirmation latency)

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use crate::types::*;

// ===========================================================================
// E1a: Coherence Metrics
// ===========================================================================

/// Report from coherence analysis.
#[derive(Debug, Clone)]
pub struct CoherenceReport {
    /// Pairs of concepts with unresolved Contradicts relations
    /// (neither endpoint has been subsequently revised).
    pub unresolved_contradictions: Vec<(ConceptId, ConceptId)>,
    /// Per-concept stability summary.
    pub concept_stability: HashMap<ConceptId, StabilityMetrics>,
    /// Aggregate coherence score [0.0–1.0].
    pub coherence_score: f64,
    /// True when there are no unresolved contradictions.
    pub is_equilibrium: bool,
}

/// Compute coherence metrics over state and records.
///
/// Coherence score is a weighted combination of:
/// - (1 - contradiction_ratio): fraction of concept pairs without unresolved contradictions
/// - mean_stability: average concept stability (1 - volatility)
///
/// Equilibrium is reached when there are zero unresolved contradictions.
pub fn coherence(
    state: &KnowledgeState,
    records: &[EvolutionRecord],
) -> CoherenceReport {
    // Find all Contradicts relations between Active concepts
    let mut contradictions: Vec<(ConceptId, ConceptId)> = Vec::new();
    for rel in state.relations.values() {
        if rel.relation_type == RelationType::Contradicts {
            let from_active = state
                .concepts
                .get(&rel.from_concept)
                .is_some_and(|c| c.status == ConceptStatus::Active);
            let to_active = state
                .concepts
                .get(&rel.to_concept)
                .is_some_and(|c| c.status == ConceptStatus::Active);
            if from_active && to_active {
                contradictions.push((rel.from_concept.clone(), rel.to_concept.clone()));
            }
        }
    }

    // Build per-concept stability
    let active_concepts: Vec<ConceptId> = state
        .concepts
        .values()
        .filter(|c| c.status == ConceptStatus::Active)
        .map(|c| c.id.clone())
        .collect();

    let mut stabilities: HashMap<ConceptId, StabilityMetrics> = HashMap::new();
    for cid in &active_concepts {
        stabilities.insert(cid.clone(), concept_stability(records, cid));
    }

    // Compute coherence score
    let n_active = active_concepts.len();
    let contradiction_ratio = if n_active > 1 {
        let max_pairs = n_active * (n_active - 1) / 2;
        contradictions.len() as f64 / max_pairs as f64
    } else {
        0.0
    };

    let mean_stability = if stabilities.is_empty() {
        1.0
    } else {
        let sum: f64 = stabilities.values().map(|s| 1.0 - s.volatility).sum();
        sum / stabilities.len() as f64
    };

    let coherence_score = (0.7 * (1.0 - contradiction_ratio) + 0.3 * mean_stability).clamp(0.0, 1.0);
    let is_equilibrium = contradictions.is_empty();

    CoherenceReport {
        unresolved_contradictions: contradictions,
        concept_stability: stabilities,
        coherence_score,
        is_equilibrium,
    }
}

// ===========================================================================
// E1b: Concept Stability
// ===========================================================================

/// Stability metrics for a single concept.
#[derive(Debug, Clone)]
pub struct StabilityMetrics {
    /// Semantic version: (major=revise_count, minor=refine_count).
    pub semantic_version: (u32, u32),
    /// Total transitions (operations affecting this concept).
    pub total_transitions: u32,
    /// Number of records since the last operation on this concept.
    pub records_since_last_change: u32,
    /// Volatility: revisions / total transitions (0.0 = perfectly stable, 1.0 = all revisions).
    pub volatility: f64,
    /// Chronological arc of operations affecting this concept.
    pub definition_arc: Vec<ArcStep>,
}

/// A single step in a concept's evolution arc.
#[derive(Debug, Clone)]
pub struct ArcStep {
    /// Index of the record in the evolution chain.
    pub record_index: usize,
    /// Type of operation.
    pub operation_type: String,
    /// Definition at this point (if applicable).
    pub definition: Option<String>,
}

/// Compute stability metrics for a single concept across all records.
pub fn concept_stability(
    records: &[EvolutionRecord],
    concept_id: &ConceptId,
) -> StabilityMetrics {
    let mut revise_count: u32 = 0;
    let mut refine_count: u32 = 0;
    let mut total: u32 = 0;
    let mut last_change_index: Option<usize> = None;
    let mut arc: Vec<ArcStep> = Vec::new();

    for (i, record) in records.iter().enumerate() {
        let (touches, op_type, def) = match &record.operation {
            EvolutionOperation::Assert { concept } => {
                if concept.id == *concept_id {
                    (true, "assert", Some(concept.definition.clone()))
                } else {
                    (false, "", None)
                }
            }
            EvolutionOperation::Refine {
                concept_id: cid,
                new_definition,
                ..
            } => {
                if cid == concept_id {
                    (true, "refine", Some(new_definition.clone()))
                } else {
                    (false, "", None)
                }
            }
            EvolutionOperation::Revise {
                concept_id: cid,
                new_definition,
                ..
            } => {
                if cid == concept_id {
                    (true, "revise", Some(new_definition.clone()))
                } else {
                    (false, "", None)
                }
            }
            EvolutionOperation::Retract {
                concept_id: cid, ..
            } => {
                if cid == concept_id {
                    (true, "retract", None)
                } else {
                    (false, "", None)
                }
            }
            EvolutionOperation::Reinforce {
                concept_id: cid, ..
            } => {
                if cid == concept_id {
                    (true, "reinforce", None)
                } else {
                    (false, "", None)
                }
            }
            EvolutionOperation::Merge { concept_ids, .. } => {
                if concept_ids.contains(concept_id) {
                    (true, "merge_source", None)
                } else {
                    (false, "", None)
                }
            }
            EvolutionOperation::Split {
                concept_id: cid, ..
            } => {
                if cid == concept_id {
                    (true, "split", None)
                } else {
                    (false, "", None)
                }
            }
            EvolutionOperation::Relate { relation } => {
                if relation.from_concept == *concept_id || relation.to_concept == *concept_id {
                    (true, "relate", None)
                } else {
                    (false, "", None)
                }
            }
            EvolutionOperation::Restructure { .. } => (false, "", None),
        };

        if touches {
            total += 1;
            last_change_index = Some(i);
            match op_type {
                "revise" => revise_count += 1,
                "refine" => refine_count += 1,
                _ => {}
            }
            arc.push(ArcStep {
                record_index: i,
                operation_type: op_type.to_string(),
                definition: def,
            });
        }
    }

    let records_since = if let Some(last_idx) = last_change_index {
        (records.len() - 1 - last_idx) as u32
    } else {
        records.len() as u32
    };

    let volatility = if total > 0 {
        revise_count as f64 / total as f64
    } else {
        0.0
    };

    StabilityMetrics {
        semantic_version: (revise_count, refine_count),
        total_transitions: total,
        records_since_last_change: records_since,
        volatility,
        definition_arc: arc,
    }
}

// ===========================================================================
// E1c: Epistemic Direction
// ===========================================================================

/// Classification of the dominant epistemic activity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Direction {
    /// Mostly adding new concepts.
    Broadening,
    /// Mostly refining/reinforcing existing concepts.
    Deepening,
    /// Mostly revising/restructuring beliefs.
    Restructuring,
}

/// Report from epistemic direction analysis.
#[derive(Debug, Clone)]
pub struct DirectionReport {
    /// Fraction of operations that are asserts.
    pub assert_ratio: f64,
    /// Fraction of operations that are refine/reinforce.
    pub refine_ratio: f64,
    /// Fraction of operations that are revise/retract/merge/split.
    pub revise_ratio: f64,
    /// Dominant direction.
    pub direction: Direction,
    /// Direction over sliding windows.
    pub trend: Vec<(usize, Direction)>,
}

fn classify_op_direction(op: &EvolutionOperation) -> &str {
    match op {
        EvolutionOperation::Assert { .. } => "assert",
        EvolutionOperation::Refine { .. } | EvolutionOperation::Reinforce { .. } => "deepen",
        EvolutionOperation::Revise { .. }
        | EvolutionOperation::Retract { .. }
        | EvolutionOperation::Merge { .. }
        | EvolutionOperation::Split { .. } => "restructure",
        EvolutionOperation::Relate { .. } | EvolutionOperation::Restructure { .. } => "deepen",
    }
}

fn direction_from_counts(assert_n: usize, deepen_n: usize, restructure_n: usize) -> Direction {
    if assert_n >= deepen_n && assert_n >= restructure_n {
        Direction::Broadening
    } else if deepen_n >= assert_n && deepen_n >= restructure_n {
        Direction::Deepening
    } else {
        Direction::Restructuring
    }
}

/// Analyse the epistemic direction of a sequence of records.
///
/// `window_size` controls the sliding window for trend analysis.
/// If 0 or greater than records length, a single window over all records is used.
pub fn epistemic_direction(
    records: &[EvolutionRecord],
    window_size: usize,
) -> DirectionReport {
    let total = records.len();
    if total == 0 {
        return DirectionReport {
            assert_ratio: 0.0,
            refine_ratio: 0.0,
            revise_ratio: 0.0,
            direction: Direction::Broadening,
            trend: vec![],
        };
    }

    let mut assert_n = 0usize;
    let mut deepen_n = 0usize;
    let mut restructure_n = 0usize;

    for r in records {
        match classify_op_direction(&r.operation) {
            "assert" => assert_n += 1,
            "deepen" => deepen_n += 1,
            "restructure" => restructure_n += 1,
            _ => {}
        }
    }

    let total_f = total as f64;
    let assert_ratio = assert_n as f64 / total_f;
    let refine_ratio = deepen_n as f64 / total_f;
    let revise_ratio = restructure_n as f64 / total_f;
    let direction = direction_from_counts(assert_n, deepen_n, restructure_n);

    // Sliding window trend
    let effective_window = if window_size == 0 || window_size > total {
        total
    } else {
        window_size
    };

    let mut trend = Vec::new();
    let mut win_start = 0;
    while win_start + effective_window <= total {
        let mut wa = 0;
        let mut wd = 0;
        let mut wr = 0;
        for r in &records[win_start..win_start + effective_window] {
            match classify_op_direction(&r.operation) {
                "assert" => wa += 1,
                "deepen" => wd += 1,
                "restructure" => wr += 1,
                _ => {}
            }
        }
        trend.push((win_start, direction_from_counts(wa, wd, wr)));
        win_start += effective_window;
    }

    DirectionReport {
        assert_ratio,
        refine_ratio,
        revise_ratio,
        direction,
        trend,
    }
}

// ===========================================================================
// E1d: Argumentation Status
// ===========================================================================

/// Report from argumentation analysis (Dung 1995).
#[derive(Debug, Clone)]
pub struct ArgumentationReport {
    /// Concepts with unresolved Contradicts attacks.
    pub attacked: Vec<ConceptId>,
    /// Concepts whose attackers were all subsequently revised/retracted.
    pub defended: Vec<ConceptId>,
    /// Concepts with no attacks.
    pub uncontested: Vec<ConceptId>,
    /// Minimal defensible set (Dung's grounded extension via fixpoint iteration).
    pub grounded_extension: Vec<ConceptId>,
}

/// Compute argumentation status using Contradicts relations as attacks.
///
/// The grounded extension is computed via fixpoint iteration:
/// 1. Start with all unattacked concepts.
/// 2. Mark any concept whose attackers are all defeated by the current set.
/// 3. Repeat until no new concepts are added.
pub fn argumentation_status(state: &KnowledgeState) -> ArgumentationReport {
    let active_ids: BTreeSet<ConceptId> = state
        .concepts
        .values()
        .filter(|c| c.status == ConceptStatus::Active)
        .map(|c| c.id.clone())
        .collect();

    // Build attack graph: concept → set of attackers
    let mut attackers: HashMap<ConceptId, HashSet<ConceptId>> = HashMap::new();
    for cid in &active_ids {
        attackers.insert(cid.clone(), HashSet::new());
    }

    for rel in state.relations.values() {
        if rel.relation_type == RelationType::Contradicts {
            // Contradicts is symmetric in argumentation — both sides attack each other
            if active_ids.contains(&rel.from_concept) && active_ids.contains(&rel.to_concept) {
                attackers
                    .entry(rel.to_concept.clone())
                    .or_default()
                    .insert(rel.from_concept.clone());
                attackers
                    .entry(rel.from_concept.clone())
                    .or_default()
                    .insert(rel.to_concept.clone());
            }
        }
    }

    let mut attacked = Vec::new();
    let mut uncontested = Vec::new();
    for cid in &active_ids {
        if attackers.get(cid).is_some_and(|a| !a.is_empty()) {
            attacked.push(cid.clone());
        } else {
            uncontested.push(cid.clone());
        }
    }

    // Grounded extension via fixpoint iteration
    let mut grounded: HashSet<ConceptId> = uncontested.iter().cloned().collect();
    let mut defeated: HashSet<ConceptId> = HashSet::new();

    loop {
        let mut changed = false;

        // A concept is defeated if any of its attackers is in the grounded set
        for cid in &active_ids {
            if defeated.contains(cid) || grounded.contains(cid) {
                continue;
            }
            if let Some(atks) = attackers.get(cid) {
                if atks.iter().any(|a| grounded.contains(a)) {
                    defeated.insert(cid.clone());
                    changed = true;
                }
            }
        }

        // A concept is defended if all its attackers are defeated
        for cid in &active_ids {
            if grounded.contains(cid) || defeated.contains(cid) {
                continue;
            }
            if let Some(atks) = attackers.get(cid) {
                if !atks.is_empty() && atks.iter().all(|a| defeated.contains(a)) {
                    grounded.insert(cid.clone());
                    changed = true;
                }
            }
        }

        if !changed {
            break;
        }
    }

    // Defended = concepts in grounded set that were originally attacked.
    // Sorted for the same reason `grounded_ext` two lines below is: `grounded` is a HashSet, so
    // the collect order differs between calls on one unchanged state.
    let mut defended: Vec<ConceptId> = grounded
        .iter()
        .filter(|cid| attackers.get(*cid).is_some_and(|a| !a.is_empty()))
        .cloned()
        .collect();
    defended.sort();

    let mut grounded_ext: Vec<ConceptId> = grounded.into_iter().collect();
    grounded_ext.sort();

    ArgumentationReport {
        attacked,
        defended,
        uncontested,
        grounded_extension: grounded_ext,
    }
}

// ===========================================================================
// E1e: Impact Analysis
// ===========================================================================

/// Report from impact analysis.
#[derive(Debug, Clone)]
pub struct ImpactReport {
    /// Concepts reachable from the target via DerivesFrom chains.
    pub downstream_concepts: Vec<ConceptId>,
    /// Structure nodes referencing any affected concept.
    pub affected_structure: Vec<StructureNodeId>,
    /// Maximum derivation depth from the target.
    pub radius: usize,
}

/// Compute the downstream impact of a concept via DerivesFrom relations.
///
/// Walks from the given concept to everything that transitively DERIVES FROM it,
/// plus any structure nodes referencing an affected concept.
///
/// # Edge orientation
///
/// A `DerivesFrom` edge is stored **dependent → support**: `x DerivesFrom y` is
/// `from_concept = x`, `to_concept = y`. So the dependents of a target are the
/// `from` endpoints of edges pointing AT it, and this traversal runs
/// `to_concept → from_concept` — backwards along the arrows.
///
/// This function used to build the adjacency the other way round and call the
/// result "downstream", which inverted the blast radius: `impact_radius(premise)`
/// reported ZERO dependents for a premise two concepts derived from — "safe to
/// retract" about the one thing that was not — while each dependent reported its
/// own support as its dependent. The orientation is pinned by
/// `formal/lean/Sagrada/Foundations/ComplianceTraceability.lean::derivesFromEdge`
/// and by `provenance::ProvRelationType::WasDerivedFrom` (W3C PROV-DM
/// `wasDerivedFrom(generated, used)`); see `types::Relation::from_concept`.
pub fn impact_radius(
    state: &KnowledgeState,
    concept_id: &ConceptId,
) -> ImpactReport {
    // Adjacency: support → [dependents]. Keyed on to_concept, pushing from_concept.
    let mut dependents: HashMap<&ConceptId, Vec<&ConceptId>> = HashMap::new();
    for rel in state.relations.values() {
        if rel.relation_type == RelationType::DerivesFrom {
            dependents
                .entry(&rel.to_concept)
                .or_default()
                .push(&rel.from_concept);
        }
    }
    // `state.relations` iterates in random-UUID RelationId order, so without this the walk
    // is input-order dependent and the report differs between calls on ONE unchanged state.
    for neighbours in dependents.values_mut() {
        neighbours.sort();
        neighbours.dedup();
    }

    // BTreeSet, not HashSet: `downstream_concepts` is handed to callers (and across the FFI
    // boundary), and a HashSet gave a different order on every call within a single process.
    let mut visited: BTreeSet<ConceptId> = BTreeSet::new();
    let mut queue: VecDeque<&ConceptId> = VecDeque::new();
    queue.push_back(concept_id);
    visited.insert(concept_id.clone());

    while let Some(current) = queue.pop_front() {
        if let Some(children) = dependents.get(current) {
            for child in children {
                if visited.insert((*child).clone()) {
                    queue.push_back(child);
                }
            }
        }
    }

    // BFS depth is the SHORTEST path, but the field means the deepest derivation chain, and
    // `crucible/beliefbase_adapter.py` ranks cruxes by it. One shortcut edge collapsed a
    // depth-2 chain to 1.
    let max_depth = longest_derivation_depth(concept_id, &dependents);

    // Remove the root concept itself from downstream list
    visited.remove(concept_id);
    let downstream: Vec<ConceptId> = visited.into_iter().collect();

    // Find structure nodes referencing any affected concept
    let affected_set: HashSet<&ConceptId> = downstream.iter().chain(std::iter::once(concept_id)).collect();
    let mut affected_structure: Vec<StructureNodeId> = Vec::new();
    for node in state.structure.values() {
        if node.concept_refs.iter().any(|cr| affected_set.contains(cr)) {
            affected_structure.push(node.id.clone());
        }
    }

    ImpactReport {
        downstream_concepts: downstream,
        affected_structure,
        radius: max_depth,
    }
}

/// Length of the LONGEST DerivesFrom chain starting at `root`, over the same
/// `support → [dependents]` adjacency `impact_radius` builds.
///
/// Iterative memoized post-order DFS, deliberately not recursive, and cycle-tolerant.
/// Both properties are load-bearing: `apply_relate` refuses to create a DerivesFrom
/// cycle (`operations::would_create_derives_from_cycle`), but `exchange::state_from_json`
/// does not re-run that guard, so a cyclic — or very deep — graph is reachable through
/// the import path. A recursive walk would overflow the stack on hostile input and a
/// naive one would not terminate at all.
fn longest_derivation_depth(
    root: &ConceptId,
    dependents: &HashMap<&ConceptId, Vec<&ConceptId>>,
) -> usize {
    const GREY: u8 = 1; // on the current path — reaching it again is a back edge
    const BLACK: u8 = 2; // finished, depth memoized

    let mut memo: HashMap<ConceptId, usize> = HashMap::new();
    let mut colour: HashMap<ConceptId, u8> = HashMap::new();
    let mut stack: Vec<(ConceptId, bool)> = vec![(root.clone(), false)];

    while let Some((node, post)) = stack.pop() {
        if post {
            let mut best = 0usize;
            if let Some(children) = dependents.get(&node) {
                for child in children {
                    // A child still GREY is a back edge into the current path: it
                    // contributes nothing rather than looping forever.
                    if let Some(d) = memo.get(*child) {
                        best = best.max(d + 1);
                    }
                }
            }
            colour.insert(node.clone(), BLACK);
            memo.insert(node, best);
            continue;
        }
        match colour.get(&node) {
            Some(&BLACK) => continue,
            Some(&GREY) => continue,
            _ => {}
        }
        colour.insert(node.clone(), GREY);
        stack.push((node.clone(), true));
        if let Some(children) = dependents.get(&node) {
            for child in children {
                if !matches!(colour.get(*child), Some(&BLACK)) {
                    stack.push(((*child).clone(), false));
                }
            }
        }
    }

    memo.get(root).copied().unwrap_or(0)
}

// ===========================================================================
// E1f: Relation Analytics
// ===========================================================================

/// Report from relation analytics.
#[derive(Debug, Clone)]
pub struct RelationReport {
    /// Count of relations by type.
    pub type_distribution: HashMap<String, usize>,
    /// Normalized relation count per concept: (in_degree + out_degree) / (2 * total_concepts).
    pub concept_centrality: HashMap<ConceptId, f64>,
    /// Relations whose endpoints have been retracted or superseded.
    pub dead_relations: Vec<RelationId>,
    /// Connected components (via any relation type).
    pub clusters: Vec<Vec<ConceptId>>,
}

/// Analyse relations in the knowledge state.
pub fn relation_analytics(state: &KnowledgeState) -> RelationReport {
    let active_ids: HashSet<ConceptId> = state
        .concepts
        .values()
        .filter(|c| c.status == ConceptStatus::Active)
        .map(|c| c.id.clone())
        .collect();

    let total_concepts = active_ids.len();

    // Type distribution
    let mut type_dist: HashMap<String, usize> = HashMap::new();
    for rel in state.relations.values() {
        let type_name = format!("{:?}", rel.relation_type);
        *type_dist.entry(type_name).or_insert(0) += 1;
    }

    // Degree counts for centrality
    let mut in_degree: HashMap<ConceptId, usize> = HashMap::new();
    let mut out_degree: HashMap<ConceptId, usize> = HashMap::new();

    // Dead relations + adjacency for clustering
    let mut dead: Vec<RelationId> = Vec::new();
    let mut adjacency: HashMap<ConceptId, HashSet<ConceptId>> = HashMap::new();

    for rel in state.relations.values() {
        let from_active = active_ids.contains(&rel.from_concept);
        let to_active = active_ids.contains(&rel.to_concept);

        if !from_active || !to_active {
            dead.push(rel.id.clone());
        }

        if from_active && to_active {
            *out_degree.entry(rel.from_concept.clone()).or_insert(0) += 1;
            *in_degree.entry(rel.to_concept.clone()).or_insert(0) += 1;
            adjacency
                .entry(rel.from_concept.clone())
                .or_default()
                .insert(rel.to_concept.clone());
            adjacency
                .entry(rel.to_concept.clone())
                .or_default()
                .insert(rel.from_concept.clone());
        }
    }

    // Centrality
    let mut centrality: HashMap<ConceptId, f64> = HashMap::new();
    if total_concepts > 0 {
        for cid in &active_ids {
            let ind = *in_degree.get(cid).unwrap_or(&0) as f64;
            let outd = *out_degree.get(cid).unwrap_or(&0) as f64;
            centrality.insert(cid.clone(), (ind + outd) / (2.0 * total_concepts as f64));
        }
    }

    // Connected components via BFS
    let mut visited: HashSet<ConceptId> = HashSet::new();
    let mut clusters: Vec<Vec<ConceptId>> = Vec::new();

    for cid in &active_ids {
        if visited.contains(cid) {
            continue;
        }
        let mut component: Vec<ConceptId> = Vec::new();
        let mut queue: VecDeque<ConceptId> = VecDeque::new();
        queue.push_back(cid.clone());
        visited.insert(cid.clone());

        while let Some(current) = queue.pop_front() {
            component.push(current.clone());
            if let Some(neighbors) = adjacency.get(&current) {
                for neighbor in neighbors {
                    if visited.insert(neighbor.clone()) {
                        queue.push_back(neighbor.clone());
                    }
                }
            }
        }
        component.sort();
        clusters.push(component);
    }
    clusters.sort_by_key(|c| std::cmp::Reverse(c.len()));

    RelationReport {
        type_distribution: type_dist,
        concept_centrality: centrality,
        dead_relations: dead,
        clusters,
    }
}

// ===========================================================================
// E1g: Source Analytics
// ===========================================================================

/// Report from operation source analytics.
#[derive(Debug, Clone)]
pub struct SourceReport {
    /// Fraction of concepts that have at least one UserExplicit operation.
    pub user_verified_ratio: f64,
    /// Number of times a UserExplicit operation followed a SystemEnrichment
    /// on the same concept (user corrected/confirmed system classification).
    pub override_count: usize,
    /// For each concept: number of records between system-detect and user-confirm.
    pub confirmation_latency: Vec<(ConceptId, u32)>,
    /// Count of operations by source.
    pub source_distribution: HashMap<String, usize>,
    /// Total number of Reinforce operations.
    pub reinforce_count: usize,
}

/// Analyse operation sources across all records.
pub fn source_analytics(records: &[EvolutionRecord]) -> SourceReport {
    // Track which concepts have UserExplicit operations
    let mut user_explicit_concepts: HashSet<ConceptId> = HashSet::new();
    let mut all_concepts: HashSet<ConceptId> = HashSet::new();
    let mut reinforce_count = 0usize;

    // Source distribution
    let mut source_dist: HashMap<String, usize> = HashMap::new();

    // Track last system enrichment per concept for override detection
    let mut last_system_enrichment: HashMap<ConceptId, usize> = HashMap::new();
    let mut overrides: Vec<(ConceptId, u32)> = Vec::new();

    for (i, record) in records.iter().enumerate() {
        let source_name = format!("{:?}", record.source);
        *source_dist.entry(source_name).or_insert(0) += 1;

        // Extract concept_ids touched by this operation
        let concept_ids = extract_concept_ids(&record.operation);

        for cid in &concept_ids {
            all_concepts.insert(cid.clone());

            if record.source == OperationSource::UserExplicit {
                user_explicit_concepts.insert(cid.clone());

                // Check if this is an override (user-explicit after system-enrichment)
                if let Some(sys_idx) = last_system_enrichment.get(cid) {
                    let latency = (i - sys_idx) as u32;
                    overrides.push((cid.clone(), latency));
                    last_system_enrichment.remove(cid);
                }
            }

            if record.source == OperationSource::SystemEnrichment {
                last_system_enrichment.insert(cid.clone(), i);
            }
        }

        if matches!(record.operation, EvolutionOperation::Reinforce { .. }) {
            reinforce_count += 1;
        }
    }

    let user_verified_ratio = if all_concepts.is_empty() {
        0.0
    } else {
        user_explicit_concepts.len() as f64 / all_concepts.len() as f64
    };

    let override_count = overrides.len();

    SourceReport {
        user_verified_ratio,
        override_count,
        confirmation_latency: overrides,
        source_distribution: source_dist,
        reinforce_count,
    }
}

/// Extract concept IDs touched by an operation.
fn extract_concept_ids(op: &EvolutionOperation) -> Vec<ConceptId> {
    match op {
        EvolutionOperation::Assert { concept } => vec![concept.id.clone()],
        EvolutionOperation::Refine { concept_id, .. }
        | EvolutionOperation::Revise { concept_id, .. }
        | EvolutionOperation::Retract { concept_id, .. }
        | EvolutionOperation::Reinforce { concept_id, .. }
        | EvolutionOperation::Split { concept_id, .. } => vec![concept_id.clone()],
        EvolutionOperation::Merge { concept_ids, .. } => concept_ids.clone(),
        EvolutionOperation::Relate { relation } => {
            vec![relation.from_concept.clone(), relation.to_concept.clone()]
        }
        EvolutionOperation::Restructure { .. } => vec![],
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    fn make_concept(term: &str, def: &str) -> Concept {
        Concept::new(term, def)
    }

    fn make_record(
        op: EvolutionOperation,
        source: OperationSource,
        prior_hash: Hash,
        resulting_hash: Hash,
    ) -> EvolutionRecord {
        EvolutionRecord {
            id: RecordId::new(),
            operation: op,
            timestamp: chrono::Utc::now(),
            source,
            prior_state_hash: prior_hash,
            resulting_state_hash: resulting_hash,
            chain_hash: Hash::zero(),
            justification: OperationJustification {
                agm_type: AgmType::Expansion,
                minimality_score: 1.0,
                content_shift_score: None,
                structure_delta_score: None,
                evidence_refs: vec![],
            },
        }
    }

    /// Build a state with two concepts and a Contradicts relation between them.
    fn state_with_contradiction() -> (KnowledgeState, ConceptId, ConceptId) {
        let mut state = KnowledgeState::new();
        let c1 = make_concept("democracy", "government by the people");
        let c2 = make_concept("autocracy", "rule by one person");
        let id1 = c1.id.clone();
        let id2 = c2.id.clone();
        state.concepts.insert(id1.clone(), c1);
        state.concepts.insert(id2.clone(), c2);

        let rel = Relation {
            id: RelationId::new(),
            from_concept: id1.clone(),
            to_concept: id2.clone(),
            relation_type: RelationType::Contradicts,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        state.relations.insert(rel.id.clone(), rel);
        (state, id1, id2)
    }

    /// Build a state with a DerivesFrom chain: leaf → derived → root.
    ///
    /// Edges are stored **dependent → support** (`x DerivesFrom y` is from=x, to=y), so the
    /// arrows point from each concept to the thing it rests on. This fixture previously
    /// authored them the other way round, which is why it agreed with the inverted reader.
    fn state_with_derives_chain() -> (KnowledgeState, ConceptId, ConceptId, ConceptId) {
        let mut state = KnowledgeState::new();
        let c1 = make_concept("root", "the foundation");
        let c2 = make_concept("derived", "built on root");
        let c3 = make_concept("leaf", "built on derived");
        let id1 = c1.id.clone();
        let id2 = c2.id.clone();
        let id3 = c3.id.clone();
        state.concepts.insert(id1.clone(), c1);
        state.concepts.insert(id2.clone(), c2);
        state.concepts.insert(id3.clone(), c3);

        let r1 = Relation {
            id: RelationId::new(),
            from_concept: id2.clone(), // derived DerivesFrom root
            to_concept: id1.clone(),
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        let r2 = Relation {
            id: RelationId::new(),
            from_concept: id3.clone(), // leaf DerivesFrom derived
            to_concept: id2.clone(),
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        state.relations.insert(r1.id.clone(), r1);
        state.relations.insert(r2.id.clone(), r2);
        (state, id1, id2, id3)
    }

    // -- Coherence tests --

    #[test]
    fn coherence_empty_state_is_equilibrium() {
        let state = KnowledgeState::new();
        let report = coherence(&state, &[]);
        assert!(report.is_equilibrium);
        assert!(report.unresolved_contradictions.is_empty());
        assert_eq!(report.coherence_score, 1.0);
    }

    #[test]
    fn coherence_no_contradictions_is_equilibrium() {
        let mut state = KnowledgeState::new();
        let c1 = make_concept("a", "def a");
        let c2 = make_concept("b", "def b");
        state.concepts.insert(c1.id.clone(), c1);
        state.concepts.insert(c2.id.clone(), c2);

        let report = coherence(&state, &[]);
        assert!(report.is_equilibrium);
        assert!(report.unresolved_contradictions.is_empty());
    }

    #[test]
    fn coherence_with_contradiction_is_not_equilibrium() {
        let (state, _id1, _id2) = state_with_contradiction();
        let report = coherence(&state, &[]);
        assert!(!report.is_equilibrium);
        assert_eq!(report.unresolved_contradictions.len(), 1);
        assert!(report.coherence_score < 1.0);
    }

    #[test]
    fn coherence_score_lower_with_contradiction_than_without() {
        // State with no contradictions
        let mut clean_state = KnowledgeState::new();
        let c1 = make_concept("a", "def a");
        let c2 = make_concept("b", "def b");
        clean_state.concepts.insert(c1.id.clone(), c1);
        clean_state.concepts.insert(c2.id.clone(), c2);
        let score_clean = coherence(&clean_state, &[]).coherence_score;

        // State with a contradiction (same number of concepts)
        let (state_with_contra, _, _) = state_with_contradiction();
        let score_contra = coherence(&state_with_contra, &[]).coherence_score;

        assert!(
            score_contra < score_clean,
            "contradiction score {} should be less than clean score {}",
            score_contra,
            score_clean
        );
    }

    // -- Concept Stability tests --

    #[test]
    fn stability_no_records_is_zero_transitions() {
        let cid = ConceptId::new();
        let metrics = concept_stability(&[], &cid);
        assert_eq!(metrics.total_transitions, 0);
        assert_eq!(metrics.volatility, 0.0);
        assert_eq!(metrics.semantic_version, (0, 0));
    }

    #[test]
    fn stability_tracks_refine_and_revise() {
        let concept = make_concept("test", "initial");
        let cid = concept.id.clone();
        let records = vec![
            make_record(
                EvolutionOperation::Assert { concept },
                OperationSource::UserExplicit,
                Hash::zero(),
                Hash::zero(),
            ),
            make_record(
                EvolutionOperation::Refine {
                    concept_id: cid.clone(),
                    new_definition: "refined".into(),
                    evidence: vec![],
                },
                OperationSource::SystemEnrichment,
                Hash::zero(),
                Hash::zero(),
            ),
            make_record(
                EvolutionOperation::Revise {
                    concept_id: cid.clone(),
                    new_definition: "revised".into(),
                    conflict_set: vec![cid.clone()],
                    evidence: vec![],
                },
                OperationSource::UserExplicit,
                Hash::zero(),
                Hash::zero(),
            ),
        ];

        let metrics = concept_stability(&records, &cid);
        assert_eq!(metrics.semantic_version, (1, 1)); // 1 revise, 1 refine
        assert_eq!(metrics.total_transitions, 3); // assert + refine + revise
        assert!((metrics.volatility - 1.0 / 3.0).abs() < 1e-10);
        assert_eq!(metrics.records_since_last_change, 0); // last record touches it
    }

    #[test]
    fn stability_records_since_last_change_increases() {
        let concept = make_concept("test", "initial");
        let cid = concept.id.clone();
        let other = make_concept("other", "other def");
        let records = vec![
            make_record(
                EvolutionOperation::Assert { concept },
                OperationSource::UserExplicit,
                Hash::zero(),
                Hash::zero(),
            ),
            make_record(
                EvolutionOperation::Assert { concept: other.clone() },
                OperationSource::UserExplicit,
                Hash::zero(),
                Hash::zero(),
            ),
            make_record(
                EvolutionOperation::Refine {
                    concept_id: other.id.clone(),
                    new_definition: "other refined".into(),
                    evidence: vec![],
                },
                OperationSource::SystemEnrichment,
                Hash::zero(),
                Hash::zero(),
            ),
        ];

        let metrics = concept_stability(&records, &cid);
        assert_eq!(metrics.records_since_last_change, 2); // 2 records after the assert
    }

    #[test]
    fn stability_definition_arc_tracks_history() {
        let concept = make_concept("test", "v1");
        let cid = concept.id.clone();
        let records = vec![
            make_record(
                EvolutionOperation::Assert { concept },
                OperationSource::UserExplicit,
                Hash::zero(),
                Hash::zero(),
            ),
            make_record(
                EvolutionOperation::Refine {
                    concept_id: cid.clone(),
                    new_definition: "v2".into(),
                    evidence: vec![],
                },
                OperationSource::SystemEnrichment,
                Hash::zero(),
                Hash::zero(),
            ),
        ];

        let metrics = concept_stability(&records, &cid);
        assert_eq!(metrics.definition_arc.len(), 2);
        assert_eq!(metrics.definition_arc[0].operation_type, "assert");
        assert_eq!(metrics.definition_arc[0].definition.as_deref(), Some("v1"));
        assert_eq!(metrics.definition_arc[1].operation_type, "refine");
        assert_eq!(metrics.definition_arc[1].definition.as_deref(), Some("v2"));
    }

    // -- Direction tests --

    #[test]
    fn direction_empty_records() {
        let report = epistemic_direction(&[], 5);
        assert_eq!(report.direction, Direction::Broadening);
        assert!(report.trend.is_empty());
    }

    #[test]
    fn direction_all_asserts_is_broadening() {
        let records: Vec<EvolutionRecord> = (0..5)
            .map(|i| {
                make_record(
                    EvolutionOperation::Assert {
                        concept: make_concept(&format!("c{i}"), "def"),
                    },
                    OperationSource::UserExplicit,
                    Hash::zero(),
                    Hash::zero(),
                )
            })
            .collect();

        let report = epistemic_direction(&records, 0);
        assert_eq!(report.direction, Direction::Broadening);
        assert!((report.assert_ratio - 1.0).abs() < 1e-10);
    }

    #[test]
    fn direction_all_revises_is_restructuring() {
        let cid = ConceptId::new();
        let records: Vec<EvolutionRecord> = (0..5)
            .map(|_| {
                make_record(
                    EvolutionOperation::Revise {
                        concept_id: cid.clone(),
                        new_definition: "new".into(),
                        conflict_set: vec![cid.clone()],
                        evidence: vec![],
                    },
                    OperationSource::UserExplicit,
                    Hash::zero(),
                    Hash::zero(),
                )
            })
            .collect();

        let report = epistemic_direction(&records, 0);
        assert_eq!(report.direction, Direction::Restructuring);
    }

    #[test]
    fn direction_sliding_window_produces_trend() {
        let cid = ConceptId::new();
        // 3 asserts then 3 revises
        let mut records = Vec::new();
        for i in 0..3 {
            records.push(make_record(
                EvolutionOperation::Assert {
                    concept: make_concept(&format!("c{i}"), "def"),
                },
                OperationSource::UserExplicit,
                Hash::zero(),
                Hash::zero(),
            ));
        }
        for _ in 0..3 {
            records.push(make_record(
                EvolutionOperation::Revise {
                    concept_id: cid.clone(),
                    new_definition: "new".into(),
                    conflict_set: vec![cid.clone()],
                    evidence: vec![],
                },
                OperationSource::UserExplicit,
                Hash::zero(),
                Hash::zero(),
            ));
        }

        let report = epistemic_direction(&records, 3);
        assert_eq!(report.trend.len(), 2);
        assert_eq!(report.trend[0].1, Direction::Broadening);
        assert_eq!(report.trend[1].1, Direction::Restructuring);
    }

    // -- Argumentation tests --

    #[test]
    fn argumentation_no_relations_all_uncontested() {
        let mut state = KnowledgeState::new();
        let c1 = make_concept("a", "def");
        let c2 = make_concept("b", "def");
        let id1 = c1.id.clone();
        let id2 = c2.id.clone();
        state.concepts.insert(id1.clone(), c1);
        state.concepts.insert(id2.clone(), c2);

        let report = argumentation_status(&state);
        assert!(report.attacked.is_empty());
        assert_eq!(report.uncontested.len(), 2);
        assert_eq!(report.grounded_extension.len(), 2);
    }

    #[test]
    fn argumentation_contradicts_marks_both_as_attacked() {
        let (state, _id1, _id2) = state_with_contradiction();
        let report = argumentation_status(&state);
        assert_eq!(report.attacked.len(), 2);
        assert!(report.uncontested.is_empty());
        // With symmetric attack, neither is defended — grounded extension is empty
        assert!(report.grounded_extension.is_empty());
    }

    #[test]
    fn argumentation_uncontested_is_subset_of_grounded() {
        let mut state = KnowledgeState::new();
        let c1 = make_concept("a", "def");
        let c2 = make_concept("b", "def");
        let c3 = make_concept("c", "def");
        state.concepts.insert(c1.id.clone(), c1.clone());
        state.concepts.insert(c2.id.clone(), c2.clone());
        state.concepts.insert(c3.id.clone(), c3.clone());

        // c1 contradicts c2, c3 is uncontested
        let rel = Relation {
            id: RelationId::new(),
            from_concept: c1.id.clone(),
            to_concept: c2.id.clone(),
            relation_type: RelationType::Contradicts,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        state.relations.insert(rel.id.clone(), rel);

        let report = argumentation_status(&state);
        // c3 must be in grounded extension
        assert!(report.grounded_extension.contains(&c3.id));
        assert!(report.uncontested.contains(&c3.id));
    }

    // -- Impact tests --

    #[test]
    fn impact_no_relations_has_zero_radius() {
        let mut state = KnowledgeState::new();
        let c = make_concept("a", "def");
        let cid = c.id.clone();
        state.concepts.insert(cid.clone(), c);

        let report = impact_radius(&state, &cid);
        assert!(report.downstream_concepts.is_empty());
        assert_eq!(report.radius, 0);
    }

    #[test]
    fn impact_derives_chain_finds_transitive() {
        let (state, id1, _id2, id3) = state_with_derives_chain();
        let report = impact_radius(&state, &id1);
        assert_eq!(report.downstream_concepts.len(), 2);
        assert_eq!(report.radius, 2);
        // Both id2 and id3 are downstream
        assert!(report.downstream_concepts.contains(&id3));
    }

    #[test]
    fn impact_leaf_has_zero_downstream() {
        let (state, _id1, _id2, id3) = state_with_derives_chain();
        let report = impact_radius(&state, &id3);
        assert!(report.downstream_concepts.is_empty());
        assert_eq!(report.radius, 0);
    }

    /// The blast radius must follow the edge orientation the relation's NAME means, built
    /// through the operator's own `apply()` rather than a hand-authored fixture — the fixture is
    /// what agreed with the inverted reader for as long as it was inverted.
    ///
    /// `x DerivesFrom y` is stored from=x (dependent), to=y (support). So asking the blast
    /// radius of a SUPPORT must reach its dependents, and asking a dependent must reach
    /// nothing. Before the fix this was exactly backwards: `impact_radius(support)` returned
    /// zero — "safe to retract" — while each dependent reported its own support as downstream.
    #[test]
    fn impact_follows_the_authored_edge_direction() {
        use crate::operations::ApplyContext;
        let ctx = || ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: Hash::zero(),
            timestamp: Some(
                chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                    .unwrap()
                    .with_timezone(&chrono::Utc),
            ),
        };
        let mut state = KnowledgeState::new();
        let (sup, dep) = (make_concept("premise", "axiom"), make_concept("theorem", "follows"));
        let (sup_id, dep_id) = (sup.id.clone(), dep.id.clone());
        for c in [sup, dep] {
            state = state
                .apply(&EvolutionOperation::Assert { concept: c }, &ctx())
                .unwrap()
                .0;
        }
        // "theorem DerivesFrom premise" — the natural reading of the type's own name.
        state = state
            .apply(
                &EvolutionOperation::Relate {
                    relation: Relation::new(
                        dep_id.clone(),
                        sup_id.clone(),
                        RelationType::DerivesFrom,
                        1.0,
                    ),
                },
                &ctx(),
            )
            .unwrap()
            .0;

        let from_support = impact_radius(&state, &sup_id);
        assert_eq!(
            from_support.downstream_concepts,
            vec![dep_id.clone()],
            "retracting the premise must be reported as blasting the theorem"
        );
        assert_eq!(from_support.radius, 1);

        let from_dependent = impact_radius(&state, &dep_id);
        assert!(
            from_dependent.downstream_concepts.is_empty(),
            "the theorem's support is not its dependent"
        );

        // concepts_supporting must read the SAME edge the other way, and it cannot share an arm
        // with Supports: the two relation types are stored in opposite orientations.
        let supporters: Vec<_> = state
            .concepts_supporting(&dep_id)
            .into_iter()
            .map(|(id, _)| id.clone())
            .collect();
        assert_eq!(supporters, vec![sup_id.clone()], "the theorem rests on the premise");
        assert!(
            state.concepts_supporting(&sup_id).is_empty(),
            "the premise rests on nothing"
        );
    }

    /// `radius` is documented as the MAXIMUM derivation depth and is used as the primary crux
    /// ranking key. BFS depth is the SHORTEST path, so one shortcut edge collapsed a depth-2
    /// chain to 1 and silently under-ranked the deepest crux.
    #[test]
    fn radius_is_the_longest_chain_not_the_shortest() {
        let (mut state, id1, id2, id3) = state_with_derives_chain();
        assert_eq!(impact_radius(&state, &id1).radius, 2, "leaf -> derived -> root is depth 2");

        // Add the shortcut: leaf also derives directly from root. Deepest chain is still 2.
        let shortcut = Relation::new(id3.clone(), id1.clone(), RelationType::DerivesFrom, 1.0);
        state.relations.insert(shortcut.id.clone(), shortcut);
        let report = impact_radius(&state, &id1);
        assert_eq!(report.radius, 2, "a shortcut edge must not shrink the reported depth");
        assert_eq!(report.downstream_concepts.len(), 2);
        let _ = id2;
    }

    /// The report is handed to callers and across the FFI boundary, so its order is part of the
    /// answer. It was collected out of a HashSet and differed on every call within one process.
    #[test]
    fn impact_report_order_is_stable_across_calls() {
        let (state, id1, _id2, _id3) = state_with_derives_chain();
        let first = impact_radius(&state, &id1).downstream_concepts;
        for _ in 0..20 {
            assert_eq!(impact_radius(&state, &id1).downstream_concepts, first);
        }
        let mut sorted = first.clone();
        sorted.sort();
        assert_eq!(first, sorted, "downstream_concepts must be in a defined order");
    }

    /// A DerivesFrom cycle is unreachable through `apply()` but IS reachable through
    /// `exchange::state_from_json`, which does not re-run the cycle guard. The depth walk must
    /// terminate rather than hang or overflow.
    #[test]
    fn impact_terminates_on_an_imported_cycle() {
        let (mut state, id1, id2, id3) = state_with_derives_chain();
        let back = Relation::new(id1.clone(), id3.clone(), RelationType::DerivesFrom, 1.0);
        state.relations.insert(back.id.clone(), back);
        let report = impact_radius(&state, &id1);
        assert_eq!(report.downstream_concepts.len(), 2);
        assert!(report.radius <= 3, "cycle must not inflate the depth without bound");
        let _ = id2;
    }

    #[test]
    fn impact_finds_affected_structure() {
        let (mut state, id1, _id2, _id3) = state_with_derives_chain();
        let node = StructureNode {
            id: StructureNodeId::new(),
            title: "Chapter".into(),
            node_type: "chapter".into(),
            parent: None,
            position: 0,
            content_hash: Hash::zero(),
            concept_refs: vec![id1.clone()],
        };
        let nid = node.id.clone();
        state.structure.insert(nid.clone(), node);

        let report = impact_radius(&state, &id1);
        assert!(report.affected_structure.contains(&nid));
    }

    // -- Relation Analytics tests --

    #[test]
    fn relation_analytics_empty_state() {
        let state = KnowledgeState::new();
        let report = relation_analytics(&state);
        assert!(report.type_distribution.is_empty());
        assert!(report.clusters.is_empty());
        assert!(report.dead_relations.is_empty());
    }

    #[test]
    fn relation_analytics_type_distribution() {
        let (state, _, _) = state_with_contradiction();
        let report = relation_analytics(&state);
        assert_eq!(report.type_distribution.get("Contradicts"), Some(&1));
    }

    #[test]
    fn relation_analytics_connected_components() {
        let (mut state, _id1, _id2) = state_with_contradiction();
        // Add a third concept with no relations
        let c3 = make_concept("isolated", "no connections");
        let id3 = c3.id.clone();
        state.concepts.insert(id3.clone(), c3);

        let report = relation_analytics(&state);
        // Should have 2 clusters: {id1, id2} and {id3}
        assert_eq!(report.clusters.len(), 2);
        let large_cluster = &report.clusters[0];
        assert_eq!(large_cluster.len(), 2);
    }

    #[test]
    fn relation_analytics_dead_relations() {
        let (mut state, _id1, id2) = state_with_contradiction();
        // Supersede one endpoint
        state.concepts.get_mut(&id2).unwrap().status = ConceptStatus::Superseded;

        let report = relation_analytics(&state);
        assert_eq!(report.dead_relations.len(), 1);
    }

    // -- Source Analytics tests --

    #[test]
    fn source_analytics_empty_records() {
        let report = source_analytics(&[]);
        assert_eq!(report.user_verified_ratio, 0.0);
        assert_eq!(report.override_count, 0);
        assert_eq!(report.reinforce_count, 0);
    }

    #[test]
    fn source_analytics_tracks_user_verified_ratio() {
        let c1 = make_concept("a", "def");
        let c2 = make_concept("b", "def");
        let records = vec![
            make_record(
                EvolutionOperation::Assert { concept: c1.clone() },
                OperationSource::UserExplicit,
                Hash::zero(),
                Hash::zero(),
            ),
            make_record(
                EvolutionOperation::Assert { concept: c2.clone() },
                OperationSource::SystemEnrichment,
                Hash::zero(),
                Hash::zero(),
            ),
        ];

        let report = source_analytics(&records);
        assert!((report.user_verified_ratio - 0.5).abs() < 1e-10);
    }

    #[test]
    fn source_analytics_detects_overrides() {
        let concept = make_concept("test", "def");
        let cid = concept.id.clone();
        let records = vec![
            make_record(
                EvolutionOperation::Assert { concept },
                OperationSource::SystemEnrichment,
                Hash::zero(),
                Hash::zero(),
            ),
            make_record(
                EvolutionOperation::Refine {
                    concept_id: cid.clone(),
                    new_definition: "user corrected".into(),
                    evidence: vec![],
                },
                OperationSource::UserExplicit,
                Hash::zero(),
                Hash::zero(),
            ),
        ];

        let report = source_analytics(&records);
        assert_eq!(report.override_count, 1);
        assert_eq!(report.confirmation_latency.len(), 1);
        assert_eq!(report.confirmation_latency[0].1, 1); // 1 record apart
    }

    #[test]
    fn source_analytics_counts_reinforcements() {
        let cid = ConceptId::new();
        let records = vec![
            make_record(
                EvolutionOperation::Reinforce {
                    concept_id: cid.clone(),
                    evidence: vec![],
                },
                OperationSource::SystemEnrichment,
                Hash::zero(),
                Hash::zero(),
            ),
            make_record(
                EvolutionOperation::Reinforce {
                    concept_id: cid,
                    evidence: vec![],
                },
                OperationSource::UserExplicit,
                Hash::zero(),
                Hash::zero(),
            ),
        ];

        let report = source_analytics(&records);
        assert_eq!(report.reinforce_count, 2);
    }

    #[test]
    fn source_distribution_counts_by_type() {
        let c1 = make_concept("a", "def");
        let records = vec![
            make_record(
                EvolutionOperation::Assert { concept: c1.clone() },
                OperationSource::UserExplicit,
                Hash::zero(),
                Hash::zero(),
            ),
            make_record(
                EvolutionOperation::Refine {
                    concept_id: c1.id.clone(),
                    new_definition: "refined".into(),
                    evidence: vec![],
                },
                OperationSource::SystemEnrichment,
                Hash::zero(),
                Hash::zero(),
            ),
        ];

        let report = source_analytics(&records);
        assert_eq!(report.source_distribution.get("UserExplicit"), Some(&1));
        assert_eq!(report.source_distribution.get("SystemEnrichment"), Some(&1));
    }
}
