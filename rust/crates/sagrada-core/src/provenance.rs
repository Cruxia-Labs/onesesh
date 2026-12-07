//! W3C PROV-DM compatible provenance graph for VKE evolution records.
//!
//! Maps AGM belief revision operations to PROV-DM primitives:
//! - Entity: concept definitions (versioned), knowledge states (hashed)
//! - Activity: evolution operations, classification decisions
//! - Agent: user, VKE engine, classifiers
//!
//! The ProvenanceGraph is built *from* existing EvolutionRecords — it does not
//! modify them or affect chain-hash integrity.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::EngineError;
use crate::types::*;

// ---------------------------------------------------------------------------
// Provenance ID
// ---------------------------------------------------------------------------

/// Namespaced identifier for provenance nodes.
///
/// Convention: `"vke:{type}:{identifier}"` e.g. `"vke:state:01ea4217"`
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProvenanceId(pub String);

impl ProvenanceId {
    /// Create a new provenance ID with a namespace prefix.
    pub fn new(namespace: &str, id: &str) -> Self {
        Self(format!("vke:{}:{}", namespace, id))
    }

    /// Create an ID for a knowledge state entity (truncated hash for readability).
    pub fn from_state_hash(hash: &Hash) -> Self {
        Self(format!("vke:state:{}", &hash.to_hex()[..16]))
    }

    /// Create an ID for an evolution activity (from RecordId).
    ///
    /// **Prefer [`Self::from_record_position`].** A `RecordId` is a fresh random UUID that
    /// `EvolutionRecordForHashing` deliberately EXCLUDES from the chain hash, so it is not
    /// attested by anything: duplicating one across a log collapsed several distinct PROV
    /// activities into a single node while `verify_chain`, `reconstruct_state` and the exchange
    /// round-trip all still passed. Kept for API compatibility.
    pub fn from_record(id: &RecordId) -> Self {
        Self(format!("vke:activity:{}", id))
    }

    /// Create an ID for an evolution activity from its ATTESTED position in the chain.
    ///
    /// Both components are covered by verification: the index is the record's position in the
    /// sequence `verify_chain` walks, and `chain_hash` binds the record's full content plus every
    /// record before it. So two distinct activities cannot collide without breaking the chain
    /// itself — which is the property `from_record` lacked.
    pub fn from_record_position(index: usize, chain_hash: &Hash) -> Self {
        Self(format!(
            "vke:activity:{}:{}",
            index,
            &chain_hash.to_hex()[..16]
        ))
    }

    /// Create an ID for a concept entity (versioned).
    pub fn from_concept(id: &ConceptId, version: u32) -> Self {
        Self(format!("vke:concept:{}:v{}", id, version))
    }

    /// Create an ID for a relation entity.
    pub fn from_relation(id: &RelationId) -> Self {
        Self(format!("vke:relation:{}", id))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for ProvenanceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

// ---------------------------------------------------------------------------
// PROV-DM Entity
// ---------------------------------------------------------------------------

/// The type of a provenance entity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProvEntityType {
    /// A concept definition at a specific version.
    ConceptDefinition,
    /// A complete knowledge state (identified by state hash).
    KnowledgeState,
    /// An evidence reference from a conversation turn.
    Evidence,
    /// A relation between concepts.
    ConceptRelation,
}

/// A PROV Entity — a thing with fixed aspects at a point in time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProvEntity {
    pub id: ProvenanceId,
    pub entity_type: ProvEntityType,
    pub attributes: BTreeMap<String, String>,
    pub created_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// PROV-DM Activity
// ---------------------------------------------------------------------------

/// The type of a provenance activity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProvActivityType {
    /// An AGM evolution operation (assert, refine, revise, retract, relate, restructure).
    EvolutionOperation,
    /// A classification decision (embedding, NLI, LLM cascade).
    ClassificationDecision,
}

/// A PROV Activity — a process that transforms entities.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProvActivity {
    pub id: ProvenanceId,
    pub activity_type: ProvActivityType,
    pub started_at: DateTime<Utc>,
    pub ended_at: DateTime<Utc>,
    pub attributes: BTreeMap<String, String>,
}

// ---------------------------------------------------------------------------
// PROV-DM Agent
// ---------------------------------------------------------------------------

/// The type of a provenance agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProvAgentType {
    /// A human user.
    User,
    /// The VKE engine itself.
    System,
    /// An embedding similarity classifier.
    EmbeddingClassifier,
    /// An NLI entailment/contradiction classifier.
    NliClassifier,
    /// An LLM model (e.g., GPT-4o-mini).
    LlmModel,
}

/// A PROV Agent — who or what performed an activity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProvAgent {
    pub id: ProvenanceId,
    pub agent_type: ProvAgentType,
    pub name: String,
    pub attributes: BTreeMap<String, String>,
}

// ---------------------------------------------------------------------------
// PROV-DM Relations
// ---------------------------------------------------------------------------

/// The type of a provenance relation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProvRelationType {
    /// Entity was generated by Activity.
    WasGeneratedBy,
    /// Activity used Entity as input.
    Used,
    /// Entity was derived from Entity.
    WasDerivedFrom,
    /// Entity was attributed to Agent.
    WasAttributedTo,
    /// Activity was associated with Agent.
    WasAssociatedWith,
    /// Entity was invalidated (ended) by Activity — W3C PROV `wasInvalidatedBy`.
    ///
    /// Without this, a Retract produced an Activity node with no edge to the concept it retracted,
    /// so a retracted concept's PROV-JSON entity was byte-identical to a live one. A consumer
    /// reading only the PROV export — the documented interchange surface — could not tell that a
    /// rule had been retracted at all, which is the precise opposite of what this operator claims.
    WasInvalidatedBy,
}

/// A PROV Relation between provenance nodes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProvRelation {
    pub relation_type: ProvRelationType,
    pub subject: ProvenanceId,
    pub object: ProvenanceId,
    pub attributes: BTreeMap<String, String>,
}

// ---------------------------------------------------------------------------
// ProvenanceGraph
// ---------------------------------------------------------------------------

/// A W3C PROV-DM compatible provenance graph.
///
/// Built from evolution records via `from_records()`, then optionally enriched
/// with classification pipeline metadata from Python.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProvenanceGraph {
    pub entities: BTreeMap<ProvenanceId, ProvEntity>,
    pub activities: BTreeMap<ProvenanceId, ProvActivity>,
    pub agents: BTreeMap<ProvenanceId, ProvAgent>,
    pub relations: Vec<ProvRelation>,
}

impl ProvenanceGraph {
    /// Create an empty provenance graph.
    pub fn new() -> Self {
        Self {
            entities: BTreeMap::new(),
            activities: BTreeMap::new(),
            agents: BTreeMap::new(),
            relations: Vec::new(),
        }
    }

    pub fn add_entity(&mut self, entity: ProvEntity) {
        self.entities.insert(entity.id.clone(), entity);
    }

    pub fn add_activity(&mut self, activity: ProvActivity) {
        self.activities.insert(activity.id.clone(), activity);
    }

    pub fn add_agent(&mut self, agent: ProvAgent) {
        self.agents.insert(agent.id.clone(), agent);
    }

    pub fn add_relation(&mut self, relation: ProvRelation) {
        self.relations.push(relation);
    }

    // -----------------------------------------------------------------------
    // Construction from EvolutionRecords
    // -----------------------------------------------------------------------

    /// Build a provenance graph from a sequence of evolution records.
    ///
    /// For each record creates:
    /// - An Activity for the evolution operation
    /// - Entities for prior and resulting knowledge states (deduplicated)
    /// - Operation-specific entities (concepts, relations)
    /// - PROV relations: Used, WasGeneratedBy, WasDerivedFrom, WasAssociatedWith
    pub fn from_records(records: &[EvolutionRecord]) -> Self {
        let mut graph = Self::new();

        // Track concept versions for derivation chains
        let mut concept_versions: BTreeMap<ConceptId, u32> = BTreeMap::new();

        for (record_index, record) in records.iter().enumerate() {
            // 1. Activity — keyed on the record's ATTESTED position, not its random RecordId.
            let activity_id =
                ProvenanceId::from_record_position(record_index, &record.chain_hash);
            let op_type = match &record.operation {
                EvolutionOperation::Assert { .. } => "assert",
                EvolutionOperation::Retract { .. } => "retract",
                EvolutionOperation::Relate { .. } => "relate",
                EvolutionOperation::Revise { .. } => "revise",
                EvolutionOperation::Refine { .. } => "refine",
                EvolutionOperation::Restructure { .. } => "restructure",
                EvolutionOperation::Merge { .. } => "merge",
                EvolutionOperation::Reinforce { .. } => "reinforce",
                EvolutionOperation::Split { .. } => "split",
            };
            let mut activity_attrs = BTreeMap::new();
            activity_attrs.insert("operation_type".to_string(), op_type.to_string());

            graph.add_activity(ProvActivity {
                id: activity_id.clone(),
                activity_type: ProvActivityType::EvolutionOperation,
                started_at: record.timestamp,
                ended_at: record.timestamp,
                attributes: activity_attrs,
            });

            // 2. State entities (deduplicated)
            let prior_id = ProvenanceId::from_state_hash(&record.prior_state_hash);
            if !graph.entities.contains_key(&prior_id) {
                let mut attrs = BTreeMap::new();
                attrs.insert(
                    "state_hash".to_string(),
                    record.prior_state_hash.to_hex(),
                );
                graph.add_entity(ProvEntity {
                    id: prior_id.clone(),
                    entity_type: ProvEntityType::KnowledgeState,
                    attributes: attrs,
                    created_at: record.timestamp,
                });
            }

            let resulting_id =
                ProvenanceId::from_state_hash(&record.resulting_state_hash);
            if !graph.entities.contains_key(&resulting_id) {
                let mut attrs = BTreeMap::new();
                attrs.insert(
                    "state_hash".to_string(),
                    record.resulting_state_hash.to_hex(),
                );
                graph.add_entity(ProvEntity {
                    id: resulting_id.clone(),
                    entity_type: ProvEntityType::KnowledgeState,
                    attributes: attrs,
                    created_at: record.timestamp,
                });
            }

            // 3. Operation-specific entities
            match &record.operation {
                EvolutionOperation::Assert { concept } => {
                    let version = 1u32;
                    concept_versions.insert(concept.id.clone(), version);
                    let concept_entity_id =
                        ProvenanceId::from_concept(&concept.id, version);
                    let mut attrs = BTreeMap::new();
                    attrs.insert("term".to_string(), concept.term.clone());
                    attrs.insert("definition".to_string(), concept.definition.clone());
                    graph.add_entity(ProvEntity {
                        id: concept_entity_id.clone(),
                        entity_type: ProvEntityType::ConceptDefinition,
                        attributes: attrs,
                        created_at: record.timestamp,
                    });
                    // Concept was generated by this activity
                    graph.add_relation(ProvRelation {
                        relation_type: ProvRelationType::WasGeneratedBy,
                        subject: concept_entity_id,
                        object: activity_id.clone(),
                        attributes: BTreeMap::new(),
                    });
                }
                EvolutionOperation::Refine {
                    concept_id,
                    new_definition,
                    ..
                } => {
                    let old_version =
                        concept_versions.get(concept_id).copied().unwrap_or(1);
                    let new_version = old_version + 1;
                    concept_versions.insert(concept_id.clone(), new_version);

                    let old_entity_id =
                        ProvenanceId::from_concept(concept_id, old_version);
                    let new_entity_id =
                        ProvenanceId::from_concept(concept_id, new_version);

                    let mut attrs = BTreeMap::new();
                    attrs.insert("definition".to_string(), new_definition.clone());
                    attrs.insert("change_type".to_string(), "refine".to_string());
                    graph.add_entity(ProvEntity {
                        id: new_entity_id.clone(),
                        entity_type: ProvEntityType::ConceptDefinition,
                        attributes: attrs,
                        created_at: record.timestamp,
                    });

                    // New version was derived from old version
                    graph.add_relation(ProvRelation {
                        relation_type: ProvRelationType::WasDerivedFrom,
                        subject: new_entity_id.clone(),
                        object: old_entity_id,
                        attributes: BTreeMap::new(),
                    });
                    // New version was generated by this activity
                    graph.add_relation(ProvRelation {
                        relation_type: ProvRelationType::WasGeneratedBy,
                        subject: new_entity_id,
                        object: activity_id.clone(),
                        attributes: BTreeMap::new(),
                    });
                }
                EvolutionOperation::Revise {
                    concept_id,
                    new_definition,
                    conflict_set,
                    ..
                } => {
                    let old_version =
                        concept_versions.get(concept_id).copied().unwrap_or(1);
                    let new_version = old_version + 1;
                    concept_versions.insert(concept_id.clone(), new_version);

                    let old_entity_id =
                        ProvenanceId::from_concept(concept_id, old_version);
                    let new_entity_id =
                        ProvenanceId::from_concept(concept_id, new_version);

                    let mut attrs = BTreeMap::new();
                    attrs.insert("definition".to_string(), new_definition.clone());
                    attrs.insert("change_type".to_string(), "revise".to_string());
                    let conflict_strs: Vec<String> =
                        conflict_set.iter().map(|c| c.to_string()).collect();
                    attrs.insert("conflict_set".to_string(), conflict_strs.join(","));
                    graph.add_entity(ProvEntity {
                        id: new_entity_id.clone(),
                        entity_type: ProvEntityType::ConceptDefinition,
                        attributes: attrs,
                        created_at: record.timestamp,
                    });

                    graph.add_relation(ProvRelation {
                        relation_type: ProvRelationType::WasDerivedFrom,
                        subject: new_entity_id.clone(),
                        object: old_entity_id,
                        attributes: BTreeMap::new(),
                    });
                    graph.add_relation(ProvRelation {
                        relation_type: ProvRelationType::WasGeneratedBy,
                        subject: new_entity_id,
                        object: activity_id.clone(),
                        attributes: BTreeMap::new(),
                    });
                }
                EvolutionOperation::Relate { relation } => {
                    let rel_entity_id =
                        ProvenanceId::from_relation(&relation.id);
                    let mut attrs = BTreeMap::new();
                    attrs.insert(
                        "from_concept".to_string(),
                        relation.from_concept.to_string(),
                    );
                    attrs.insert(
                        "to_concept".to_string(),
                        relation.to_concept.to_string(),
                    );
                    attrs.insert(
                        "relation_type".to_string(),
                        format!("{:?}", relation.relation_type),
                    );
                    graph.add_entity(ProvEntity {
                        id: rel_entity_id.clone(),
                        entity_type: ProvEntityType::ConceptRelation,
                        attributes: attrs,
                        created_at: record.timestamp,
                    });
                    graph.add_relation(ProvRelation {
                        relation_type: ProvRelationType::WasGeneratedBy,
                        subject: rel_entity_id,
                        object: activity_id.clone(),
                        attributes: BTreeMap::new(),
                    });
                }
                EvolutionOperation::Retract { concept_id, .. } => {
                    // No NEW entity — but the retracted one must be marked invalidated, or the
                    // export cannot distinguish a retracted belief from a live one.
                    let version = concept_versions.get(concept_id).copied().unwrap_or(1);
                    graph.add_relation(ProvRelation {
                        relation_type: ProvRelationType::WasInvalidatedBy,
                        subject: ProvenanceId::from_concept(concept_id, version),
                        object: activity_id.clone(),
                        attributes: BTreeMap::new(),
                    });
                }
                EvolutionOperation::Restructure { .. } => {
                    // Structure-only: no concept or relation entity changes.
                }
                EvolutionOperation::Merge {
                    concept_ids,
                    merged_term,
                    merged_definition,
                    ..
                } => {
                    // Keyed by the merged concept's REAL id, so `lineage(id)` and
                    // `derived_from(id)` on a live concept find its own provenance.
                    //
                    // This used to be `vke:merged-concept-{record.id}`, which had no path from a
                    // concept to its ancestry at all — and worse, `record.id` is excluded from the
                    // chain hash, so the key was not attested by anything. Keying it correctly only
                    // became possible once Merge stopped minting random ids: the id is now a pure
                    // function of the record, so a reader can recompute it.
                    let merged_id = crate::operations::derive_merged_concept_id(
                        &record.prior_state_hash,
                        concept_ids,
                        merged_term,
                        merged_definition,
                    );
                    let merged_entity_id = ProvenanceId::from_concept(&merged_id, 1);
                    let mut attrs = BTreeMap::new();
                    attrs.insert("term".to_string(), merged_term.clone());
                    attrs.insert("definition".to_string(), merged_definition.clone());
                    attrs.insert("change_type".to_string(), "merge".to_string());
                    let source_strs: Vec<String> =
                        concept_ids.iter().map(|c| c.to_string()).collect();
                    attrs.insert("source_concepts".to_string(), source_strs.join(","));
                    graph.add_entity(ProvEntity {
                        id: merged_entity_id.clone(),
                        entity_type: ProvEntityType::ConceptDefinition,
                        attributes: attrs,
                        created_at: record.timestamp,
                    });
                    graph.add_relation(ProvRelation {
                        relation_type: ProvRelationType::WasGeneratedBy,
                        subject: merged_entity_id.clone(),
                        object: activity_id.clone(),
                        attributes: BTreeMap::new(),
                    });
                    // Derivation from each source concept
                    for cid in concept_ids {
                        let source_version =
                            concept_versions.get(cid).copied().unwrap_or(1);
                        let source_entity_id =
                            ProvenanceId::from_concept(cid, source_version);
                        graph.add_relation(ProvRelation {
                            relation_type: ProvRelationType::WasDerivedFrom,
                            subject: merged_entity_id.clone(),
                            object: source_entity_id,
                            attributes: BTreeMap::new(),
                        });
                    }
                }
                EvolutionOperation::Reinforce {
                    concept_id,
                    ..
                } => {
                    // Reinforce doesn't change definition, but records the confirmation
                    // Bump version to track the reinforcement event
                    let old_version =
                        concept_versions.get(concept_id).copied().unwrap_or(1);
                    let new_version = old_version + 1;
                    concept_versions.insert(concept_id.clone(), new_version);

                    let old_entity_id =
                        ProvenanceId::from_concept(concept_id, old_version);
                    let new_entity_id =
                        ProvenanceId::from_concept(concept_id, new_version);

                    let mut attrs = BTreeMap::new();
                    attrs.insert("change_type".to_string(), "reinforce".to_string());
                    graph.add_entity(ProvEntity {
                        id: new_entity_id.clone(),
                        entity_type: ProvEntityType::ConceptDefinition,
                        attributes: attrs,
                        created_at: record.timestamp,
                    });
                    graph.add_relation(ProvRelation {
                        relation_type: ProvRelationType::WasDerivedFrom,
                        subject: new_entity_id.clone(),
                        object: old_entity_id,
                        attributes: BTreeMap::new(),
                    });
                    graph.add_relation(ProvRelation {
                        relation_type: ProvRelationType::WasGeneratedBy,
                        subject: new_entity_id,
                        object: activity_id.clone(),
                        attributes: BTreeMap::new(),
                    });
                }
                EvolutionOperation::Split {
                    concept_id,
                    new_concepts,
                    ..
                } => {
                    // Each new concept derives from the original
                    let source_version =
                        concept_versions.get(concept_id).copied().unwrap_or(1);
                    let source_entity_id =
                        ProvenanceId::from_concept(concept_id, source_version);

                    for (i, (term, definition)) in new_concepts.iter().enumerate() {
                        // See the Merge arm: keyed by the child's real, derivable ConceptId
                        // rather than by the unattested record id.
                        let split_child_id = crate::operations::derive_split_concept_id(
                            &record.prior_state_hash,
                            concept_id,
                            i,
                            term,
                            definition,
                        );
                        let split_entity_id = ProvenanceId::from_concept(&split_child_id, 1);
                        let mut attrs = BTreeMap::new();
                        attrs.insert("term".to_string(), term.clone());
                        attrs.insert("definition".to_string(), definition.clone());
                        attrs.insert("change_type".to_string(), "split".to_string());
                        attrs.insert(
                            "source_concept".to_string(),
                            concept_id.to_string(),
                        );
                        graph.add_entity(ProvEntity {
                            id: split_entity_id.clone(),
                            entity_type: ProvEntityType::ConceptDefinition,
                            attributes: attrs,
                            created_at: record.timestamp,
                        });
                        graph.add_relation(ProvRelation {
                            relation_type: ProvRelationType::WasDerivedFrom,
                            subject: split_entity_id.clone(),
                            object: source_entity_id.clone(),
                            attributes: BTreeMap::new(),
                        });
                        graph.add_relation(ProvRelation {
                            relation_type: ProvRelationType::WasGeneratedBy,
                            subject: split_entity_id,
                            object: activity_id.clone(),
                            attributes: BTreeMap::new(),
                        });
                    }
                }
            }

            // 4. State-level relations
            // Activity used the prior state
            graph.add_relation(ProvRelation {
                relation_type: ProvRelationType::Used,
                subject: activity_id.clone(),
                object: prior_id.clone(),
                attributes: BTreeMap::new(),
            });
            // Resulting state was generated by the activity
            graph.add_relation(ProvRelation {
                relation_type: ProvRelationType::WasGeneratedBy,
                subject: resulting_id.clone(),
                object: activity_id.clone(),
                attributes: BTreeMap::new(),
            });
            // Resulting state was derived from prior state
            graph.add_relation(ProvRelation {
                relation_type: ProvRelationType::WasDerivedFrom,
                subject: resulting_id.clone(),
                object: prior_id,
                attributes: BTreeMap::new(),
            });

            // 5. Agent association (based on OperationSource)
            let agent_id = match record.source {
                OperationSource::UserExplicit | OperationSource::UserImplicit => {
                    ProvenanceId::new("agent", "user")
                }
                OperationSource::SystemEnrichment
                | OperationSource::SystemRestructure => {
                    ProvenanceId::new("agent", "vke-engine")
                }
            };
            // Ensure agent is registered
            if !graph.agents.contains_key(&agent_id) {
                let (agent_type, name) = match record.source {
                    OperationSource::UserExplicit
                    | OperationSource::UserImplicit => {
                        (ProvAgentType::User, "Human user")
                    }
                    OperationSource::SystemEnrichment
                    | OperationSource::SystemRestructure => {
                        (ProvAgentType::System, "VKE engine")
                    }
                };
                graph.add_agent(ProvAgent {
                    id: agent_id.clone(),
                    agent_type,
                    name: name.to_string(),
                    attributes: BTreeMap::new(),
                });
            }
            graph.add_relation(ProvRelation {
                relation_type: ProvRelationType::WasAssociatedWith,
                subject: activity_id,
                object: agent_id,
                attributes: BTreeMap::new(),
            });
        }

        graph
    }

    // -----------------------------------------------------------------------
    // Queries
    // -----------------------------------------------------------------------

    /// Backward provenance: what entities was this entity derived from?
    pub fn derived_from(&self, entity_id: &ProvenanceId) -> Vec<&ProvEntity> {
        self.relations
            .iter()
            .filter(|r| {
                r.relation_type == ProvRelationType::WasDerivedFrom
                    && r.subject == *entity_id
            })
            .filter_map(|r| self.entities.get(&r.object))
            .collect()
    }

    /// Forward provenance: what entities were derived from this entity?
    pub fn generated_from(&self, entity_id: &ProvenanceId) -> Vec<&ProvEntity> {
        self.relations
            .iter()
            .filter(|r| {
                r.relation_type == ProvRelationType::WasDerivedFrom
                    && r.object == *entity_id
            })
            .filter_map(|r| self.entities.get(&r.subject))
            .collect()
    }

    /// Get all activities that used a given entity.
    pub fn activities_using(&self, entity_id: &ProvenanceId) -> Vec<&ProvActivity> {
        self.relations
            .iter()
            .filter(|r| {
                r.relation_type == ProvRelationType::Used && r.object == *entity_id
            })
            .filter_map(|r| self.activities.get(&r.subject))
            .collect()
    }

    /// Get the agent(s) associated with an activity.
    pub fn agents_for_activity(
        &self,
        activity_id: &ProvenanceId,
    ) -> Vec<&ProvAgent> {
        self.relations
            .iter()
            .filter(|r| {
                r.relation_type == ProvRelationType::WasAssociatedWith
                    && r.subject == *activity_id
            })
            .filter_map(|r| self.agents.get(&r.object))
            .collect()
    }

    /// Recursive backward traversal: full lineage of an entity.
    ///
    /// Returns all entities reachable via WasDerivedFrom chains,
    /// ordered from most recent to oldest.
    pub fn lineage(&self, entity_id: &ProvenanceId) -> Vec<&ProvEntity> {
        let mut result = Vec::new();
        let mut visited = BTreeSet::new();
        let mut stack = vec![entity_id.clone()];

        while let Some(current) = stack.pop() {
            if !visited.insert(current.clone()) {
                continue;
            }
            for r in &self.relations {
                if r.relation_type == ProvRelationType::WasDerivedFrom
                    && r.subject == current
                {
                    if let Some(entity) = self.entities.get(&r.object) {
                        result.push(entity);
                        stack.push(r.object.clone());
                    }
                }
            }
        }

        result
    }

    /// Provenance coverage: fraction of entities that have at least one
    /// WasGeneratedBy or WasDerivedFrom relation as subject.
    pub fn coverage(&self) -> f64 {
        if self.entities.is_empty() {
            return 1.0;
        }
        let covered: BTreeSet<&ProvenanceId> = self
            .relations
            .iter()
            .filter(|r| {
                r.relation_type == ProvRelationType::WasGeneratedBy
                    || r.relation_type == ProvRelationType::WasDerivedFrom
            })
            .map(|r| &r.subject)
            .filter(|id| self.entities.contains_key(id))
            .collect();
        covered.len() as f64 / self.entities.len() as f64
    }

    // -----------------------------------------------------------------------
    // Counts
    // -----------------------------------------------------------------------

    pub fn entity_count(&self) -> usize {
        self.entities.len()
    }

    pub fn activity_count(&self) -> usize {
        self.activities.len()
    }

    pub fn agent_count(&self) -> usize {
        self.agents.len()
    }

    pub fn relation_count(&self) -> usize {
        self.relations.len()
    }

    // -----------------------------------------------------------------------
    // PROV-JSON serialization
    // -----------------------------------------------------------------------

    /// Export as W3C PROV-JSON.
    pub fn to_prov_json(&self) -> Value {
        let mut entities = json!({});
        for (id, entity) in &self.entities {
            let mut attrs = json!({});
            attrs["prov:type"] = json!(format!("vke:{:?}", entity.entity_type));
            attrs["prov:generatedAtTime"] =
                json!(entity.created_at.to_rfc3339());
            for (k, v) in &entity.attributes {
                attrs[format!("vke:{}", k)] = json!(v);
            }
            entities[id.as_str()] = attrs;
        }

        let mut activities = json!({});
        for (id, activity) in &self.activities {
            let mut attrs = json!({});
            attrs["prov:type"] =
                json!(format!("vke:{:?}", activity.activity_type));
            attrs["prov:startedAtTime"] =
                json!(activity.started_at.to_rfc3339());
            attrs["prov:endedAtTime"] =
                json!(activity.ended_at.to_rfc3339());
            for (k, v) in &activity.attributes {
                attrs[format!("vke:{}", k)] = json!(v);
            }
            activities[id.as_str()] = attrs;
        }

        let mut agents = json!({});
        for (id, agent) in &self.agents {
            let mut attrs = json!({});
            attrs["prov:type"] = match agent.agent_type {
                ProvAgentType::User => json!("prov:Person"),
                _ => json!("prov:SoftwareAgent"),
            };
            attrs["prov:label"] = json!(&agent.name);
            attrs["vke:agentType"] =
                json!(format!("{:?}", agent.agent_type));
            for (k, v) in &agent.attributes {
                attrs[format!("vke:{}", k)] = json!(v);
            }
            agents[id.as_str()] = attrs;
        }

        // Group relations by type
        let mut was_generated_by = json!({});
        let mut used = json!({});
        let mut was_derived_from = json!({});
        let mut was_attributed_to = json!({});
        let mut was_associated_with = json!({});
        let mut was_invalidated_by = json!({});

        for (i, rel) in self.relations.iter().enumerate() {
            let rel_id = format!("_:r{}", i);
            let mut attrs: Value = rel
                .attributes
                .iter()
                .map(|(k, v)| (k.clone(), json!(v)))
                .collect();
            if attrs.is_null() {
                attrs = json!({});
            }

            match rel.relation_type {
                ProvRelationType::WasGeneratedBy => {
                    attrs["prov:entity"] = json!(rel.subject.as_str());
                    attrs["prov:activity"] = json!(rel.object.as_str());
                    was_generated_by[&rel_id] = attrs;
                }
                ProvRelationType::Used => {
                    attrs["prov:activity"] = json!(rel.subject.as_str());
                    attrs["prov:entity"] = json!(rel.object.as_str());
                    used[&rel_id] = attrs;
                }
                ProvRelationType::WasDerivedFrom => {
                    attrs["prov:generatedEntity"] =
                        json!(rel.subject.as_str());
                    attrs["prov:usedEntity"] = json!(rel.object.as_str());
                    was_derived_from[&rel_id] = attrs;
                }
                ProvRelationType::WasAttributedTo => {
                    attrs["prov:entity"] = json!(rel.subject.as_str());
                    attrs["prov:agent"] = json!(rel.object.as_str());
                    was_attributed_to[&rel_id] = attrs;
                }
                ProvRelationType::WasAssociatedWith => {
                    attrs["prov:activity"] = json!(rel.subject.as_str());
                    attrs["prov:agent"] = json!(rel.object.as_str());
                    was_associated_with[&rel_id] = attrs;
                }
                ProvRelationType::WasInvalidatedBy => {
                    attrs["prov:entity"] = json!(rel.subject.as_str());
                    attrs["prov:activity"] = json!(rel.object.as_str());
                    was_invalidated_by[&rel_id] = attrs;
                }
            }
        }

        json!({
            "prefix": {
                "vke": "https://cruxia.dev/vke/",
                "prov": "http://www.w3.org/ns/prov#",
                "xsd": "http://www.w3.org/2001/XMLSchema#"
            },
            "entity": entities,
            "activity": activities,
            "agent": agents,
            "wasGeneratedBy": was_generated_by,
            "used": used,
            "wasDerivedFrom": was_derived_from,
            "wasAttributedTo": was_attributed_to,
            "wasAssociatedWith": was_associated_with,
            "wasInvalidatedBy": was_invalidated_by,
        })
    }

    /// Import from PROV-JSON.
    pub fn from_prov_json(json: &Value) -> Result<Self, EngineError> {
        let s = serde_json::to_string(json)
            .map_err(|e| EngineError::ProvenanceError(e.to_string()))?;
        // For roundtrip we use the native serde format, not PROV-JSON parsing.
        // Full PROV-JSON import from external sources is deferred.
        serde_json::from_str(&s)
            .map_err(|e| EngineError::ProvenanceError(e.to_string()))
    }
}

impl Default for ProvenanceGraph {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operations::ApplyContext;

    fn make_context() -> ApplyContext {
        ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: Hash::zero(),
            timestamp: None,
        }
    }

    fn make_context_with_chain(chain: Hash) -> ApplyContext {
        ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: chain,
            timestamp: None,
        }
    }

    // -- Type construction tests --

    #[test]
    fn provenance_id_display() {
        let id = ProvenanceId::new("state", "abc123");
        assert_eq!(id.to_string(), "vke:state:abc123");
    }

    #[test]
    fn provenance_id_from_record() {
        let rid = RecordId::new();
        let pid = ProvenanceId::from_record(&rid);
        assert!(pid.as_str().starts_with("vke:activity:"));
    }

    #[test]
    fn provenance_id_from_concept_versioned() {
        let cid = ConceptId::new();
        let pid = ProvenanceId::from_concept(&cid, 3);
        assert!(pid.as_str().contains(":v3"));
    }

    #[test]
    fn entity_construction() {
        let entity = ProvEntity {
            id: ProvenanceId::new("state", "test"),
            entity_type: ProvEntityType::KnowledgeState,
            attributes: BTreeMap::new(),
            created_at: Utc::now(),
        };
        assert_eq!(entity.entity_type, ProvEntityType::KnowledgeState);
    }

    #[test]
    fn type_serde_roundtrip() {
        let agent = ProvAgent {
            id: ProvenanceId::new("agent", "user"),
            agent_type: ProvAgentType::User,
            name: "Test user".to_string(),
            attributes: BTreeMap::new(),
        };
        let json = serde_json::to_string(&agent).unwrap();
        let restored: ProvAgent = serde_json::from_str(&json).unwrap();
        assert_eq!(agent, restored);
    }

    // -- from_records tests --

    #[test]
    fn from_records_empty() {
        let graph = ProvenanceGraph::from_records(&[]);
        assert_eq!(graph.entity_count(), 0);
        assert_eq!(graph.activity_count(), 0);
        assert_eq!(graph.agent_count(), 0);
        assert_eq!(graph.relation_count(), 0);
    }

    #[test]
    fn from_records_single_assert() {
        let ks = KnowledgeState::new();
        let concept = Concept::new("democracy", "government by the people");
        let op = EvolutionOperation::Assert { concept };
        let ctx = make_context();
        let (_, record) = ks.apply(&op, &ctx).unwrap();

        let graph = ProvenanceGraph::from_records(&[record]);

        // 2 state entities + 1 concept entity = 3
        assert_eq!(graph.entity_count(), 3);
        // 1 activity
        assert_eq!(graph.activity_count(), 1);
        // 1 agent (user)
        assert_eq!(graph.agent_count(), 1);
        // Used + WasGeneratedBy(state) + WasDerivedFrom(state) + WasAssociatedWith
        // + WasGeneratedBy(concept) = 5
        assert_eq!(graph.relation_count(), 5);
    }

    #[test]
    fn from_records_assert_refine_creates_derivation() {
        let ks = KnowledgeState::new();
        let concept = Concept::new("liberty", "freedom");
        let op = EvolutionOperation::Assert { concept };
        let ctx = make_context();
        let (ks2, r1) = ks.apply(&op, &ctx).unwrap();

        let concept_id = ks2.concepts.values().next().unwrap().id.clone();
        let op2 = EvolutionOperation::Refine {
            concept_id: concept_id.clone(),
            new_definition: "freedom from oppression".to_string(),
            evidence: vec![],
        };
        let ctx2 = make_context_with_chain(r1.chain_hash.clone());
        let (_, r2) = ks2.apply(&op2, &ctx2).unwrap();

        let graph = ProvenanceGraph::from_records(&[r1, r2]);

        // Check concept derivation: v2 was derived from v1
        let v2_id = ProvenanceId::from_concept(&concept_id, 2);
        let parents = graph.derived_from(&v2_id);
        assert_eq!(parents.len(), 1);
        assert_eq!(
            parents[0].entity_type,
            ProvEntityType::ConceptDefinition
        );
    }

    #[test]
    fn from_records_assert_revise_creates_derivation() {
        let ks = KnowledgeState::new();
        let concept = Concept::new("justice", "fairness");
        let op = EvolutionOperation::Assert {
            concept: concept.clone(),
        };
        let ctx = make_context();
        let (ks2, r1) = ks.apply(&op, &ctx).unwrap();

        let cid = ks2.concepts.values().next().unwrap().id.clone();
        let op2 = EvolutionOperation::Revise {
            concept_id: cid.clone(),
            new_definition: "equitable treatment under law".to_string(),
            conflict_set: vec![cid.clone()],
            evidence: vec![],
        };
        let ctx2 = make_context_with_chain(r1.chain_hash.clone());
        let (_, r2) = ks2.apply(&op2, &ctx2).unwrap();

        let graph = ProvenanceGraph::from_records(&[r1, r2]);

        let v2_id = ProvenanceId::from_concept(&cid, 2);
        assert!(graph.entities.contains_key(&v2_id));
        let v2_entity = graph.entities.get(&v2_id).unwrap();
        assert_eq!(
            v2_entity.attributes.get("change_type").unwrap(),
            "revise"
        );
    }

    #[test]
    fn from_records_assert_retract() {
        let ks = KnowledgeState::new();
        let concept = Concept::new("temp", "temporary concept");
        let op = EvolutionOperation::Assert { concept };
        let ctx = make_context();
        let (ks2, r1) = ks.apply(&op, &ctx).unwrap();

        let cid = ks2.concepts.values().next().unwrap().id.clone();
        let op2 = EvolutionOperation::Retract {
            concept_id: cid,
            reason: RetractionReason::UserExplicit,
        };
        let ctx2 = make_context_with_chain(r1.chain_hash.clone());
        let (_, r2) = ks2.apply(&op2, &ctx2).unwrap();

        let graph = ProvenanceGraph::from_records(&[r1, r2]);

        // Retract doesn't create new concept entity
        assert_eq!(graph.activity_count(), 2);
        // 3 state entities (empty, after-assert, after-retract) + 1 concept = 4
        // But after-retract hash could differ from empty hash
        assert!(graph.entity_count() >= 3);
    }

    #[test]
    fn from_records_relate_creates_relation_entity() {
        let ks = KnowledgeState::new();
        let c1 = Concept::new("cause", "origin of an effect");
        let c2 = Concept::new("effect", "result of a cause");
        let ctx = make_context();
        let (ks2, r1) = ks
            .apply(&EvolutionOperation::Assert { concept: c1 }, &ctx)
            .unwrap();
        let ctx2 = make_context_with_chain(r1.chain_hash.clone());
        let (ks3, r2) = ks2
            .apply(&EvolutionOperation::Assert { concept: c2 }, &ctx2)
            .unwrap();

        let from_id = ks3
            .concepts
            .values()
            .find(|c| c.term == "cause")
            .unwrap()
            .id
            .clone();
        let to_id = ks3
            .concepts
            .values()
            .find(|c| c.term == "effect")
            .unwrap()
            .id
            .clone();
        let relation = Relation {
            id: RelationId::new(),
            from_concept: from_id,
            to_concept: to_id,
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        let ctx3 = make_context_with_chain(r2.chain_hash.clone());
        let (_, r3) = ks3
            .apply(&EvolutionOperation::Relate { relation }, &ctx3)
            .unwrap();

        let graph = ProvenanceGraph::from_records(&[r1, r2, r3]);

        // Should have a ConceptRelation entity
        let rel_entities: Vec<_> = graph
            .entities
            .values()
            .filter(|e| e.entity_type == ProvEntityType::ConceptRelation)
            .collect();
        assert_eq!(rel_entities.len(), 1);
    }

    #[test]
    fn from_records_agent_auto_registration() {
        let ks = KnowledgeState::new();
        let concept = Concept::new("test", "testing");
        let ctx = make_context();
        let (_, record) = ks
            .apply(
                &EvolutionOperation::Assert { concept },
                &ctx,
            )
            .unwrap();

        let graph = ProvenanceGraph::from_records(&[record]);

        let user_agent_id = ProvenanceId::new("agent", "user");
        assert!(graph.agents.contains_key(&user_agent_id));
        assert_eq!(
            graph.agents.get(&user_agent_id).unwrap().agent_type,
            ProvAgentType::User
        );
    }

    #[test]
    fn from_records_state_deduplication() {
        // Two operations share the same prior_state_hash (first record's
        // resulting_state_hash is second record's prior_state_hash).
        let ks = KnowledgeState::new();
        let c1 = Concept::new("a", "definition a");
        let c2 = Concept::new("b", "definition b");
        let ctx = make_context();
        let (ks2, r1) = ks
            .apply(&EvolutionOperation::Assert { concept: c1 }, &ctx)
            .unwrap();
        let ctx2 = make_context_with_chain(r1.chain_hash.clone());
        let (_, r2) = ks2
            .apply(&EvolutionOperation::Assert { concept: c2 }, &ctx2)
            .unwrap();

        let graph = ProvenanceGraph::from_records(&[r1, r2]);

        // 3 unique state entities (empty, after-a, after-a+b), not 4
        let state_entities: Vec<_> = graph
            .entities
            .values()
            .filter(|e| e.entity_type == ProvEntityType::KnowledgeState)
            .collect();
        assert_eq!(state_entities.len(), 3);
    }

    #[test]
    fn from_records_five_op_chain() {
        let ks = KnowledgeState::new();
        let ctx = make_context();
        let c1 = Concept::new("a", "def a");
        let (ks2, r1) = ks
            .apply(&EvolutionOperation::Assert { concept: c1 }, &ctx)
            .unwrap();
        let ctx2 = make_context_with_chain(r1.chain_hash.clone());
        let c2 = Concept::new("b", "def b");
        let (ks3, r2) = ks2
            .apply(&EvolutionOperation::Assert { concept: c2 }, &ctx2)
            .unwrap();

        let from_id = ks3
            .concepts
            .values()
            .find(|c| c.term == "a")
            .unwrap()
            .id
            .clone();
        let to_id = ks3
            .concepts
            .values()
            .find(|c| c.term == "b")
            .unwrap()
            .id
            .clone();
        let relation = Relation {
            id: RelationId::new(),
            from_concept: from_id.clone(),
            to_concept: to_id,
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        let ctx3 = make_context_with_chain(r2.chain_hash.clone());
        let (ks4, r3) = ks3
            .apply(&EvolutionOperation::Relate { relation }, &ctx3)
            .unwrap();

        let ctx4 = make_context_with_chain(r3.chain_hash.clone());
        let (ks5, r4) = ks4
            .apply(
                &EvolutionOperation::Refine {
                    concept_id: from_id.clone(),
                    new_definition: "updated def a".to_string(),
                    evidence: vec![],
                },
                &ctx4,
            )
            .unwrap();

        let ctx5 = make_context_with_chain(r4.chain_hash.clone());
        let (_, r5) = ks5
            .apply(
                &EvolutionOperation::Retract {
                    concept_id: from_id,
                    reason: RetractionReason::UserExplicit,
                },
                &ctx5,
            )
            .unwrap();

        let graph =
            ProvenanceGraph::from_records(&[r1, r2, r3, r4, r5]);

        assert_eq!(graph.activity_count(), 5);
        assert_eq!(graph.agent_count(), 1); // all UserExplicit
    }

    #[test]
    fn from_records_all_records_map_to_activity() {
        let ks = KnowledgeState::new();
        let ctx = make_context();
        let c1 = Concept::new("x", "def x");
        let (_, r1) = ks
            .apply(&EvolutionOperation::Assert { concept: c1 }, &ctx)
            .unwrap();

        let graph = ProvenanceGraph::from_records(&[r1.clone()]);

        let activity_id = ProvenanceId::from_record_position(0, &r1.chain_hash);
        assert!(graph.activities.contains_key(&activity_id));
        // The activity must NOT be keyed on record.id: that field is a fresh random UUID which
        // EvolutionRecordForHashing excludes from the chain hash, so it is attested by nothing.
        assert!(
            !graph.activities.contains_key(&ProvenanceId::from_record(&r1.id)),
            "activity is keyed on an unattested RecordId"
        );
    }

    /// Two records carrying the SAME RecordId must still be two distinct PROV activities.
    ///
    /// Duplicating a record id used to collapse them into one node — silently shrinking the audit
    /// trail — while verify_chain, reconstruct_state and the exchange round-trip all still passed,
    /// because none of them look at record.id either.
    #[test]
    fn duplicate_record_ids_do_not_collapse_the_audit_trail() {
        let ks = KnowledgeState::new();
        let ctx = make_context();
        let (ks2, mut r1) = ks
            .apply(
                &EvolutionOperation::Assert { concept: Concept::new("a", "def a") },
                &ctx,
            )
            .unwrap();
        let ctx2 = ApplyContext {
            previous_chain_hash: r1.chain_hash.clone(),
            ..make_context()
        };
        let (_, mut r2) = ks2
            .apply(
                &EvolutionOperation::Assert { concept: Concept::new("b", "def b") },
                &ctx2,
            )
            .unwrap();

        // Force the collision an attacker (or a buggy producer) would create.
        let shared = RecordId::new();
        r1.id = shared.clone();
        r2.id = shared;

        let graph = ProvenanceGraph::from_records(&[r1.clone(), r2.clone()]);
        assert_eq!(
            graph.activities.len(),
            2,
            "two operations collapsed into one activity"
        );
        assert_ne!(r1.chain_hash, r2.chain_hash, "the chain hashes differ, so the keys must too");
    }

    // -- Query tests --

    #[test]
    fn query_derived_from() {
        let ks = KnowledgeState::new();
        let concept = Concept::new("test", "original");
        let ctx = make_context();
        let (ks2, r1) = ks
            .apply(&EvolutionOperation::Assert { concept }, &ctx)
            .unwrap();

        let cid = ks2.concepts.values().next().unwrap().id.clone();
        let ctx2 = make_context_with_chain(r1.chain_hash.clone());
        let (_, r2) = ks2
            .apply(
                &EvolutionOperation::Refine {
                    concept_id: cid.clone(),
                    new_definition: "updated".to_string(),
                    evidence: vec![],
                },
                &ctx2,
            )
            .unwrap();

        let graph = ProvenanceGraph::from_records(&[r1, r2]);

        let v2_id = ProvenanceId::from_concept(&cid, 2);
        let parents = graph.derived_from(&v2_id);
        assert_eq!(parents.len(), 1);
    }

    #[test]
    fn query_generated_from() {
        let ks = KnowledgeState::new();
        let concept = Concept::new("test", "original");
        let ctx = make_context();
        let (ks2, r1) = ks
            .apply(&EvolutionOperation::Assert { concept }, &ctx)
            .unwrap();

        let cid = ks2.concepts.values().next().unwrap().id.clone();
        let ctx2 = make_context_with_chain(r1.chain_hash.clone());
        let (_, r2) = ks2
            .apply(
                &EvolutionOperation::Refine {
                    concept_id: cid.clone(),
                    new_definition: "updated".to_string(),
                    evidence: vec![],
                },
                &ctx2,
            )
            .unwrap();

        let graph = ProvenanceGraph::from_records(&[r1, r2]);

        let v1_id = ProvenanceId::from_concept(&cid, 1);
        let children = graph.generated_from(&v1_id);
        assert_eq!(children.len(), 1);
    }

    #[test]
    fn query_activities_using_state() {
        let ks = KnowledgeState::new();
        let concept = Concept::new("test", "testing");
        let ctx = make_context();
        let (_, record) = ks
            .apply(&EvolutionOperation::Assert { concept }, &ctx)
            .unwrap();

        let graph = ProvenanceGraph::from_records(&[record.clone()]);

        let prior_id =
            ProvenanceId::from_state_hash(&record.prior_state_hash);
        let activities = graph.activities_using(&prior_id);
        assert_eq!(activities.len(), 1);
    }

    #[test]
    fn query_agents_for_activity() {
        let ks = KnowledgeState::new();
        let concept = Concept::new("test", "testing");
        let ctx = make_context();
        let (_, record) = ks
            .apply(&EvolutionOperation::Assert { concept }, &ctx)
            .unwrap();

        let graph = ProvenanceGraph::from_records(&[record.clone()]);

        let activity_id = ProvenanceId::from_record_position(0, &record.chain_hash);
        let agents = graph.agents_for_activity(&activity_id);
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].agent_type, ProvAgentType::User);
    }

    #[test]
    fn query_lineage_recursive() {
        let ks = KnowledgeState::new();
        let concept = Concept::new("evolving", "v1");
        let ctx = make_context();
        let (ks2, r1) = ks
            .apply(&EvolutionOperation::Assert { concept }, &ctx)
            .unwrap();

        let cid = ks2.concepts.values().next().unwrap().id.clone();
        let ctx2 = make_context_with_chain(r1.chain_hash.clone());
        let (ks3, r2) = ks2
            .apply(
                &EvolutionOperation::Refine {
                    concept_id: cid.clone(),
                    new_definition: "v2".to_string(),
                    evidence: vec![],
                },
                &ctx2,
            )
            .unwrap();
        let ctx3 = make_context_with_chain(r2.chain_hash.clone());
        let (_, r3) = ks3
            .apply(
                &EvolutionOperation::Refine {
                    concept_id: cid.clone(),
                    new_definition: "v3".to_string(),
                    evidence: vec![],
                },
                &ctx3,
            )
            .unwrap();

        let graph = ProvenanceGraph::from_records(&[r1, r2, r3]);

        let v3_id = ProvenanceId::from_concept(&cid, 3);
        let lineage = graph.lineage(&v3_id);
        // v3 derived from v2, v2 derived from v1 → lineage = [v2, v1]
        assert_eq!(lineage.len(), 2);
    }

    #[test]
    fn coverage_from_records_is_high() {
        let ks = KnowledgeState::new();
        let concept = Concept::new("test", "testing");
        let ctx = make_context();
        let (_, record) = ks
            .apply(&EvolutionOperation::Assert { concept }, &ctx)
            .unwrap();

        let graph = ProvenanceGraph::from_records(&[record]);

        // All entities should have provenance (generated_by or derived_from)
        // except the initial state which was only "used" not "generated"
        let cov = graph.coverage();
        assert!(cov > 0.5, "coverage should be high, got {}", cov);
    }

    #[test]
    fn coverage_empty_is_one() {
        let graph = ProvenanceGraph::new();
        assert_eq!(graph.coverage(), 1.0);
    }

    // -- PROV-JSON tests --

    #[test]
    fn prov_json_has_required_keys() {
        let ks = KnowledgeState::new();
        let concept = Concept::new("test", "testing");
        let ctx = make_context();
        let (_, record) = ks
            .apply(&EvolutionOperation::Assert { concept }, &ctx)
            .unwrap();

        let graph = ProvenanceGraph::from_records(&[record]);
        let prov_json = graph.to_prov_json();

        assert!(prov_json.get("prefix").is_some());
        assert!(prov_json.get("entity").is_some());
        assert!(prov_json.get("activity").is_some());
        assert!(prov_json.get("agent").is_some());
        assert!(prov_json.get("wasGeneratedBy").is_some());
        assert!(prov_json.get("used").is_some());
        assert!(prov_json.get("wasDerivedFrom").is_some());
        assert!(prov_json.get("wasAssociatedWith").is_some());
    }

    #[test]
    fn prov_json_entity_count_matches() {
        let ks = KnowledgeState::new();
        let concept = Concept::new("test", "testing");
        let ctx = make_context();
        let (_, record) = ks
            .apply(&EvolutionOperation::Assert { concept }, &ctx)
            .unwrap();

        let graph = ProvenanceGraph::from_records(&[record]);
        let prov_json = graph.to_prov_json();

        let entities = prov_json["entity"].as_object().unwrap();
        assert_eq!(entities.len(), graph.entity_count());
    }

    #[test]
    fn prov_json_prefix_has_vke() {
        let graph = ProvenanceGraph::new();
        let prov_json = graph.to_prov_json();
        let prefix = prov_json["prefix"].as_object().unwrap();
        assert!(prefix.contains_key("vke"));
        assert!(prefix.contains_key("prov"));
    }

    #[test]
    fn prov_json_activities_have_timestamps() {
        let ks = KnowledgeState::new();
        let concept = Concept::new("test", "testing");
        let ctx = make_context();
        let (_, record) = ks
            .apply(&EvolutionOperation::Assert { concept }, &ctx)
            .unwrap();

        let graph = ProvenanceGraph::from_records(&[record]);
        let prov_json = graph.to_prov_json();

        let activities = prov_json["activity"].as_object().unwrap();
        for (_, activity) in activities {
            assert!(activity.get("prov:startedAtTime").is_some());
            assert!(activity.get("prov:endedAtTime").is_some());
        }
    }

    #[test]
    fn prov_json_agents_have_types() {
        let ks = KnowledgeState::new();
        let concept = Concept::new("test", "testing");
        let ctx = make_context();
        let (_, record) = ks
            .apply(&EvolutionOperation::Assert { concept }, &ctx)
            .unwrap();

        let graph = ProvenanceGraph::from_records(&[record]);
        let prov_json = graph.to_prov_json();

        let agents = prov_json["agent"].as_object().unwrap();
        for (_, agent) in agents {
            assert!(agent.get("prov:type").is_some());
            assert!(agent.get("prov:label").is_some());
        }
    }

    #[test]
    fn prov_json_is_valid_json() {
        let ks = KnowledgeState::new();
        let c1 = Concept::new("a", "def a");
        let ctx = make_context();
        let (ks2, r1) = ks
            .apply(&EvolutionOperation::Assert { concept: c1 }, &ctx)
            .unwrap();

        let cid = ks2.concepts.values().next().unwrap().id.clone();
        let ctx2 = make_context_with_chain(r1.chain_hash.clone());
        let (_, r2) = ks2
            .apply(
                &EvolutionOperation::Refine {
                    concept_id: cid,
                    new_definition: "updated def a".to_string(),
                    evidence: vec![],
                },
                &ctx2,
            )
            .unwrap();

        let graph = ProvenanceGraph::from_records(&[r1, r2]);
        let prov_json = graph.to_prov_json();

        // Verify it's valid JSON by serializing to string and back
        let json_str = serde_json::to_string_pretty(&prov_json).unwrap();
        let _: Value = serde_json::from_str(&json_str).unwrap();
    }

    #[test]
    fn native_serde_roundtrip() {
        let ks = KnowledgeState::new();
        let concept = Concept::new("test", "testing");
        let ctx = make_context();
        let (_, record) = ks
            .apply(&EvolutionOperation::Assert { concept }, &ctx)
            .unwrap();

        let graph = ProvenanceGraph::from_records(&[record]);

        // Native serde roundtrip (not PROV-JSON, which is a different format)
        let json_str = serde_json::to_string(&graph).unwrap();
        let restored: ProvenanceGraph =
            serde_json::from_str(&json_str).unwrap();
        assert_eq!(graph, restored);
    }

    /// A Merge- or Split-produced concept must have provenance reachable by its REAL id.
    ///
    /// These entities were keyed `vke:merged-concept-{record.id}`, so there was no path from a live
    /// concept to its own ancestry: `lineage(id)` and `derived_from(id)` both returned empty. Worse,
    /// `record.id` is excluded from the chain hash, so the key was not attested by anything. Keying
    /// it correctly only became possible once Merge and Split stopped minting random ids.
    #[test]
    fn merged_and_split_concepts_have_reachable_lineage() {
        let ctx = |prev: Hash| crate::operations::ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: prev,
            timestamp: Some(
                chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                    .unwrap()
                    .with_timezone(&chrono::Utc),
            ),
        };
        let mut state = KnowledgeState::new();
        let mut records = Vec::new();
        let mut prev = Hash::zero();
        let mut step = |state: &mut KnowledgeState,
                        records: &mut Vec<EvolutionRecord>,
                        prev: &mut Hash,
                        op: EvolutionOperation| {
            let (next, rec) = state.apply(&op, &ctx(prev.clone())).unwrap();
            *prev = rec.chain_hash.clone();
            records.push(rec);
            *state = next;
        };

        let (a, b) = (Concept::new("alpha", "da"), Concept::new("beta", "db"));
        let (ai, bi) = (a.id.clone(), b.id.clone());
        for c in [a, b] {
            step(&mut state, &mut records, &mut prev, EvolutionOperation::Assert { concept: c });
        }
        step(
            &mut state,
            &mut records,
            &mut prev,
            EvolutionOperation::Merge {
                concept_ids: vec![ai.clone(), bi.clone()],
                merged_term: "alphabeta".into(),
                merged_definition: "m".into(),
                evidence: vec![],
            },
        );
        let merged_id = state
            .concepts
            .values()
            .find(|c| c.term == "alphabeta")
            .unwrap()
            .id
            .clone();
        step(
            &mut state,
            &mut records,
            &mut prev,
            EvolutionOperation::Split {
                concept_id: merged_id.clone(),
                new_concepts: vec![("x".into(), "dx".into()), ("y".into(), "dy".into())],
                evidence: vec![],
            },
        );

        let graph = ProvenanceGraph::from_records(&records);

        // The merged concept knows what it came from.
        let merged_entity = ProvenanceId::from_concept(&merged_id, 1);
        assert!(
            graph.entities.contains_key(&merged_entity),
            "merged concept has no entity under its own id"
        );
        assert!(
            !graph.derived_from(&merged_entity).is_empty(),
            "derived_from on a merged concept is empty — its ancestry is unreachable"
        );

        // ...and so does each split child.
        for term in ["x", "y"] {
            let child = state.concepts.values().find(|c| c.term == term).unwrap();
            let entity = ProvenanceId::from_concept(&child.id, 1);
            assert!(
                graph.entities.contains_key(&entity),
                "split child {term} has no entity under its own id"
            );
            assert!(
                !graph.derived_from(&entity).is_empty(),
                "derived_from on split child {term} is empty"
            );
        }
    }

    /// A retracted concept must be visibly retracted in the PROV export.
    ///
    /// The Retract arm emitted an Activity with no edge to the concept, so a retracted concept's
    /// PROV-JSON entity was byte-identical to a live one — a consumer reading only the documented
    /// interchange surface could not tell a rule had been retracted, which is the opposite of what
    /// this operator claims.
    #[test]
    fn retract_marks_the_concept_invalidated_in_prov() {
        let ctx = |prev: Hash| crate::operations::ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: prev,
            timestamp: Some(
                chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                    .unwrap()
                    .with_timezone(&chrono::Utc),
            ),
        };
        let mut state = KnowledgeState::new();
        let c = Concept::new("rule_a", "the rule");
        let cid = c.id.clone();
        let (next, r1) = state
            .apply(&EvolutionOperation::Assert { concept: c }, &ctx(Hash::zero()))
            .unwrap();
        state = next;
        let (_, r2) = state
            .apply(
                &EvolutionOperation::Retract {
                    concept_id: cid.clone(),
                    reason: RetractionReason::UserExplicit,
                },
                &ctx(r1.chain_hash.clone()),
            )
            .unwrap();
        let records = vec![r1, r2];

        let graph = ProvenanceGraph::from_records(&records);
        let entity = ProvenanceId::from_concept(&cid, 1);
        let invalidations: Vec<_> = graph
            .relations
            .iter()
            .filter(|r| {
                r.relation_type == ProvRelationType::WasInvalidatedBy && r.subject == entity
            })
            .collect();
        assert_eq!(
            invalidations.len(),
            1,
            "a retracted concept must carry exactly one wasInvalidatedBy edge"
        );

        // ...and it must survive the documented export, not just live in memory.
        let json = graph.to_prov_json();
        let inv = json.get("wasInvalidatedBy").expect("export lacks wasInvalidatedBy");
        assert!(
            inv.as_object().map(|o| !o.is_empty()).unwrap_or(false),
            "wasInvalidatedBy is empty in the PROV-JSON export"
        );
        assert!(
            serde_json::to_string(inv).unwrap().contains(entity.as_str()),
            "the export does not name the retracted entity"
        );
    }
}
