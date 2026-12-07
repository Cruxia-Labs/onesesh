//! Exchange format: hex-hash JSON serialization for external consumers (EventStoreDB, REST APIs).
//!
//! The internal Rust types serialize Hash as `[u8; 32]` byte arrays via serde.
//! This module provides an alternative JSON format where all hashes are 64-char hex strings,
//! making the output human-readable and suitable for EventStoreDB events.
//!
//! **Important:** This module does NOT change the internal serde format. Chain hash computation
//! (`recompute_chain_hash`) still uses the byte-array format via `serde_json::to_vec`.

use serde_json::{json, Value};

use crate::error::EngineError;
use crate::serialization;
use crate::types::*;

// ---------------------------------------------------------------------------
// Hash conversion helpers
// ---------------------------------------------------------------------------

fn hash_to_hex(h: &Hash) -> Value {
    Value::String(h.to_hex())
}

fn hash_from_value(v: &Value) -> Result<Hash, EngineError> {
    let hex = v
        .as_str()
        .ok_or_else(|| EngineError::Serialization("expected hex string for hash".into()))?;
    Hash::from_hex(hex).map_err(EngineError::Serialization)
}

fn str_field(v: &Value, field: &str) -> Result<String, EngineError> {
    v.get(field)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| EngineError::Serialization(format!("missing or invalid field: {}", field)))
}

fn f64_field(v: &Value, field: &str) -> Result<f64, EngineError> {
    v.get(field)
        .and_then(|v| v.as_f64())
        .ok_or_else(|| EngineError::Serialization(format!("missing or invalid field: {}", field)))
}

fn u32_field(v: &Value, field: &str) -> Result<u32, EngineError> {
    v.get(field)
        .and_then(|v| v.as_u64())
        .map(|n| n as u32)
        .ok_or_else(|| EngineError::Serialization(format!("missing or invalid field: {}", field)))
}

fn opt_f64_field(v: &Value, field: &str) -> Option<f64> {
    v.get(field).and_then(|v| v.as_f64())
}

// ---------------------------------------------------------------------------
// EvidenceRef
// ---------------------------------------------------------------------------

fn evidence_ref_to_json(e: &EvidenceRef) -> Value {
    // Built as a Map rather than with json!, because the five span-provenance keys must be
    // OMITTED when None — mirroring the struct's own `skip_serializing_if = "Option::is_none"`,
    // so an evidence ref without span provenance exports byte-identically to before this field
    // set was carried at all.
    let mut m = serde_json::Map::new();
    m.insert("turn_number".into(), json!(e.turn_number));
    m.insert("text_excerpt".into(), json!(e.text_excerpt));
    if let Some(source) = &e.source {
        m.insert("source".into(), json!(source));
    }
    if let Some(byte_start) = e.byte_start {
        m.insert("byte_start".into(), json!(byte_start));
    }
    if let Some(byte_end) = e.byte_end {
        m.insert("byte_end".into(), json!(byte_end));
    }
    if let Some(span_sha256) = &e.span_sha256 {
        m.insert("span_sha256".into(), json!(span_sha256));
    }
    if let Some(extractor) = &e.extractor {
        m.insert("extractor".into(), json!(extractor));
    }
    Value::Object(m)
}

fn evidence_ref_from_json(v: &Value) -> Result<EvidenceRef, EngineError> {
    Ok(EvidenceRef {
        turn_number: u32_field(v, "turn_number")?,
        text_excerpt: str_field(v, "text_excerpt")?,
        source: v.get("source").and_then(|s| s.as_str()).map(String::from),
        byte_start: v.get("byte_start").and_then(|s| s.as_u64()),
        byte_end: v.get("byte_end").and_then(|s| s.as_u64()),
        span_sha256: v
            .get("span_sha256")
            .and_then(|s| s.as_str())
            .map(String::from),
        extractor: v
            .get("extractor")
            .and_then(|s| s.as_str())
            .map(String::from),
    })
}

fn evidence_refs_to_json(refs: &[EvidenceRef]) -> Value {
    Value::Array(refs.iter().map(evidence_ref_to_json).collect())
}

fn evidence_refs_from_json(v: &Value) -> Result<Vec<EvidenceRef>, EngineError> {
    v.as_array()
        .ok_or_else(|| EngineError::Serialization("expected array for evidence_refs".into()))?
        .iter()
        .map(evidence_ref_from_json)
        .collect()
}

// ---------------------------------------------------------------------------
// ID types (UUID strings — serde default is already string, but explicit here)
// ---------------------------------------------------------------------------

fn concept_id_from_json(v: &Value) -> Result<ConceptId, EngineError> {
    let s = v
        .as_str()
        .ok_or_else(|| EngineError::Serialization("expected string for concept_id".into()))?;
    let uuid = uuid::Uuid::parse_str(s)
        .map_err(|e| EngineError::Serialization(format!("invalid uuid: {}", e)))?;
    Ok(ConceptId::from_uuid(uuid))
}

fn relation_id_from_json(v: &Value) -> Result<RelationId, EngineError> {
    let s = v
        .as_str()
        .ok_or_else(|| EngineError::Serialization("expected string for relation_id".into()))?;
    let uuid = uuid::Uuid::parse_str(s)
        .map_err(|e| EngineError::Serialization(format!("invalid uuid: {}", e)))?;
    Ok(RelationId::from_uuid(uuid))
}

fn structure_node_id_from_json(v: &Value) -> Result<StructureNodeId, EngineError> {
    let s = v
        .as_str()
        .ok_or_else(|| EngineError::Serialization("expected string for node_id".into()))?;
    let uuid = uuid::Uuid::parse_str(s)
        .map_err(|e| EngineError::Serialization(format!("invalid uuid: {}", e)))?;
    Ok(StructureNodeId::from_uuid(uuid))
}

fn record_id_from_json(v: &Value) -> Result<RecordId, EngineError> {
    let s = v
        .as_str()
        .ok_or_else(|| EngineError::Serialization("expected string for record_id".into()))?;
    let uuid = uuid::Uuid::parse_str(s)
        .map_err(|e| EngineError::Serialization(format!("invalid uuid: {}", e)))?;
    Ok(RecordId::from_uuid(uuid))
}

// ---------------------------------------------------------------------------
// Concept
// ---------------------------------------------------------------------------

fn concept_to_json(c: &Concept) -> Value {
    json!({
        "id": c.id.to_string(),
        "term": c.term,
        "definition": c.definition,
        "confidence": c.confidence,
        "status": format!("{:?}", c.status),
        "created_at": c.created_at.to_rfc3339(),
        "source_evidence": evidence_refs_to_json(&c.source_evidence),
    })
}

fn concept_from_json(v: &Value) -> Result<Concept, EngineError> {
    let id = concept_id_from_json(
        v.get("id")
            .ok_or_else(|| EngineError::Serialization("missing concept id".into()))?,
    )?;
    let status = match str_field(v, "status")?.as_str() {
        "Active" => ConceptStatus::Active,
        "Superseded" => ConceptStatus::Superseded,
        "Coexisting" => ConceptStatus::Coexisting,
        s => return Err(EngineError::Serialization(format!("unknown status: {}", s))),
    };
    let created_at = chrono::DateTime::parse_from_rfc3339(&str_field(v, "created_at")?)
        .map_err(|e| EngineError::Serialization(format!("invalid timestamp: {}", e)))?
        .with_timezone(&chrono::Utc);
    let evidence = v
        .get("source_evidence")
        .map(evidence_refs_from_json)
        .transpose()?
        .unwrap_or_default();

    Ok(Concept {
        id,
        term: str_field(v, "term")?,
        definition: str_field(v, "definition")?,
        confidence: f64_field(v, "confidence")?,
        status,
        created_at,
        source_evidence: evidence,
    })
}

// ---------------------------------------------------------------------------
// Relation
// ---------------------------------------------------------------------------

fn relation_to_json(r: &Relation) -> Value {
    // Built as a Map rather than with json!, because the two provenance keys must be OMITTED when
    // None — mirroring the struct's own `skip_serializing_if = "Option::is_none"`, so a relation
    // without provenance exports byte-identically to before this field pair was carried at all.
    // json! cannot express a conditional key.
    let mut m = serde_json::Map::new();
    m.insert("id".into(), json!(r.id.to_string()));
    m.insert("from_concept".into(), json!(r.from_concept.to_string()));
    m.insert("to_concept".into(), json!(r.to_concept.to_string()));
    m.insert("relation_type".into(), json!(r.relation_type.wire_str()));
    m.insert("evidence".into(), evidence_refs_to_json(&r.evidence));
    m.insert("confidence".into(), json!(r.confidence));
    // Silently dropped before, so an exported log lost which document a relation came from —
    // invisibly, because the state hash ignored the field too.
    if let Some(sd) = &r.source_document {
        m.insert("source_document".into(), json!(sd));
    }
    if let Some(cc) = r.classification_confidence {
        m.insert("classification_confidence".into(), json!(cc));
    }
    Value::Object(m)
}

fn relation_from_json(v: &Value) -> Result<Relation, EngineError> {
    let raw_type = str_field(v, "relation_type")?;
    let rel_type = RelationType::from_wire_str(&raw_type).ok_or_else(|| {
        EngineError::Serialization(format!("unknown relation_type: {}", raw_type))
    })?;
    Ok(Relation {
        id: relation_id_from_json(
            v.get("id")
                .ok_or_else(|| EngineError::Serialization("missing relation id".into()))?,
        )?,
        from_concept: concept_id_from_json(
            v.get("from_concept")
                .ok_or_else(|| EngineError::Serialization("missing from_concept".into()))?,
        )?,
        to_concept: concept_id_from_json(
            v.get("to_concept")
                .ok_or_else(|| EngineError::Serialization("missing to_concept".into()))?,
        )?,
        relation_type: rel_type,
        evidence: v
            .get("evidence")
            .map(evidence_refs_from_json)
            .transpose()?
            .unwrap_or_default(),
        confidence: f64_field(v, "confidence")?,
        source_document: v
            .get("source_document")
            .and_then(|s| s.as_str())
            .map(String::from),
        classification_confidence: v
            .get("classification_confidence")
            .and_then(|s| s.as_f64()),
    })
}

// ---------------------------------------------------------------------------
// StructureNode
// ---------------------------------------------------------------------------

fn structure_node_to_json(n: &StructureNode) -> Value {
    json!({
        "id": n.id.to_string(),
        "title": n.title,
        "node_type": n.node_type,
        "parent": n.parent.as_ref().map(|p| p.to_string()),
        "position": n.position,
        "content_hash": hash_to_hex(&n.content_hash),
        "concept_refs": n.concept_refs.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
    })
}

fn structure_node_from_json(v: &Value) -> Result<StructureNode, EngineError> {
    let parent = v
        .get("parent")
        .and_then(|p| {
            if p.is_null() {
                None
            } else {
                Some(structure_node_id_from_json(p))
            }
        })
        .transpose()?;
    let concept_refs = v
        .get("concept_refs")
        .and_then(|a| a.as_array())
        .map(|arr| arr.iter().map(concept_id_from_json).collect::<Result<Vec<_>, _>>())
        .transpose()?
        .unwrap_or_default();

    Ok(StructureNode {
        id: structure_node_id_from_json(
            v.get("id")
                .ok_or_else(|| EngineError::Serialization("missing node id".into()))?,
        )?,
        title: str_field(v, "title")?,
        node_type: str_field(v, "node_type")?,
        parent,
        position: u32_field(v, "position")?,
        content_hash: hash_from_value(
            v.get("content_hash")
                .ok_or_else(|| EngineError::Serialization("missing content_hash".into()))?,
        )?,
        concept_refs,
    })
}

// ---------------------------------------------------------------------------
// KnowledgeState
// ---------------------------------------------------------------------------

/// Serialize a KnowledgeState to JSON with hex hashes and computed state_hash.
pub fn state_to_json(state: &KnowledgeState) -> Value {
    let concepts: serde_json::Map<String, Value> = state
        .concepts
        .iter()
        .map(|(id, c)| (id.to_string(), concept_to_json(c)))
        .collect();
    let relations: serde_json::Map<String, Value> = state
        .relations
        .iter()
        .map(|(id, r)| (id.to_string(), relation_to_json(r)))
        .collect();
    let structure: serde_json::Map<String, Value> = state
        .structure
        .iter()
        .map(|(id, n)| (id.to_string(), structure_node_to_json(n)))
        .collect();

    json!({
        "concepts": concepts,
        "relations": relations,
        "structure": structure,
        "state_hash": hash_to_hex(&state.state_hash()),
    })
}

/// Deserialize a KnowledgeState from JSON with hex hashes, recomputing state_hash.
pub fn state_from_json(json: &Value) -> Result<KnowledgeState, EngineError> {
    let concepts = json
        .get("concepts")
        .and_then(|v| v.as_object())
        .ok_or_else(|| EngineError::Serialization("missing or invalid concepts".into()))?;

    let mut concept_map = std::collections::BTreeMap::new();
    for (key, val) in concepts {
        let uuid = uuid::Uuid::parse_str(key)
            .map_err(|e| EngineError::Serialization(format!("invalid concept id: {}", e)))?;
        let id = ConceptId::from_uuid(uuid);
        let concept = concept_from_json(val)?;
        concept_map.insert(id, concept);
    }

    let relations = json
        .get("relations")
        .and_then(|v| v.as_object())
        .ok_or_else(|| EngineError::Serialization("missing or invalid relations".into()))?;

    let mut relation_map = std::collections::BTreeMap::new();
    for (key, val) in relations {
        let uuid = uuid::Uuid::parse_str(key)
            .map_err(|e| EngineError::Serialization(format!("invalid relation id: {}", e)))?;
        let id = RelationId::from_uuid(uuid);
        let relation = relation_from_json(val)?;
        relation_map.insert(id, relation);
    }

    let structure = json
        .get("structure")
        .and_then(|v| v.as_object())
        .ok_or_else(|| EngineError::Serialization("missing or invalid structure".into()))?;

    let mut structure_map = std::collections::BTreeMap::new();
    for (key, val) in structure {
        let uuid = uuid::Uuid::parse_str(key)
            .map_err(|e| EngineError::Serialization(format!("invalid node id: {}", e)))?;
        let id = StructureNodeId::from_uuid(uuid);
        let node = structure_node_from_json(val)?;
        structure_map.insert(id, node);
    }

    let mut state = KnowledgeState {
        concepts: concept_map,
        relations: relation_map,
        structure: structure_map,
        state_hash: Hash::zero(),
        canon: Default::default(),
    };
    // BEFORE the hash recompute, so a rejected state never gets an attested-looking hash.
    validate_referential_integrity(&state)?;
    state.state_hash = serialization::state_hash(&state);
    Ok(state)
}

/// Enforce on IMPORT the invariants `apply()` enforces on WRITE.
///
/// Import performed no referential check at all, so a hand-edited or corrupted file could
/// introduce states the operator itself would refuse — dangling relation endpoints, a DerivesFrom
/// cycle, two Active concepts claiming the same term. Every downstream query then runs on a state
/// that could not have been produced.
///
/// Exactly three invariants, each verified to hold for everything `apply()` can emit:
///
/// 1. **Relation endpoints resolve.** `apply_relate` rejects absent endpoints and `apply_retract`
///    cascades relations away; Retract is the only operation that removes a concept (Merge and
///    Split only mark sources `Superseded`).
/// 2. **At most one ACTIVE concept per normalized term.** All three term-minting paths
///    (`apply_assert`, `apply_merge`, `apply_split`) guard it. Active + Superseded sharing a term
///    is legal and accepted.
/// 3. **The DerivesFrom subgraph is acyclic.** `apply_relate` refuses cycles and self-loops; Merge
///    and Split attach edges only to freshly minted ids with no inbound edges, so they cannot
///    close one either.
///
/// Two candidate invariants are deliberately NOT enforced, because `apply()` produces violators
/// today and rejecting them here would refuse the operator's own output:
///
/// - **Structure `concept_refs` resolve.** The write path NO LONGER produces violators —
///   `apply_restructure` and `add_structure_node` now reject dangling refs, so a state minted after
///   2026-08-05 cannot contain one. Import stays tolerant anyway, because a file exported BEFORE
///   that fix legitimately can, and refusing to load it would strand it. Enabling the check here is
///   now a compatibility decision about old exports, not a correctness one.
/// - **Status/relation coherence.** Every post-Merge state has DerivesFrom edges pointing at
///   `Superseded` concepts. That is correct, not corrupt.
fn validate_referential_integrity(state: &KnowledgeState) -> Result<(), EngineError> {
    for (id, rel) in &state.relations {
        for (label, endpoint) in [("from_concept", &rel.from_concept), ("to_concept", &rel.to_concept)] {
            if !state.concepts.contains_key(endpoint) {
                return Err(EngineError::Serialization(format!(
                    "relation {} has a dangling {}: {}",
                    id, label, endpoint
                )));
            }
        }
    }

    let mut active_terms: std::collections::BTreeMap<String, ConceptId> =
        std::collections::BTreeMap::new();
    for (id, c) in &state.concepts {
        if c.status != ConceptStatus::Active {
            continue;
        }
        // The operator's own normalizer, not a copy — a second copy of this rule is precisely how
        // the write-path/read-path divergence this function exists to close got started.
        let key = crate::operations::normalize_term(&c.term);
        if let Some(prev) = active_terms.insert(key, id.clone()) {
            return Err(EngineError::Serialization(format!(
                "two Active concepts share the normalized term {:?}: {} and {}",
                c.term, prev, id
            )));
        }
    }

    // Iterative three-colour DFS. Deliberately not recursive: this is the hostile-input boundary,
    // and a deep chain must not overflow the stack.
    const GREY: u8 = 1;
    const BLACK: u8 = 2;
    let mut supports: std::collections::BTreeMap<&ConceptId, Vec<&ConceptId>> =
        std::collections::BTreeMap::new();
    for rel in state.relations.values() {
        if rel.relation_type == RelationType::DerivesFrom {
            supports
                .entry(&rel.from_concept)
                .or_default()
                .push(&rel.to_concept);
        }
    }
    let mut colour: std::collections::BTreeMap<&ConceptId, u8> = std::collections::BTreeMap::new();
    for root in state.concepts.keys() {
        if colour.contains_key(root) {
            continue;
        }
        let mut stack: Vec<(&ConceptId, bool)> = vec![(root, false)];
        while let Some((node, post)) = stack.pop() {
            if post {
                colour.insert(node, BLACK);
                continue;
            }
            match colour.get(node) {
                Some(&BLACK) => continue,
                Some(&GREY) => {
                    return Err(EngineError::Serialization(format!(
                        "DerivesFrom cycle reachable from concept {}",
                        node
                    )))
                }
                _ => {}
            }
            colour.insert(node, GREY);
            stack.push((node, true));
            if let Some(children) = supports.get(node) {
                for child in children {
                    if child == &node {
                        return Err(EngineError::Serialization(format!(
                            "self-referential DerivesFrom on concept {}",
                            node
                        )));
                    }
                    if !matches!(colour.get(*child), Some(&BLACK)) {
                        stack.push((child, false));
                    }
                }
            }
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// EvolutionOperation
// ---------------------------------------------------------------------------

fn operation_to_json(op: &EvolutionOperation) -> Value {
    match op {
        EvolutionOperation::Assert { concept } => {
            json!({ "type": "Assert", "concept": concept_to_json(concept) })
        }
        EvolutionOperation::Revise {
            concept_id,
            new_definition,
            conflict_set,
            evidence,
        } => json!({
            "type": "Revise",
            "concept_id": concept_id.to_string(),
            "new_definition": new_definition,
            "conflict_set": conflict_set.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
            "evidence": evidence_refs_to_json(evidence),
        }),
        EvolutionOperation::Retract {
            concept_id,
            reason,
        } => json!({
            "type": "Retract",
            "concept_id": concept_id.to_string(),
            "reason": format!("{:?}", reason),
        }),
        EvolutionOperation::Relate { relation } => {
            json!({ "type": "Relate", "relation": relation_to_json(relation) })
        }
        EvolutionOperation::Restructure {
            old_structure_hash,
            new_nodes,
            justification,
        } => json!({
            "type": "Restructure",
            "old_structure_hash": hash_to_hex(old_structure_hash),
            "new_nodes": new_nodes.iter().map(structure_node_to_json).collect::<Vec<_>>(),
            "justification": justification,
        }),
        EvolutionOperation::Refine {
            concept_id,
            new_definition,
            evidence,
        } => json!({
            "type": "Refine",
            "concept_id": concept_id.to_string(),
            "new_definition": new_definition,
            "evidence": evidence_refs_to_json(evidence),
        }),
        EvolutionOperation::Merge {
            concept_ids,
            merged_term,
            merged_definition,
            evidence,
        } => json!({
            "type": "Merge",
            "concept_ids": concept_ids.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
            "merged_term": merged_term,
            "merged_definition": merged_definition,
            "evidence": evidence_refs_to_json(evidence),
        }),
        EvolutionOperation::Reinforce {
            concept_id,
            evidence,
        } => json!({
            "type": "Reinforce",
            "concept_id": concept_id.to_string(),
            "evidence": evidence_refs_to_json(evidence),
        }),
        EvolutionOperation::Split {
            concept_id,
            new_concepts,
            evidence,
        } => json!({
            "type": "Split",
            "concept_id": concept_id.to_string(),
            "new_concepts": new_concepts.iter().map(|(t, d)| json!({"term": t, "definition": d})).collect::<Vec<_>>(),
            "evidence": evidence_refs_to_json(evidence),
        }),
    }
}

fn operation_from_json(v: &Value) -> Result<EvolutionOperation, EngineError> {
    let op_type = str_field(v, "type")?;
    match op_type.as_str() {
        "Assert" => {
            let concept = concept_from_json(
                v.get("concept")
                    .ok_or_else(|| EngineError::Serialization("missing concept".into()))?,
            )?;
            Ok(EvolutionOperation::Assert { concept })
        }
        "Revise" => {
            let conflict_set = v
                .get("conflict_set")
                .and_then(|a| a.as_array())
                .ok_or_else(|| EngineError::Serialization("missing conflict_set".into()))?
                .iter()
                .map(concept_id_from_json)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(EvolutionOperation::Revise {
                concept_id: concept_id_from_json(
                    v.get("concept_id")
                        .ok_or_else(|| EngineError::Serialization("missing concept_id".into()))?,
                )?,
                new_definition: str_field(v, "new_definition")?,
                conflict_set,
                evidence: v
                    .get("evidence")
                    .map(evidence_refs_from_json)
                    .transpose()?
                    .unwrap_or_default(),
            })
        }
        "Retract" => {
            let reason = match str_field(v, "reason")?.as_str() {
                "UserExplicit" => RetractionReason::UserExplicit,
                "Contradiction" => RetractionReason::Contradiction,
                "Cascade" => RetractionReason::Cascade,
                s => {
                    return Err(EngineError::Serialization(format!(
                        "unknown retraction reason: {}",
                        s
                    )))
                }
            };
            Ok(EvolutionOperation::Retract {
                concept_id: concept_id_from_json(
                    v.get("concept_id")
                        .ok_or_else(|| EngineError::Serialization("missing concept_id".into()))?,
                )?,
                reason,
            })
        }
        "Relate" => {
            let relation = relation_from_json(
                v.get("relation")
                    .ok_or_else(|| EngineError::Serialization("missing relation".into()))?,
            )?;
            Ok(EvolutionOperation::Relate { relation })
        }
        "Restructure" => {
            let new_nodes = v
                .get("new_nodes")
                .and_then(|a| a.as_array())
                .ok_or_else(|| EngineError::Serialization("missing new_nodes".into()))?
                .iter()
                .map(structure_node_from_json)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(EvolutionOperation::Restructure {
                old_structure_hash: hash_from_value(
                    v.get("old_structure_hash").ok_or_else(|| {
                        EngineError::Serialization("missing old_structure_hash".into())
                    })?,
                )?,
                new_nodes,
                justification: str_field(v, "justification")?,
            })
        }
        "Refine" => Ok(EvolutionOperation::Refine {
            concept_id: concept_id_from_json(
                v.get("concept_id")
                    .ok_or_else(|| EngineError::Serialization("missing concept_id".into()))?,
            )?,
            new_definition: str_field(v, "new_definition")?,
            evidence: v
                .get("evidence")
                .map(evidence_refs_from_json)
                .transpose()?
                .unwrap_or_default(),
        }),
        "Merge" => {
            let concept_ids = v
                .get("concept_ids")
                .and_then(|a| a.as_array())
                .ok_or_else(|| EngineError::Serialization("missing concept_ids".into()))?
                .iter()
                .map(concept_id_from_json)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(EvolutionOperation::Merge {
                concept_ids,
                merged_term: str_field(v, "merged_term")?,
                merged_definition: str_field(v, "merged_definition")?,
                evidence: v
                    .get("evidence")
                    .map(evidence_refs_from_json)
                    .transpose()?
                    .unwrap_or_default(),
            })
        }
        "Reinforce" => Ok(EvolutionOperation::Reinforce {
            concept_id: concept_id_from_json(
                v.get("concept_id")
                    .ok_or_else(|| EngineError::Serialization("missing concept_id".into()))?,
            )?,
            evidence: v
                .get("evidence")
                .map(evidence_refs_from_json)
                .transpose()?
                .unwrap_or_default(),
        }),
        "Split" => {
            let new_concepts = v
                .get("new_concepts")
                .and_then(|a| a.as_array())
                .ok_or_else(|| EngineError::Serialization("missing new_concepts".into()))?
                .iter()
                .map(|nc| {
                    let term = nc
                        .get("term")
                        .and_then(|t| t.as_str())
                        .ok_or_else(|| EngineError::Serialization("missing term in new_concepts".into()))?
                        .to_string();
                    let definition = nc
                        .get("definition")
                        .and_then(|d| d.as_str())
                        .ok_or_else(|| EngineError::Serialization("missing definition in new_concepts".into()))?
                        .to_string();
                    Ok((term, definition))
                })
                .collect::<Result<Vec<_>, EngineError>>()?;
            Ok(EvolutionOperation::Split {
                concept_id: concept_id_from_json(
                    v.get("concept_id")
                        .ok_or_else(|| EngineError::Serialization("missing concept_id".into()))?,
                )?,
                new_concepts,
                evidence: v
                    .get("evidence")
                    .map(evidence_refs_from_json)
                    .transpose()?
                    .unwrap_or_default(),
            })
        }
        s => Err(EngineError::Serialization(format!(
            "unknown operation type: {}",
            s
        ))),
    }
}

// ---------------------------------------------------------------------------
// OperationJustification
// ---------------------------------------------------------------------------

fn justification_to_json(j: &OperationJustification) -> Value {
    json!({
        "agm_type": format!("{:?}", j.agm_type),
        "minimality_score": j.minimality_score,
        "content_shift_score": j.content_shift_score,
        "structure_delta_score": j.structure_delta_score,
        "evidence_refs": evidence_refs_to_json(&j.evidence_refs),
    })
}

fn justification_from_json(v: &Value) -> Result<OperationJustification, EngineError> {
    let agm_type = match str_field(v, "agm_type")?.as_str() {
        "Expansion" => AgmType::Expansion,
        "Revision" => AgmType::Revision,
        "Contraction" => AgmType::Contraction,
        s => {
            return Err(EngineError::Serialization(format!(
                "unknown agm_type: {}",
                s
            )))
        }
    };
    Ok(OperationJustification {
        agm_type,
        minimality_score: f64_field(v, "minimality_score")?,
        content_shift_score: opt_f64_field(v, "content_shift_score"),
        structure_delta_score: opt_f64_field(v, "structure_delta_score"),
        evidence_refs: v
            .get("evidence_refs")
            .map(evidence_refs_from_json)
            .transpose()?
            .unwrap_or_default(),
    })
}

// ---------------------------------------------------------------------------
// EvolutionRecord
// ---------------------------------------------------------------------------

/// Serialize a single EvolutionRecord to JSON with hex hashes and full operation details.
pub fn record_to_json(record: &EvolutionRecord) -> Value {
    json!({
        "id": record.id.to_string(),
        "operation": operation_to_json(&record.operation),
        "timestamp": record.timestamp.to_rfc3339(),
        "source": format!("{:?}", record.source),
        "prior_state_hash": hash_to_hex(&record.prior_state_hash),
        "resulting_state_hash": hash_to_hex(&record.resulting_state_hash),
        "chain_hash": hash_to_hex(&record.chain_hash),
        "justification": justification_to_json(&record.justification),
    })
}

/// Deserialize a single EvolutionRecord from JSON with hex hashes.
pub fn record_from_json(v: &Value) -> Result<EvolutionRecord, EngineError> {
    let source = match str_field(v, "source")?.as_str() {
        "UserExplicit" => OperationSource::UserExplicit,
        "UserImplicit" => OperationSource::UserImplicit,
        "SystemEnrichment" => OperationSource::SystemEnrichment,
        "SystemRestructure" => OperationSource::SystemRestructure,
        s => {
            return Err(EngineError::Serialization(format!(
                "unknown source: {}",
                s
            )))
        }
    };
    let timestamp =
        chrono::DateTime::parse_from_rfc3339(&str_field(v, "timestamp")?)
            .map_err(|e| EngineError::Serialization(format!("invalid timestamp: {}", e)))?
            .with_timezone(&chrono::Utc);

    Ok(EvolutionRecord {
        id: record_id_from_json(
            v.get("id")
                .ok_or_else(|| EngineError::Serialization("missing record id".into()))?,
        )?,
        operation: operation_from_json(
            v.get("operation")
                .ok_or_else(|| EngineError::Serialization("missing operation".into()))?,
        )?,
        timestamp,
        source,
        prior_state_hash: hash_from_value(
            v.get("prior_state_hash")
                .ok_or_else(|| EngineError::Serialization("missing prior_state_hash".into()))?,
        )?,
        resulting_state_hash: hash_from_value(
            v.get("resulting_state_hash")
                .ok_or_else(|| EngineError::Serialization("missing resulting_state_hash".into()))?,
        )?,
        chain_hash: hash_from_value(
            v.get("chain_hash")
                .ok_or_else(|| EngineError::Serialization("missing chain_hash".into()))?,
        )?,
        justification: justification_from_json(
            v.get("justification")
                .ok_or_else(|| EngineError::Serialization("missing justification".into()))?,
        )?,
    })
}

/// Serialize multiple EvolutionRecords to a JSON array with hex hashes.
pub fn records_to_json(records: &[EvolutionRecord]) -> Value {
    Value::Array(records.iter().map(record_to_json).collect())
}

/// Deserialize multiple EvolutionRecords from a JSON array with hex hashes.
pub fn records_from_json(json: &Value) -> Result<Vec<EvolutionRecord>, EngineError> {
    json.as_array()
        .ok_or_else(|| EngineError::Serialization("expected JSON array for records".into()))?
        .iter()
        .map(record_from_json)
        .collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operations::ApplyContext;

    fn make_test_state_and_records() -> (KnowledgeState, Vec<EvolutionRecord>) {
        let mut state = KnowledgeState::new();
        let mut records = Vec::new();
        let mut prev_hash = Hash::zero();

        // Assert
        let op = EvolutionOperation::Assert {
            concept: Concept::new("protagonist", "main character of the story"),
        };
        let ctx = ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: prev_hash.clone(),
            timestamp: None,
        };
        let (new_state, record) = state.apply(&op, &ctx).unwrap();
        prev_hash = record.chain_hash.clone();
        records.push(record);
        state = new_state;

        // Assert another
        let op = EvolutionOperation::Assert {
            concept: Concept::new("antagonist", "opposing force in narrative"),
        };
        let ctx = ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: prev_hash.clone(),
            timestamp: None,
        };
        let (new_state, record) = state.apply(&op, &ctx).unwrap();
        prev_hash = record.chain_hash.clone();
        records.push(record);
        state = new_state;

        // Relate
        let from_id = state
            .concepts
            .values()
            .find(|c| c.term == "protagonist")
            .unwrap()
            .id
            .clone();
        let to_id = state
            .concepts
            .values()
            .find(|c| c.term == "antagonist")
            .unwrap()
            .id
            .clone();
        let op = EvolutionOperation::Relate {
            relation: Relation {
                id: RelationId::new(),
                from_concept: from_id.clone(),
                to_concept: to_id,
                relation_type: RelationType::Tension,
                evidence: vec![],
                confidence: 0.9,
                source_document: None,
                classification_confidence: None,
            },
        };
        let ctx = ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: prev_hash.clone(),
            timestamp: None,
        };
        let (new_state, record) = state.apply(&op, &ctx).unwrap();
        prev_hash = record.chain_hash.clone();
        records.push(record);
        state = new_state;

        // Refine
        let op = EvolutionOperation::Refine {
            concept_id: from_id,
            new_definition: "reluctant hero forced into rebellion".into(),
            evidence: vec![EvidenceRef {
                turn_number: 5,
                text_excerpt: "the protagonist reluctantly agrees".into(),
                source: None,
                byte_start: None,
                byte_end: None,
                span_sha256: None,
                extractor: None,
            }],
        };
        let ctx = ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: prev_hash,
            timestamp: None,
        };
        let (new_state, record) = state.apply(&op, &ctx).unwrap();
        records.push(record);
        state = new_state;

        (state, records)
    }

    #[test]
    fn state_roundtrip_empty() {
        let state = KnowledgeState::new();
        let json = state_to_json(&state);
        let imported = state_from_json(&json).unwrap();
        assert_eq!(state.state_hash(), imported.state_hash());
        assert!(imported.concepts.is_empty());
    }

    #[test]
    fn state_roundtrip_with_concepts() {
        let (state, _) = make_test_state_and_records();
        let json = state_to_json(&state);
        let imported = state_from_json(&json).unwrap();
        assert_eq!(state.state_hash(), imported.state_hash());
        assert_eq!(state.concepts.len(), imported.concepts.len());
        assert_eq!(state.relations.len(), imported.relations.len());
    }

    #[test]
    fn state_json_includes_state_hash() {
        let (state, _) = make_test_state_and_records();
        let json = state_to_json(&state);
        let hash_str = json["state_hash"].as_str().unwrap();
        assert_eq!(hash_str.len(), 64);
        assert_eq!(hash_str, state.state_hash().to_hex());
    }

    #[test]
    fn state_json_hashes_are_hex() {
        let (state, _) = make_test_state_and_records();
        let json = state_to_json(&state);
        let hash_str = json["state_hash"].as_str().unwrap();
        assert!(hash_str.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn record_roundtrip_assert() {
        let (_, records) = make_test_state_and_records();
        let r = &records[0]; // Assert
        let json = record_to_json(r);
        let imported = record_from_json(&json).unwrap();
        assert_eq!(r.id, imported.id);
        assert_eq!(r.chain_hash, imported.chain_hash);
        assert_eq!(r.prior_state_hash, imported.prior_state_hash);
        assert_eq!(r.resulting_state_hash, imported.resulting_state_hash);
    }

    #[test]
    fn record_roundtrip_relate() {
        let (_, records) = make_test_state_and_records();
        let r = &records[2]; // Relate
        let json = record_to_json(r);
        let imported = record_from_json(&json).unwrap();
        assert_eq!(r.chain_hash, imported.chain_hash);
        match (&r.operation, &imported.operation) {
            (
                EvolutionOperation::Relate { relation: a },
                EvolutionOperation::Relate { relation: b },
            ) => {
                assert_eq!(a.from_concept, b.from_concept);
                assert_eq!(a.to_concept, b.to_concept);
                assert_eq!(a.relation_type, b.relation_type);
            }
            _ => panic!("expected Relate operation"),
        }
    }

    #[test]
    fn record_roundtrip_refine_with_evidence() {
        let (_, records) = make_test_state_and_records();
        let r = &records[3]; // Refine with evidence
        let json = record_to_json(r);
        let imported = record_from_json(&json).unwrap();
        assert_eq!(r.chain_hash, imported.chain_hash);
        match (&r.operation, &imported.operation) {
            (
                EvolutionOperation::Refine { evidence: a, .. },
                EvolutionOperation::Refine { evidence: b, .. },
            ) => {
                assert_eq!(a.len(), b.len());
                assert_eq!(a[0].turn_number, b[0].turn_number);
                assert_eq!(a[0].text_excerpt, b[0].text_excerpt);
            }
            _ => panic!("expected Refine operation"),
        }
    }

    #[test]
    fn evidence_ref_roundtrip_without_span_fields() {
        let e = EvidenceRef {
            turn_number: 5,
            text_excerpt: "the protagonist reluctantly agrees".into(),
            source: None,
            byte_start: None,
            byte_end: None,
            span_sha256: None,
            extractor: None,
        };
        let json = evidence_ref_to_json(&e);
        let obj = json.as_object().unwrap();
        for key in ["source", "byte_start", "byte_end", "span_sha256", "extractor"] {
            assert!(!obj.contains_key(key), "emitted a null {key}");
        }
        let imported = evidence_ref_from_json(&json).unwrap();
        assert_eq!(e, imported);
    }

    #[test]
    fn evidence_ref_roundtrip_with_span_fields() {
        let e = EvidenceRef {
            turn_number: 5,
            text_excerpt: "the protagonist reluctantly agrees".into(),
            source: Some("conversations/x.jsonl".into()),
            byte_start: Some(120),
            byte_end: Some(180),
            span_sha256: Some("a".repeat(64)),
            extractor: Some("sagrada_tracker.decision_extractor/0.1.0".into()),
        };
        let json = evidence_ref_to_json(&e);
        let obj = json.as_object().unwrap();
        for key in ["source", "byte_start", "byte_end", "span_sha256", "extractor"] {
            assert!(obj.contains_key(key), "missing {key}");
        }
        let imported = evidence_ref_from_json(&json).unwrap();
        assert_eq!(e, imported);
    }

    #[test]
    fn records_roundtrip_all() {
        let (_, records) = make_test_state_and_records();
        let json = records_to_json(&records);
        let imported = records_from_json(&json).unwrap();
        assert_eq!(records.len(), imported.len());
        for (orig, imp) in records.iter().zip(imported.iter()) {
            assert_eq!(orig.chain_hash, imp.chain_hash);
            assert_eq!(orig.prior_state_hash, imp.prior_state_hash);
            assert_eq!(orig.resulting_state_hash, imp.resulting_state_hash);
        }
    }

    #[test]
    fn records_roundtrip_then_verify_chain() {
        let (_, records) = make_test_state_and_records();
        let json = records_to_json(&records);
        let imported = records_from_json(&json).unwrap();
        // Verify chain passes on imported records
        crate::merkle::verify_chain(&imported, &Hash::zero()).unwrap();
    }

    #[test]
    fn record_json_hashes_are_hex_strings() {
        let (_, records) = make_test_state_and_records();
        let json = record_to_json(&records[0]);
        for field in ["chain_hash", "prior_state_hash", "resulting_state_hash"] {
            let val = json.get(field).unwrap();
            assert!(val.is_string(), "{} should be a string", field);
            let s = val.as_str().unwrap();
            assert_eq!(s.len(), 64, "{} should be 64 hex chars", field);
            assert!(
                s.chars().all(|c| c.is_ascii_hexdigit()),
                "{} should be hex",
                field
            );
        }
    }

    #[test]
    fn records_roundtrip_then_reconstruct_state() {
        let (state, records) = make_test_state_and_records();
        let json = records_to_json(&records);
        let imported = records_from_json(&json).unwrap();
        let initial = KnowledgeState::new();
        let reconstructed =
            crate::merkle::reconstruct_state(&initial, &imported, &Hash::zero()).unwrap();
        assert_eq!(state.state_hash(), reconstructed.state_hash());
    }

    #[test]
    fn justification_f64_roundtrip_precision() {
        // Test that content_shift_score survives JSON roundtrip exactly.
        // Regression test for 1/11 precision bug.
        let test_values: Vec<f64> = (1..=30).map(|n| 1.0 / n as f64).collect();

        for (i, &val) in test_values.iter().enumerate() {
            let just = OperationJustification {
                agm_type: AgmType::Expansion,
                minimality_score: 1.0,
                content_shift_score: Some(val),
                structure_delta_score: None,
                evidence_refs: vec![],
            };

            let json = justification_to_json(&just);
            let roundtripped = justification_from_json(&json).unwrap();

            assert_eq!(
                just.content_shift_score, roundtripped.content_shift_score,
                "content_shift_score precision lost for 1/{}: {:?} -> {:?} (bits: {:016x} -> {:016x})",
                i + 1,
                just.content_shift_score,
                roundtripped.content_shift_score,
                val.to_bits(),
                roundtripped.content_shift_score.unwrap().to_bits(),
            );
        }
    }

    #[test]
    fn serde_json_f64_precision_drift_documented() {
        // Documents a known serde_json behavior: some f64 values drift by 1 ULP
        // when roundtripped through JSON string format.
        // This is why we normalize f64 values in build_justification().
        let val = 1.0_f64 / 11.0;
        let json_str = serde_json::to_string(&val).unwrap();
        let parsed: f64 = serde_json::from_str(&json_str).unwrap();

        // serde_json's parser drifts by 1 ULP for this value
        let drift = (val.to_bits() as i64 - parsed.to_bits() as i64).unsigned_abs();
        assert!(
            drift <= 1,
            "Expected 0-1 ULP drift, got {drift} ULPs for 1/11"
        );

        // After normalization, the value is stable (fixpoint of roundtrip)
        let normalized = crate::operations::normalize_f64_for_json(val);
        let json_str2 = serde_json::to_string(&normalized).unwrap();
        let parsed2: f64 = serde_json::from_str(&json_str2).unwrap();
        assert_eq!(
            normalized.to_bits(),
            parsed2.to_bits(),
            "Normalized value should be a fixpoint of JSON roundtrip"
        );
    }

    #[test]
    fn records_roundtrip_chain_verify_12_asserts() {
        // Regression test: 12 asserts triggers 1/11 content_shift_score.
        // After JSON roundtrip, chain verification must still pass.
        let mut state = KnowledgeState::new();
        let mut records = Vec::new();
        let mut prev_hash = Hash::zero();

        for i in 0..12 {
            let op = EvolutionOperation::Assert {
                concept: Concept::new(
                    &format!("concept_{}", i),
                    &format!("Definition for concept {}", i),
                ),
            };
            let ctx = ApplyContext {
                source: OperationSource::UserExplicit,
                previous_chain_hash: prev_hash.clone(),
                timestamp: None,
            };
            let (new_state, record) = state.apply(&op, &ctx).unwrap();
            prev_hash = record.chain_hash.clone();
            records.push(record);
            state = new_state;
        }

        // Verify before roundtrip
        crate::merkle::verify_chain(&records, &Hash::zero())
            .expect("chain should verify before roundtrip");

        // Roundtrip through JSON string (full path)
        let json_value = records_to_json(&records);
        let json_string =
            serde_json::to_string_pretty(&json_value).unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(&json_string).unwrap();
        let imported = records_from_json(&parsed).unwrap();

        // Verify after roundtrip
        crate::merkle::verify_chain(&imported, &Hash::zero())
            .expect("chain should verify after JSON roundtrip");
    }

    // ── the exchange vocabulary: total over RelationType, not sampled ──

    /// Every relation type must survive a state export/import round trip, with provenance.
    ///
    /// The test this replaces pinned `RelationType::Tension` only, while the reader knew 6 of 17
    /// variants — so 11 types exported fine and then failed to import, permanently bricking any
    /// record log containing one. Sampling one member of a reachable class is the failure mode;
    /// this iterates `RelationType::ALL`.
    #[test]
    fn every_relation_type_round_trips_through_state_json() {
        for rt in RelationType::ALL {
            for provenance in [false, true] {
                let mut state = KnowledgeState::new();
                let a = Concept::new("alpha", "def a");
                let b = Concept::new("beta", "def b");
                let (ai, bi) = (a.id.clone(), b.id.clone());
                state.concepts.insert(ai.clone(), a);
                state.concepts.insert(bi.clone(), b);
                let mut rel = Relation::new(ai, bi, rt.clone(), 0.9);
                if provenance {
                    rel.source_document = Some("sec-filing-2026Q1.pdf".into());
                    rel.classification_confidence = Some(0.97);
                }
                state.relations.insert(rel.id.clone(), rel.clone());
                state.state_hash = crate::serialization::state_hash(&state);

                let back = state_from_json(&state_to_json(&state))
                    .unwrap_or_else(|e| panic!("{rt:?} (provenance={provenance}) failed import: {e}"));
                let got = back.relations.values().next().expect("relation survived");
                assert_eq!(got.relation_type, rt, "{rt:?} came back as a different type");
                assert_eq!(
                    got.source_document, rel.source_document,
                    "{rt:?} lost source_document"
                );
                assert_eq!(
                    got.classification_confidence, rel.classification_confidence,
                    "{rt:?} lost classification_confidence"
                );
            }
        }
    }

    /// The on-disk spelling of every relation type, frozen.
    ///
    /// If this test fails, the exchange format changed and every record log ever written is
    /// orphaned. It is not a style check.
    #[test]
    fn the_wire_vocabulary_is_frozen() {
        const EXPECTED: [&str; 17] = [
            "DerivesFrom", "Contradicts", "Exemplifies", "Tension", "Subsumes", "Enables",
            "Supports", "Explains", "Extends", "Qualifies", "Contrasts", "Motivates",
            "Necessitates", "Operationalizes", "Reframes", "Completes", "Independent",
        ];
        for (rt, want) in RelationType::ALL.iter().zip(EXPECTED) {
            assert_eq!(rt.wire_str(), want, "ON-DISK FORMAT CHANGED for {rt:?}");
        }
        assert_eq!(RelationType::ALL.len(), 17, "a variant was added without a wire spelling");
    }

    /// Tripwire: serde must still agree with the wire format.
    ///
    /// The two are interchangeable TODAY, which is what makes `wire_str` backward compatible.
    /// `primitives::RelationType` in this repo already carries `#[serde(rename_all)]`, so the day
    /// someone adds one here is the day these two diverge — and because exchange JSON is not hash
    /// input, no hash test would notice.
    #[test]
    fn serde_has_not_drifted_from_the_wire_format() {
        for rt in RelationType::ALL {
            let via_serde = serde_json::to_value(&rt).unwrap();
            assert_eq!(
                via_serde,
                serde_json::json!(rt.wire_str()),
                "serde representation of {rt:?} no longer matches the wire format"
            );
        }
    }

    /// The reader must accept everything the writer can emit — the property the 6-arm match broke.
    #[test]
    fn the_reader_is_never_narrower_than_the_writer() {
        for rt in RelationType::ALL {
            assert_eq!(RelationType::from_wire_str(rt.wire_str()), Some(rt.clone()));
            assert_eq!(RelationType::from_wire_str(rt.canonical_str()), Some(rt.clone()));
        }
        assert_eq!(RelationType::from_wire_str("NotAThing"), None);
    }

    /// A relation with NO provenance must export byte-identically to before the fields were
    /// carried — the backward-compatibility fence for every log already on disk.
    #[test]
    fn provenance_none_omits_the_keys_entirely() {
        for rt in RelationType::ALL {
            let rel = Relation::new(ConceptId::new(), ConceptId::new(), rt.clone(), 1.0);
            let j = relation_to_json(&rel);
            let obj = j.as_object().unwrap();
            assert!(!obj.contains_key("source_document"), "{rt:?} emitted a null source_document");
            assert!(
                !obj.contains_key("classification_confidence"),
                "{rt:?} emitted a null classification_confidence"
            );
            assert_eq!(obj.len(), 6, "{rt:?} export gained or lost a key");
        }
    }

    // ── import-side referential integrity ──

    fn ictx(prev: Hash) -> crate::operations::ApplyContext {
        crate::operations::ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: prev,
            timestamp: Some(
                chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                    .unwrap()
                    .with_timezone(&chrono::Utc),
            ),
        }
    }

    /// The anti-regression test that matters MORE than the rejections: import must never refuse a
    /// state the operator itself can produce.
    ///
    /// Includes two shapes that look corrupt and are not: a post-Merge state has DerivesFrom edges
    /// pointing at `Superseded` concepts, and `apply_restructure` validates the tree but not its
    /// `concept_refs`, so a dangling structure ref is reachable through `apply()` today. Enforcing
    /// either would reject the operator's own output.
    #[test]
    fn import_accepts_every_state_the_operator_can_produce() {
        let z = Hash::zero();
        let mut cases: Vec<(&str, KnowledgeState)> = vec![];

        // Merge: sources go Superseded, DerivesFrom points at them.
        let mut st = KnowledgeState::new();
        let (a, b) = (Concept::new("alpha", "da"), Concept::new("beta", "db"));
        let (ai, bi) = (a.id.clone(), b.id.clone());
        for c in [a, b] {
            st = st.apply(&EvolutionOperation::Assert { concept: c }, &ictx(z.clone())).unwrap().0;
        }
        let merged = st
            .apply(
                &EvolutionOperation::Merge {
                    concept_ids: vec![ai.clone(), bi.clone()],
                    merged_term: "alphabeta".into(),
                    merged_definition: "m".into(),
                    evidence: vec![],
                },
                &ictx(z.clone()),
            )
            .unwrap()
            .0;
        cases.push(("post-Merge", merged.clone()));

        // Merge then Split — of the MERGED concept, since Merge leaves its sources Superseded and
        // only Active concepts can be split.
        let merged_id = merged
            .concepts
            .values()
            .find(|c| c.term == "alphabeta")
            .map(|c| c.id.clone())
            .expect("merged concept exists");
        let split = merged
            .apply(
                &EvolutionOperation::Split {
                    concept_id: merged_id,
                    new_concepts: vec![("x".into(), "dx".into()), ("y".into(), "dy".into())],
                    evidence: vec![],
                },
                &ictx(z.clone()),
            )
            .unwrap()
            .0;
        cases.push(("Merge then Split", split));

        // Retract cascades its relations away.
        let mut st2 = KnowledgeState::new();
        let p = Concept::new("premise", "axiom");
        let pid = p.id.clone();
        st2 = st2.apply(&EvolutionOperation::Assert { concept: p }, &ictx(z.clone())).unwrap().0;
        let q = Concept::new("theorem", "follows");
        let qid = q.id.clone();
        st2 = st2.apply(&EvolutionOperation::Assert { concept: q }, &ictx(z.clone())).unwrap().0;
        st2 = st2
            .apply(
                &EvolutionOperation::Relate {
                    relation: Relation::new(qid, pid.clone(), RelationType::DerivesFrom, 1.0),
                },
                &ictx(z.clone()),
            )
            .unwrap()
            .0;
        let retracted = st2
            .apply(
                &EvolutionOperation::Retract {
                    concept_id: pid,
                    reason: RetractionReason::UserExplicit,
                },
                &ictx(z.clone()),
            )
            .unwrap()
            .0;
        cases.push(("post-Retract", retracted));

        // Active + Superseded sharing a term is legal.
        let mut st3 = merged.clone();
        if let Some(c) = st3.concepts.get_mut(&bi) {
            c.status = ConceptStatus::Superseded;
        }
        let dup = Concept::new("beta", "a second, active beta");
        st3.concepts.insert(dup.id.clone(), dup);
        st3.invalidate_canon();
        st3.state_hash = serialization::state_hash(&st3);
        cases.push(("Active + Superseded share a term", st3));

        // A Restructure whose concept_refs dangle — apply() permits this today.
        let mut st4 = KnowledgeState::new();
        let node = StructureNode {
            id: StructureNodeId::new(),
            title: "orphan".into(),
            node_type: "section".into(),
            parent: None,
            position: 0,
            content_hash: Hash::zero(),
            concept_refs: vec![ConceptId::new()],
        };
        st4.structure.insert(node.id.clone(), node);
        st4.invalidate_canon();
        st4.state_hash = serialization::state_hash(&st4);
        cases.push(("dangling structure concept_ref (apply permits it)", st4));

        for (name, state) in cases {
            state_from_json(&state_to_json(&state))
                .unwrap_or_else(|e| panic!("import REJECTED a legitimate state [{name}]: {e}"));
        }
    }

    /// And it must reject what `apply()` refuses.
    #[test]
    fn import_rejects_what_the_operator_would_refuse() {
        let base = || {
            let mut st = KnowledgeState::new();
            let (a, b) = (Concept::new("alpha", "da"), Concept::new("beta", "db"));
            let (ai, bi) = (a.id.clone(), b.id.clone());
            st.concepts.insert(ai.clone(), a);
            st.concepts.insert(bi.clone(), b);
            (st, ai, bi)
        };

        // dangling to_concept
        let (mut s1, a1, _) = base();
        let r = Relation::new(a1, ConceptId::new(), RelationType::DerivesFrom, 1.0);
        s1.relations.insert(r.id.clone(), r);
        assert!(state_from_json(&state_to_json(&s1)).is_err(), "dangling endpoint accepted");

        // injected cycle a -> b -> a
        let (mut s2, a2, b2) = base();
        for (f, t) in [(a2.clone(), b2.clone()), (b2, a2)] {
            let r = Relation::new(f, t, RelationType::DerivesFrom, 1.0);
            s2.relations.insert(r.id.clone(), r);
        }
        assert!(state_from_json(&state_to_json(&s2)).is_err(), "DerivesFrom cycle accepted");

        // self-loop
        let (mut s3, a3, _) = base();
        let r = Relation::new(a3.clone(), a3, RelationType::DerivesFrom, 1.0);
        s3.relations.insert(r.id.clone(), r);
        assert!(state_from_json(&state_to_json(&s3)).is_err(), "self-loop accepted");

        // two Active concepts sharing a normalized term (differing only by trim + case)
        let (mut s4, _, _) = base();
        let clash = Concept::new("  ALPHA  ", "a rival alpha");
        s4.concepts.insert(clash.id.clone(), clash);
        assert!(
            state_from_json(&state_to_json(&s4)).is_err(),
            "two Active concepts with the same normalized term accepted"
        );
    }

    /// The cycle walk must survive a hostile depth rather than overflow the stack — the reason it
    /// is iterative. 50k edges is far past what a recursive DFS survives in a test thread.
    #[test]
    fn import_survives_a_very_deep_derives_chain() {
        let mut st = KnowledgeState::new();
        let mut ids = vec![];
        for i in 0..50_000u32 {
            let c = Concept::new(format!("c{i}"), "d");
            ids.push(c.id.clone());
            st.concepts.insert(c.id.clone(), c);
        }
        for w in ids.windows(2) {
            let r = Relation::new(w[1].clone(), w[0].clone(), RelationType::DerivesFrom, 1.0);
            st.relations.insert(r.id.clone(), r);
        }
        st.state_hash = serialization::state_hash(&st);
        assert!(state_from_json(&state_to_json(&st)).is_ok(), "deep chain rejected or crashed");
    }
}
