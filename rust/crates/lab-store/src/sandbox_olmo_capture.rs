/// Manager-selected coordinates for a single receive. The current stopped
/// checkpoint on a later recovery may differ from these original coordinates.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InspectorCaptureOrigin {
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub paged_reader: Option<PagedReader>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub archive_reader:Option<PagedReader>,
    pub plan_sha256: String,
    pub selection_sha256: String,
    pub sender_config_sha256: String,
    pub before_private_journal_sha256: String,
    pub before_private_publications: u64,
    /// Kernel-examined PID, UID, GID, and process start ticks of the issuing sender.
    pub sender_peer: [u64;4],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InspectorFrame {
    schema: String,
    intent_sha256: String,
    origin: InspectorCaptureOrigin,
    peer: [u64;4],
    permit_end_unix: u64,
    query: Value,
    query_sha256: String,
    receive_monotonic_ns: u64,
    response: ObjectRef,
}

mod inspector_capture {
    use super::*;
    pub(super) const DESCRIPTOR_MAX: usize = 4096;
    pub(super) const INTENT_MAX: usize = 2048;
    const MAX_SUFFIX: usize = 12;

    pub(super) fn intent(s:&Source) -> Result<Vec<u8>,LabError> {
        if s.stage.role != olmo::Role::Inspector || s.public_inspector.is_none() {
            return Err(invalid("Original public inspector required for capture"));
        }
        let bytes = lab_core::canonical_record_bytes(&json!({
            "schema":"olmo-original-inspector-capture-intent/1","stage":s.stage,"sequence":s.sequence,
            "generation":s.generation,"sandbox":s.sandbox,"ack_sha256":s.create_sha,
            "deployment_sha256":s.deployment_sha,"sender_release_sha256":s.sender_sha
        }))?;
        if bytes.len() > INTENT_MAX {return Err(invalid("Inspector capture intent exceeds bound"));}
        Ok(bytes)
    }

    pub(super) fn suffix(private:&ArtifactStore,o:&InspectorCaptureOrigin) -> Result<Vec<lab_artifacts::ArtifactRef>,LabError> {
        for pin in [&o.plan_sha256,&o.selection_sha256,&o.sender_config_sha256,&o.before_private_journal_sha256] {
            lab_core::validate_digest(pin)?;
        }
        private.preparation_publications_since(&o.before_private_journal_sha256,
            o.before_private_publications,MAX_SUFFIX).map_err(|_|invalid("Inspector capture journal differs from its original cut"))
    }

    pub(super) fn begin(private:&ArtifactStore,expected:&[u8],o:&InspectorCaptureOrigin)->Result<(),LabError> {
        if !suffix(private,o)?.is_empty() {
            return Err(invalid("Inspector capture already has an obligation; use offline recovery"));
        }
        let id=sagrada_lab::sha256(expected);
        match private.read(&id) {
            Err(lab_artifacts::Error::Missing)=>(),
            Ok(_)=>return Err(invalid("Original inspector capture intent already exists; use offline recovery")),
            Err(e)=>return Err(storage(e)),
        }
        let status=private.partitioned_publication_status().map_err(storage)?;
        let remaining_bytes=status.plan.preparation_growth.maximum_payload_bytes
            .checked_sub(status.preparation_charged.maximum_payload_bytes).ok_or_else(||invalid("Invalid capture byte allowance"))?;
        let remaining_files=status.plan.preparation_growth.maximum_files
            .checked_sub(status.preparation_charged.maximum_files).ok_or_else(||invalid("Invalid capture file allowance"))?;
        // Intent, atomic full-frame capsule, then the five normal readback objects.
        // The canonical readback journal keeps its original independent response reference.
        let maximum = INTENT_MAX + DESCRIPTOR_MAX + 4 + 2*(super::super::MAX_FRAME + 4)
            + 4096 + 65536 + 1024*1024 + 4096;
        if remaining_files < 14 || remaining_bytes < (2*maximum) as u64 {
            return Err(invalid("Private storage allowance cannot retain one complete inspector exchange"));
        }
        private.put(expected).map_err(storage)?;
        Ok(())
    }

    pub(super) fn publish(private:&ArtifactStore,intent:&[u8],o:&InspectorCaptureOrigin,peer:[u64;4],
        until:u64,query:&[u8],response:&[u8],received:u64)->Result<ObjectRef,LabError>{
        if response.is_empty() || response.len()>super::super::MAX_FRAME+4 || query.len()>4096 || peer!=o.sender_peer {
            return Err(invalid("Inspector response capture exceeds frame bound"));
        }
        let id=sagrada_lab::sha256(intent);
        let rows=suffix(private,o)?;
        if rows.len()!=1 || rows[0].sha256!=id || rows[0].bytes!=intent.len() as u64 || private.read(&id).map_err(storage)?!=intent {
            return Err(invalid("Inspector capture lost exclusive ownership of its publication sequence"));
        }
        let frame=InspectorFrame {schema:o.frame_schema()?.into(),intent_sha256:id,origin:o.clone(),
            peer,permit_end_unix:until,query:lab_core::decode_record_json(query)?,query_sha256:sagrada_lab::sha256(query),
            receive_monotonic_ns:received,response:ObjectRef{sha256:sagrada_lab::sha256(response),size_bytes:response.len() as u64}};
        let metadata=lab_core::canonical_record_bytes(&serde_json::to_value(&frame).map_err(storage)?)?;
        if metadata.len()>DESCRIPTOR_MAX {return Err(invalid("Inspector response descriptor exceeds bound"));}
        let capsule=[(metadata.len() as u32).to_be_bytes().as_slice(),metadata.as_slice(),response].concat();
        match private.read(&sagrada_lab::sha256(&capsule)) {
            Err(lab_artifacts::Error::Missing)=>(),
            Ok(_)=>return Err(invalid("Inspector frame capsule already exists outside this recording")),
            Err(e)=>return Err(storage(e)),
        }
        let published=private.put(&capsule).map_err(storage)?;
        // Optional public projection. The verified private journal remains the recovery locator
        // even if journald is unavailable or the process exits before printing.
        if let Ok(mut summary)=lab_core::canonical_record_bytes(&json!({
            "schema":"olmo-original-inspector-frame-captured/1",
            "attempt_id":frame.query["attempt_id"],"intent_sha256":frame.intent_sha256,
            "capsule_sha256":published.sha256,"frame_sha256":frame.response.sha256,
            "frame_bytes":frame.response.size_bytes,"capture_status":"frame_retained"
        })) {
            use std::io::Write;
            summary.push(b'\n');
            let _=std::io::stderr().lock().write_all(&summary);
        }
        Ok(pin(&capsule))
    }

    pub(super) fn load(private:&ArtifactStore,s:&Source,o:&InspectorCaptureOrigin)->Result<(Vec<u8>,Vec<u8>,u64),LabError>{
        let expected=capture_intent(s,o)?;
        let id=sagrada_lab::sha256(&expected);
        let rows=suffix(private,o)?;
        if rows.len()<2 || rows[0].sha256!=id || rows[0].bytes!=expected.len() as u64
            || private.read(&id).map_err(storage)?!=expected ||
            rows[1].bytes>(4+DESCRIPTOR_MAX+super::super::MAX_FRAME+4) as u64 {
            return Err(invalid("No complete original inspector capture at the enrolled journal cut"));
        }
        let capsule=private.read(&rows[1].sha256).map_err(|_|invalid("Charged inspector frame capsule missing or unreadable; preserve the obligation"))?;
        if capsule.len() as u64!=rows[1].bytes {return Err(invalid("Inspector capture capsule size differs"));}
        let (size,body)=capsule.split_at_checked(4).ok_or_else(||invalid("Inspector capture capsule has no header"))?;
        let count=u32::from_be_bytes(size.try_into().unwrap()) as usize;
        if count==0 || count>DESCRIPTOR_MAX {return Err(invalid("Inspector capsule descriptor exceeds bound"));}
        let (raw,response)=body.split_at_checked(count).ok_or_else(||invalid("Inspector capsule descriptor incomplete"))?;
        let v=lab_core::decode_record_json(raw)?;
        if lab_core::canonical_record_bytes(&v)?.as_slice()!=raw{return Err(invalid("Inspector capture descriptor encoding differs"));}
        let d:InspectorFrame=serde_json::from_value(v).map_err(|_|invalid("Invalid inspector capture descriptor"))?;
        let query=lab_core::canonical_record_bytes(&d.query)?;
        let deadline=d.query["deadline_monotonic_ns"].as_u64().ok_or_else(||invalid("Missing captured deadline"))?;
        if d.schema!=o.frame_schema()? || d.intent_sha256!=id || &d.origin!=o ||
            d.peer!=o.sender_peer || d.peer[0]<2 || d.peer[1]==0 || d.peer[2]==0 || d.peer[3]==0 || d.permit_end_unix==0 ||
            query!=s.query(deadline)? || d.query_sha256!=sagrada_lab::sha256(&query) ||
            d.receive_monotonic_ns==0 || d.receive_monotonic_ns>=deadline ||
            d.response.size_bytes==0 || d.response.size_bytes!=response.len() as u64 ||
            d.response.size_bytes> (super::super::MAX_FRAME+4) as u64 ||
            d.response.sha256!=sagrada_lab::sha256(response) {
            return Err(invalid("Inspector capture does not match the original checked receive"));
        }
        Ok((query,response.to_vec(),d.receive_monotonic_ns))
    }
}

#[cfg(target_os="linux")]
impl Store {
    pub fn paused_inspector_capture_count(&self)->Result<u64,LabError>{
        self.private_artifacts.partitioned_publication_status().map(|s|s.publication_attempts).map_err(storage)
    }

    /// No socket, service lookup, permit callback, network or dispatch capability.
    pub fn restore_paused_inspector_capture(&mut self,attempt:&str,o:&InspectorCaptureOrigin)->Result<crate::Receipt,LabError>{
        let s=source(&SqlReader(&self.connection),&self.private_artifacts,&self.private_archives,attempt)?;
        if s.stage.role!=olmo::Role::Inspector || s.public_inspector.is_none() {
            return Err(invalid("Original inspector required for offline recovery"));
        }
        let command_id=format!("olmo-readback-{}",sagrada_lab::sha256(s.stage.consumption_command_id.as_bytes()));
        if let Some(receipt)=self.receipt(&command_id)? {
            return self.publish_collected_olmo_result(&s,receipt);
        }
        let (query,response,observed)=inspector_capture::load(&self.private_artifacts,&s,o)?;
        if o.protocol()?>1 {
            o.original_history(&self.private_artifacts,&s)?;
            let rows=inspector_capture::suffix(&self.private_artifacts,o)?;
            let row=rows.get(1).ok_or_else(||invalid("Missing paid observation capsule"))?;
            let proof=PagedProof{origin:o.clone(),capsule:ObjectRef{sha256:row.sha256.clone(),size_bytes:row.bytes}};
            self.finish_selected_olmo_readback(s,query,response,observed,Some(proof))
        }else{self.finish_original_olmo_readback(s,query,response,observed)}
    }
}

#[cfg(test)]
mod olmo_capture_tests {
    use super::*;
    use lab_artifacts::{PartitionedPublicationPlanV2, PublicationLimits};
    use std::path::Path;

    fn source_for_test() -> Source {
        let (selected, _) = public_inspector::Selection::generated_create();
        Source { archive_reader_sha:None,paged_reader_sha:None,public_inspector:Some(selected),stage:olmo::StageUse{activation_id:"a".repeat(64),
            campaign_sha256:"b".repeat(64),role:olmo::Role::Inspector,execution_id:"execution".into(),
            attempt_id:"attempt".into(),worker_id:"worker".into(),consumption_command_id:"olmo-probe-start-attempt".into(),
            request_sha256:olmo::PROBE.into()}, sequence:7,generation:"fixture".into(),deployment_sha:"d".repeat(64),
            sender_sha:"e".repeat(64),workspace:"ac-fixture".into(),name:"fixture".into(),client_reference:"f".repeat(64),
            sandbox:"sb-original".into(),create_app:Some("ap-test".into()),create_sha:"0".repeat(64),
            gpu:"A100".into(),publication_volume:"vo-fixture".into() }
    }

    fn store(path:&Path, files:u64, preexisting:Option<&[u8]>) -> (ArtifactStore,InspectorCaptureOrigin) {
        let a=ArtifactStore::create(path).unwrap();
        let base=PublicationLimits{maximum_files:4,maximum_payload_bytes:4096};
        a.install_partitioned_publication_allowance_v2(&PartitionedPublicationPlanV2{
            allocation_identity_sha256:"a".repeat(64),baseline_ceiling:base,
            preparation_growth:PublicationLimits{maximum_files:files,maximum_payload_bytes:32*1024*1024},
            old_collection_growth:base,new_lifecycle_growth:base,
        }).unwrap();
        if let Some(bytes)=preexisting { a.put(bytes).unwrap(); }
        let bytes=std::fs::read(path.join(".sagrada-publication-allowance-v2")).unwrap();
        let count=a.partitioned_publication_status().unwrap().publication_attempts;
        (a,InspectorCaptureOrigin{archive_reader:None,paged_reader:None,plan_sha256:"1".repeat(64),selection_sha256:"2".repeat(64),
            sender_config_sha256:"3".repeat(64),before_private_journal_sha256:sagrada_lab::sha256(&bytes),
            before_private_publications:count,sender_peer:[111,999,11001,2181]})
    }

    #[test]
    fn olmo_capture_restart_dedup_and_source_binding() {
        let dir=tempfile::tempdir().unwrap();
        let s=source_for_test();
        let q=s.query(10_000).unwrap();
        let frame=b"\0\0\0\x12uninterpreted-frame";
        let i=inspector_capture::intent(&s).unwrap();
        for (name,existing) in [("fresh",None),("identical-preexisting",Some(frame.as_slice()))] {
            let path=dir.path().join(name);
            let (a,o)=store(&path,64,existing);
            assert!(inspector_capture::load(&a,&s,&o).is_err());
            inspector_capture::begin(&a,&i,&o).unwrap();
            assert!(inspector_capture::begin(&a,&i,&o).is_err());
            assert!(inspector_capture::load(&a,&s,&o).is_err());
            let mut other=o.sender_peer; other[0]+=1;
            assert!(inspector_capture::publish(&a,&i,&o,other,1000,&q,frame,9000).is_err());
            inspector_capture::publish(&a,&i,&o,o.sender_peer,1000,&q,frame,9000).unwrap();
            assert!(inspector_capture::publish(&a,&i,&o,o.sender_peer,1000,&q,frame,9000).is_err());
            let status=a.partitioned_publication_status().unwrap();
            drop(a);
            let reopened=ArtifactStore::open(&path).unwrap();
            for _ in 0..2 {
                let (query,observed,received)=inspector_capture::load(&reopened,&s,&o).unwrap();
                assert_eq!((query.as_slice(),observed.as_slice(),received),(q.as_slice(),frame.as_slice(),9000));
                assert!(verify(&s,&q,&observed,received).is_err());
            }
            let mut swapped=o.clone(); swapped.sender_config_sha256="4".repeat(64);
            assert!(inspector_capture::load(&reopened,&s,&swapped).is_err());
            let mut bad=o.clone(); bad.before_private_journal_sha256="9".repeat(64);
            assert!(inspector_capture::load(&reopened,&s,&bad).is_err());
            assert_eq!(status,reopened.partitioned_publication_status().unwrap());
            assert_eq!(status.publication_attempts-o.before_private_publications,2);
            // Simulate the real CAS charging its journal before a failed capsule write.
            let suffix=reopened.preparation_publications_since(&o.before_private_journal_sha256,o.before_private_publications,12).unwrap();
            std::fs::remove_file(path.join(&suffix[1].sha256)).unwrap();
            assert!(inspector_capture::load(&reopened,&s,&o).is_err());
            assert!(inspector_capture::begin(&reopened,&i,&o).is_err());
        }
    }

    #[test]
    fn olmo_capture_insufficient_space_emits_no_intent() {
        let dir=tempfile::tempdir().unwrap();
        let (a,o)=store(&dir.path().join("limited"),12,None);
        let i=inspector_capture::intent(&source_for_test()).unwrap();
        assert!(inspector_capture::begin(&a,&i,&o).is_err());
        assert_eq!(a.partitioned_publication_status().unwrap().publication_attempts,0);
        assert!(matches!(a.read(&sagrada_lab::sha256(&i)),Err(lab_artifacts::Error::Missing)));
    }
}
