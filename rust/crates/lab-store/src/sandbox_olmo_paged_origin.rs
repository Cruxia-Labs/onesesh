const PREVIOUS_CAPSULE: &str = "d125de63ac7de572aa682343d354ed0b4dd0b716d9738a2d9702e50c37071fec";
const PREVIOUS_INTENT: &str = "a497895ce6cd557cf0a9da71734ebc23523a4c9eef7632e15ee475590175fe6a";
const PREVIOUS_FRAME: &str = "9bcdbe03a0e1fee03bb41a468b5f3030df77565eb21237a6876137a59cd1cc8c";
const BEFORE_PAGED: &str = "b28211ca5fed0e028b81f4588ca4b11a40b8612fbdf174775ed446710cb74337";
const ATTEMPT: &str = "attempt_e05d964a718c4d0a4947cf2a7db4f900";
const TASK: &str = "ta-01M8S0SHATW6F607XMSYQZSG6S";
const OLD_MAP: &str = "8289fdbfbefa19dbab1a5aac94acbe7497f59286ef1ca41a00e2b2bf9c8e9c9d";
const NEW_MAP: &str = "bda368fba18a92d21e4f2cf98f65422b9b06827b500e23f8339cab7c7d3f6af3";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PagedReader {
    pub original_sender_release_sha256: String,
    pub reader_release_sha256: String,
    pub previous_capsule_sha256: String,
    pub previous_intent_sha256: String,
}

fn possible_reader(source: &Value) -> Result<Option<String>, LabError> {
    possible_reader_from_map(source,include_bytes!("paged-reader-sources.json"),NEW_MAP)
}
fn possible_reader_from_map(source:&Value,files_raw:&[u8],target:&str)->Result<Option<String>,LabError>{
    if sagrada_lab::sha256(&lab_core::canonical_record_bytes(&source["sender_sources"])?) != OLD_MAP {
        return Ok(None);
    }
    let interp = |id: &str| format!("/opt/research-lab-olmo-senders/{id}/bin/python3.12");
    if source["interpreter_path"] != interp(OLD_MAP) {return Ok(None);}
    let mut reader = source.clone();
    let files = lab_core::decode_record_json(files_raw)?;
    if sagrada_lab::sha256(&lab_core::canonical_record_bytes(&files)?) != target {
        return Err(invalid("Paged reader build manifest differs"));
    }
    reader["sender_sources"] = files;
    reader["interpreter_path"] = json!(interp(target));
    Ok(Some(sagrada_lab::sha256(&lab_core::canonical_record_bytes(&reader)?)))
}

impl PagedReader {
    fn check(&self, s: &Source) -> Result<(), LabError> {
        if s.stage.role != olmo::Role::Inspector || s.public_inspector.is_none() || s.stage.attempt_id!=ATTEMPT ||
            s.sequence!=1446 || s.sandbox!="sb-bzV9ENKaE8nQsvo3MVW5BV" ||
            s.sender_sha!=self.original_sender_release_sha256 ||
            s.sender_sha!="7e2717383e750462723c0567e324964d7c8426c9857b0dccc881acfe5f2a13ab" ||
            s.paged_reader_sha.as_ref()!=Some(&self.reader_release_sha256) ||
            self.reader_release_sha256==s.sender_sha ||
            self.previous_capsule_sha256!=PREVIOUS_CAPSULE || self.previous_intent_sha256!=PREVIOUS_INTENT {
            return Err(invalid("Paged reader differs from the approved original inspector"));
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PagedProof {
    origin: InspectorCaptureOrigin,
    capsule: ObjectRef,
}

fn split_capsule(raw:&[u8]) -> Result<(InspectorFrame,&[u8]),LabError> {
    let bad=||invalid("Invalid inspector capsule");
    let (len, body)=raw.split_at_checked(4).ok_or_else(bad)?;
    let n=u32::from_be_bytes(len.try_into().unwrap()) as usize;
    if n==0 || n>inspector_capture::DESCRIPTOR_MAX {return Err(bad());}
    let (meta, frame)=body.split_at_checked(n).ok_or_else(bad)?;
    let v=lab_core::decode_record_json(meta)?;
    if lab_core::canonical_record_bytes(&v)?.as_slice()!=meta{return Err(bad());}
    let d:InspectorFrame=serde_json::from_value(v).map_err(|_|bad())?;
    if d.response!=pin(frame) || frame.is_empty() || frame.len()>super::MAX_FRAME+4 ||
        d.peer!=d.origin.sender_peer || d.peer[0]<2 || d.peer[1]==0 || d.peer[2]==0 || d.peer[3]==0 ||
        d.permit_end_unix==0 {return Err(bad());}
    Ok((d,frame))
}

fn check_prior(private:&ArtifactStore,s:&Source,r:&PagedReader)->Result<(),LabError>{
    r.check(s)?;
    let legacy=inspector_capture::intent(s)?;
    if sagrada_lab::sha256(&legacy)!=r.previous_intent_sha256 || private.read(PREVIOUS_INTENT).map_err(storage)?!=legacy {
        return Err(invalid("Original inspector capture intent differs"));
    }
    let raw=private.read(PREVIOUS_CAPSULE).map_err(storage)?;
    if sagrada_lab::sha256(&raw)!=r.previous_capsule_sha256 {return Err(invalid("Original incomplete capsule differs"));}
    let (d,frame)=split_capsule(&raw)?;
    let q=lab_core::canonical_record_bytes(&d.query)?;
    let deadline=d.query["deadline_monotonic_ns"].as_u64().ok_or_else(||invalid("Original captured query lacks deadline"))?;
    if d.schema!="olmo-original-inspector-frame/1" || d.intent_sha256!=r.previous_intent_sha256 ||
        d.origin.paged_reader.is_some() || d.origin.before_private_publications!=304 ||
        d.response.sha256!=PREVIOUS_FRAME || q!=s.query(deadline)? || d.query_sha256!=sagrada_lab::sha256(&q) ||
        d.receive_monotonic_ns==0 || d.receive_monotonic_ns>=deadline {
        return Err(invalid("Original incomplete response or attribution differs"));
    }
    let (len,body)=frame.split_at_checked(4).ok_or_else(|| invalid("Invalid original readback"))?;
    let p:IncompleteReply=serde_json::from_slice(body).map_err(storage)?;
    if u32::from_be_bytes(len.try_into().unwrap()) as usize!=body.len() || p.complete ||
        p.schema!="olmo-native-readback-original/1" || p.query_sha256!=d.query_sha256 ||
        !p.account.has_response() || !p.task.has_response() || !p.wait.has_response() || p.stderr.is_some() || p.stdout.is_some() {
        return Err(invalid("Earlier inspector exchange was not the enrolled incomplete read"));
    }
    Ok(())
}

fn capture_intent(s:&Source, origin:&InspectorCaptureOrigin)->Result<Vec<u8>,LabError>{
    if let Some(r)=&origin.archive_reader {return archive_intent(s,origin,r);}
    let Some(reader)=&origin.paged_reader else {return inspector_capture::intent(s)};
    reader.check(s)?;
    if origin.before_private_publications!=306 || origin.before_private_journal_sha256!=BEFORE_PAGED {
        return Err(invalid("Paged capture requires the retained post-incomplete publication cut"));
    }
    // Deliberately excludes the replaceable process, plan and clock. No second read
    // of this enrolled source may take a new permit by changing those coordinates.
    lab_core::canonical_record_bytes(&json!({"schema":"olmo-inspector-paged-capture-intent/2",
        "owner":reader,"attempt":s.stage.attempt_id,"consumption_sequence":s.sequence,
        "deployment_sha256":s.deployment_sha,"before_private_journal_sha256":BEFORE_PAGED}))
}

impl PagedProof {
    fn check(&self,private:&ArtifactStore,s:&Source,query:&[u8],response:&[u8],observed:u64)->Result<(),LabError>{
        if self.origin.protocol()?<2 {return Err(invalid("No independent reader in this capsule"));}
        self.origin.original_history(private,s)?;
        let i=capture_intent(s,&self.origin)?;
        let iid=sagrada_lab::sha256(&i);
        if private.read(&iid).map_err(storage)?!=i {return Err(invalid("Missing paged read intent"));}
        let raw=create::original(private,&self.capsule,4+inspector_capture::DESCRIPTOR_MAX+super::MAX_FRAME+4)?;
        let (d,frame)=split_capsule(&raw)?;
        for pin in [&self.origin.plan_sha256,&self.origin.selection_sha256,&self.origin.sender_config_sha256] {
            lab_core::validate_digest(pin)?;
        }
        if d.schema!=self.origin.frame_schema()? || d.intent_sha256!=iid || d.origin!=self.origin ||
            d.query_sha256!=sagrada_lab::sha256(query) || lab_core::canonical_record_bytes(&d.query)?!=query ||
            observed!=d.receive_monotonic_ns || frame!=response {
            return Err(invalid("Paged receipt differs from original recorded reader exchange"));
        }
        Ok(())
    }
}
