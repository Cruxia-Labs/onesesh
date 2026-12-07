const ARCHIVE_CUT: &str = "2791a4886f090fe5e7e534b084e4df3e4c0f81148a6059d03d46874d2b6f39f3";
const PAGED_INTENT: &str = "aad6dd8da062ae2b52227d88395082e52a8bf059202168c3ec01b7499e98a0e7";
const PAGED_CAPSULE: &str = "4aeb730ccb99cb0fa775f13929508ee57a92e3a6cd8f69f4dfb356c0ee93ea62";
const PAGED_FRAME: &str = "4f8dc1618d896e454aa87b38e418ff9f48f6d29efc246f7735e50c17ed0fb52e";

impl PagedReader {
    fn check_archive(&self,s:&Source)->Result<(),LabError>{
        if s.stage.role!=olmo::Role::Inspector || s.public_inspector.is_none() || s.stage.attempt_id!=ATTEMPT ||
            s.sequence!=1446 || s.sandbox!="sb-bzV9ENKaE8nQsvo3MVW5BV" || s.create_app.as_deref()!=Some(archive_wire::APP) ||
            s.sender_sha!=self.original_sender_release_sha256 || s.sender_sha!="7e2717383e750462723c0567e324964d7c8426c9857b0dccc881acfe5f2a13ab" ||
            s.archive_reader_sha.as_ref()!=Some(&self.reader_release_sha256) || self.reader_release_sha256==s.sender_sha ||
            s.paged_reader_sha.as_ref()==Some(&self.reader_release_sha256) ||
            self.previous_capsule_sha256!=PAGED_CAPSULE || self.previous_intent_sha256!=PAGED_INTENT {
            return Err(invalid("Archive reader differs from the admitted original inspector"));
        }
        Ok(())
    }
}

impl InspectorCaptureOrigin {
    fn protocol(&self)->Result<u8,LabError>{
        match (&self.paged_reader,&self.archive_reader) {
            (None,None)=>Ok(1), (Some(_),None)=>Ok(2), (None,Some(_))=>Ok(3),
            _=>Err(invalid("Collector must select one response protocol"))
        }
    }

    fn frame_schema(&self)->Result<&'static str,LabError>{
        Ok(match self.protocol()? {1=>"olmo-original-inspector-frame/1",2=>"olmo-inspector-paged-frame/2",
            _=>"olmo-inspector-archive-frame/3"})
    }

    fn eligible_for(&self,s:&Source,reader_release:&str)->bool{
        match (&self.paged_reader,&self.archive_reader) {
            (None,None)=>reader_release==s.sender_sha,
            (Some(r),None)=>r.check(s).is_ok() && reader_release==r.reader_release_sha256,
            (None,Some(r))=>r.check_archive(s).is_ok() && reader_release==r.reader_release_sha256,
            _=>false
        }
    }

    fn original_history(&self,private:&ArtifactStore,s:&Source)->Result<(),LabError>{
        match (&self.paged_reader,&self.archive_reader) {
            (None,None)=>Ok(()), (Some(r),None)=>check_prior(private,s,r),
            (None,Some(r))=>check_paged_predecessor(private,s,r),
            _=>Err(invalid("Conflicting collector protocols"))
        }
    }
}

fn archive_intent(s:&Source,o:&InspectorCaptureOrigin,r:&PagedReader)->Result<Vec<u8>,LabError>{
    r.check_archive(s)?;
    if o.paged_reader.is_some() || o.before_private_publications!=308 || o.before_private_journal_sha256!=ARCHIVE_CUT{
        return Err(invalid("Archive capture requires the stopped post-paging journal"));
    }
    lab_core::canonical_record_bytes(&json!({"schema":"olmo-inspector-archive-capture-intent/3",
        "owner":r,"attempt":s.stage.attempt_id,"consumption_sequence":s.sequence,"deployment_sha256":s.deployment_sha,
        "before_private_journal_sha256":ARCHIVE_CUT}))
}

fn check_paged_predecessor(private:&ArtifactStore,s:&Source,r:&PagedReader)->Result<(),LabError>{
    r.check_archive(s)?;
    let capsule=private.read(PAGED_CAPSULE).map_err(storage)?;
    if sagrada_lab::sha256(&capsule)!=PAGED_CAPSULE {return Err(invalid("Changed prior paged capture"));}
    let (d,frame)=split_capsule(&capsule)?;
    if d.origin.protocol()?!=2 || d.intent_sha256!=PAGED_INTENT || d.response.size_bytes!=1815 ||
        d.response.sha256!=PAGED_FRAME || d.schema!="olmo-inspector-paged-frame/2" {
        return Err(invalid("Different prior paged receipt or exchange"));
    }
    let query=lab_core::canonical_record_bytes(&d.query)?;
    let deadline=d.query["deadline_monotonic_ns"].as_u64().ok_or_else(||invalid("Missing prior query deadline"))?;
    if query!=s.query(deadline)? || d.receive_monotonic_ns==0 || d.receive_monotonic_ns>=deadline {
        return Err(invalid("Different prior paged query"));
    }
    // The embedded paged origin recursively verifies the earlier original incomplete
    // capsule. It specifically cannot name another archive predecessor.
    let previous=PagedProof{origin:d.origin,capsule:pin(&capsule)};
    previous.check(private,s,&query,frame,d.receive_monotonic_ns)?;
    let (len,body)=frame.split_at_checked(4).ok_or_else(||invalid("Invalid previous transport"))?;
    if u32::from_be_bytes(len.try_into().unwrap()) as usize!=body.len(){return Err(invalid("Invalid previous transport"));}
    let v:Value=serde_json::from_slice(body).map_err(storage)?;
    if v["complete"]!=false || v["schema"]!="olmo-native-readback-paged/2" ||
       v["query_sha256"]!=d.query_sha256 || v["failure_phase"]!="stderr" || v["failure_detail"]["reason"]!="no_resume_cursor"{
        return Err(invalid("Previous paged exchange is outside this recovery"));
    }
    Ok(())
}

fn exchange_schema(protocol:u8) -> &'static str {match protocol {1=>"olmo-native-readback-exchange/1",2=>"olmo-native-readback-exchange/2",3=>"olmo-native-readback-exchange/3",_=>"unsupported"}}
