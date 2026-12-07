fn corrected_markers(r:&impl StateReader)->Result<Option<String>,LabError>{
    use crate::olmo_path_window::{KIND,OPEN};
    let recorded=r.entity_source_head(&crate::key(KIND,ACT),OPEN)?;
    let current=r.entity_source_head("lab:control",OPEN)?;
    require(current.is_none() || current==recorded,"GPU opening and window have different sources")?;
    Ok(recorded)
}
fn corrected_interval(c:&Envelope,r:&impl StateReader,w:&crate::olmo_path_window::Window,head:&str)->Result<Option<(u64,u64)>,LabError>{
    let campaign=crate::reserved_paid::digest(&w.campaign)?;
    for role in [Role::Parent,Role::Writer,Role::ReadUpdate2,Role::ReadUpdate3]{
        let ids=Ids::for_campaign(role,&campaign)?;
        let p=&c.payload;
        let touches=p["scope_id"]==ids.scope || p["execution_id"]==ids.execution ||
            p["attempt_id"]==ids.attempt || p["worker_id"]==ids.worker;
        if !touches {continue;}
        require(r.entity_source_head("lab:control",crate::olmo_path_window::OPEN)?.as_deref()==Some(head),
            "The funded GPU window is no longer the active opening")?;
        let replica = crate::olmo_recovery::parent_replication::matches(w,role,c)?;
        if let Some(true)=replica { crate::olmo_recovery::parent_replication::verify_origin(r)?; }
        let scope=replica.or(crate::olmo_recovery::parent_scope::matches(w,role,c)?);
        require(match scope {
            Some(ok) => ok && c.expected_head.as_deref()==Some(head),
            None => ids.matches(c,role,&w.id()?,cap(role)),
        },"Incorrect corrected GPU effect identity")?;
        let ctl=crate::required(r,"lab:control")?;
        require(ctl.version==w.previous_control_version+1 && ctl.data==json!({"paused":false}),
            "Corrected GPU admission is paused")?;
        crate::olmo_recovery::eligible(r,&w.campaign,role)?;
        let plan=w.plan(r)?;
        crate::olmo_path_operation::available(r,&plan,&w.campaign)?;
        let (_,a)=activation::require_active(r)?.ok_or_else(||crate::conflict("OLMo activation unavailable"))?;
        let [activation::Capability::Olmo{campaign:old,..}]=a.document.capabilities.as_slice()
            else{return Err(crate::conflict("Different OLMo capability"));};
        let policy=crate::operating_policy::current(r)?.ok_or_else(||crate::conflict("OLMo policy missing"))?;
        let (pointer,mapping,exposure)=crate::exposure::current(r)?.ok_or_else(||crate::conflict("Missing prior exposure"))?;
        require(a.activation_id==ACT && crate::reserved_paid::digest(old)?==CAMPAIGN &&
            a.document.budget_id=="legacy" && a.document.profile==activation::OLMO_PROFILE &&
            policy.activation_sha256==ACT && policy.budget_id=="legacy" && policy.maximum_gpu_jobs==1 &&
            pointer.version==1 && mapping.version==1 && exposure.mapping_sha256==MAPPING,
            "Corrected OLMo scope is detached from source policy or exposure")?;
        check_target(c,r,role,&ids,&w.campaign)?;
        return Ok(Some((w.start_unix_seconds,w.end_unix_seconds)))
    }
    Ok(None)
}
