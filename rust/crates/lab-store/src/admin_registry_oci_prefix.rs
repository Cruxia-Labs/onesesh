//! Evidence from the corrected sender which stopped after reading the published tag.
//! The distinct digest read and the later positive decision belong to reconciliation.
use super::*;

pub(super) fn completed_prefix(
    get: &impl Fn(&Reference) -> Result<Vec<u8>, LabError>,
    refs: &[Exchange],
    release: &Reference,
    final_packet: &Value,
    manifest: &[u8],
) -> Result<(), LabError> {
    need(refs.len() == 532
        && final_packet["kind"] == "report"
        && final_packet["outcome"] == "unknown"
        && final_packet["readback_candidate"] == false)?;
    let checked_get = |reference: &Reference| {
        let raw = get(reference)?;
        need(raw.len() as u64 == reference.size_bytes
            && registry_policy::hash(&raw) == reference.sha256)?;
        Ok(raw)
    };
    let pairs = verified_pairs(Protocol::Ecr, &checked_get, refs, release, final_packet)?;
    let mut remaining = through_manifest_put(Protocol::Ecr, &pairs, manifest)?;
    let tag = next(&mut remaining)?;
    check_req(tag, "GET", &path(&format!("sha256-{MANIFEST}")),
              json!({"Accept":MEDIA}), 0, &registry_policy::hash(b""))?;
    need(remaining.next().is_none()
        && tag.response.status == 200
        && tag.response.headers.iter().all(|h| !h[0].eq_ignore_ascii_case("docker-content-digest"))
        && header(&tag.response, "content-type")? == MEDIA
        && header(&tag.response, "content-length")? == manifest.len().to_string()
        && tag.body == manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct Corpus {
        raw: BTreeMap<String, Vec<u8>>,
        refs: Vec<Exchange>,
        previous: String,
        release: Reference,
    }

    impl Corpus {
        fn new() -> Self {
            let release = stopped_reference(b"generated accepted release");
            Self { raw: BTreeMap::new(), refs: Vec::new(), previous: release.sha256.clone(), release }
        }

        fn add(&mut self, method: &str, target: &str, headers: Value, size: u64, digest: &str,
               status: u16, response_headers: Value, body: &[u8]) {
            let request = record(&json!({"method":method,"path":target,"headers":headers,
                "body_sha256":digest,"body_bytes":size,"authority":HOST,"previous_sha256":self.previous})).unwrap();
            let req = stopped_reference(&request);
            self.raw.insert(req.sha256.clone(), request);
            let response = record(&json!({"request_sha256":req.sha256,"status":status,"headers":response_headers,
                "body_sha256":registry_policy::hash(body),"body_base64":B64.encode(body)})).unwrap();
            let res = stopped_reference(&response);
            self.previous = res.sha256.clone();
            self.raw.insert(res.sha256.clone(), response);
            self.refs.push(Exchange { request:req, response:res });
        }

        fn report(&self) -> Value {
            json!({"kind":"report","profile":Protocol::Ecr.profile(),"outcome":"unknown",
                "readback_candidate":false,"request_count":self.refs.len(),"last_response_or_release_sha256":self.previous})
        }

        fn check(&self, manifest: &[u8], report: &Value) -> Result<(), LabError> {
            completed_prefix(&|r| self.raw.get(&r.sha256).cloned().ok_or_else(refused),
                             &self.refs, &self.release, report, manifest)
        }
    }

    fn stopped_reference(raw: &[u8]) -> Reference {
        Reference { sha256:registry_policy::hash(raw), size_bytes:raw.len() as u64 }
    }

    fn corpus() -> Corpus {
        let mut c = Corpus::new();
        let manifest = super::super::tests::ORIGINAL_MANIFEST;
        let m: Value = serde_json::from_slice(manifest).unwrap();
        let tag = path(&format!("sha256-{MANIFEST}"));
        let id = format!("sha256:{MANIFEST}");
        let empty = registry_policy::hash(b"");
        let accept = json!({"Accept":MEDIA});
        let binary = json!({"Content-Type":"application/octet-stream"});
        for target in [&tag, &path(&id)] {
            c.add("GET",target,accept.clone(),0,&empty,404,json!([]),br#"{"errors":[{"code":"MANIFEST_UNKNOWN"}]}"#);
        }
        for (i,blob) in std::iter::once(&m["config"]).chain(m["layers"].as_array().unwrap()).enumerate() {
            let digest = blob["digest"].as_str().unwrap();
            let size = blob["size"].as_u64().unwrap();
            let blob_path = format!("{BASE}blobs/{digest}");
            if (1..=4).contains(&i) {
                c.add("HEAD",&blob_path,json!({}),0,&empty,200,json!([["Docker-Content-Digest",digest],["Content-Length",size.to_string()]]),b"");
                continue;
            }
            c.add("HEAD",&blob_path,json!({}),0,&empty,404,json!([]),b"");
            let session_id = format!("fixture-{i}");
            let session = format!("{BASE}blobs/uploads/{session_id}");
            let loc = format!("https://{HOST}{session}");
            c.add("POST",&format!("{BASE}blobs/uploads/"),json!({}),0,&empty,202,json!([["Location",loc]]),b"");
            for offset in (0..size).step_by(8*1024*1024) {
                let part=(size-offset).min(8*1024*1024);
                let end=offset+part-1;
                let part_digest=if part==size { digest.strip_prefix("sha256:").unwrap().to_owned() }
                                else { registry_policy::hash(format!("generated chunk {offset}").as_bytes()) };
                c.add("PATCH",&session,json!({"Content-Type":"application/octet-stream","Content-Range":format!("{offset}-{end}")}),
                      part,&part_digest,201,json!([["Range",format!("0-{end}")],["Content-Length","0"],["Location",loc],
                      ["Docker-Upload-UUID",session_id]]),b"");
            }
            c.add("PUT",&format!("{session}?digest={digest}"),binary.clone(),0,&empty,201,json!([["Docker-Content-Digest",digest]]),b"");
        }
        c.add("PUT",&tag,json!({"Content-Type":MEDIA}),manifest.len() as u64,MANIFEST,201,json!([["Docker-Content-Digest",id]]),b"");
        c.add("GET",&tag,accept,0,&empty,200,json!([["Content-Type",MEDIA],["Content-Length","1661"]]),manifest);
        c
    }

    #[test]
    fn corrected_unknown_prefix_checks_all_532_and_requires_returned_manifest_bytes() {
        let mut c=corpus();
        let manifest=super::super::tests::ORIGINAL_MANIFEST;
        assert_eq!(c.refs.len(),532);
        let report=c.report();
        c.check(manifest,&report).unwrap();
        assert!(c.check(b"different manifest",&report).is_err());
        let mut altered=report.clone();
        altered["profile"]=json!(Protocol::Legacy.profile());
        assert!(c.check(manifest,&altered).is_err());
        let mut altered=report.clone();
        altered["outcome"]=json!("published_readback");
        assert!(c.check(manifest,&altered).is_err());
        let mid=c.refs[200].response.sha256.clone();
        let original=c.raw.insert(mid.clone(),b"changed".to_vec()).unwrap();
        assert!(c.check(manifest,&report).is_err());
        c.raw.insert(mid,original);
        let complete=c.refs.pop().unwrap();
        assert!(c.check(manifest,&c.report()).is_err());
        c.previous=c.refs.last().unwrap().response.sha256.clone();
        let tag=path(&format!("sha256-{MANIFEST}"));
        let empty=registry_policy::hash(b"");
        for (headers,body) in [(json!([["Content-Type",MEDIA],["Content-Length","1661"]]),b"changed".as_slice()),
             (json!([["Content-Type",MEDIA],["Content-Length","1661"],["Docker-Content-Digest","sha256:other"]]),manifest)] {
            c.previous=c.refs.last().unwrap().response.sha256.clone();
            c.add("GET",&tag,json!({"Accept":MEDIA}),0,&empty,200,headers,body);
            assert!(c.check(manifest,&c.report()).is_err());
            c.refs.pop();
        }
        c.refs.push(complete);
        c.previous=c.refs.last().unwrap().response.sha256.clone();
        c.add("GET",&path(&format!("sha256:{MANIFEST}")),json!({"Accept":MEDIA}),0,&empty,200,json!([]),manifest);
        assert!(c.check(manifest,&c.report()).is_err());
    }
}
