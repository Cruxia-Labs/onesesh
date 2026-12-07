use super::*;
use base64::{engine::general_purpose::STANDARD,Engine};

fn fixture()->Value {
    let raw=include_bytes!("archive-sdk-specimen.json");
    assert_eq!(sagrada_lab::sha256(raw),"eb0e602eee2a1dd7616577e5a0f0d4cb8393a8416281275b5eb09f5fab44bab6");
    serde_json::from_slice(raw).unwrap()
}

fn body(operation:&Value,fd:u8)->Result<Vec<u8>,LabError>{
    archive_wire::output(&serde_json::from_value(operation.clone()).unwrap(),TASK,fd)
}
fn object(raw:&[u8])->Value{
    json!({"sha256":sagrada_lab::sha256(raw),"raw_base64":STANDARD.encode(raw),"size_bytes":raw.len()})
}
fn raw(v:&Value)->Vec<u8>{STANDARD.decode(v["raw_base64"].as_str().unwrap()).unwrap()}

#[test] fn archive_exact_unary_filters_and_retained_complete_outputs(){
    let x=fixture();
    for (name,fd,len,hash,req) in [
        ("stderr",2,130,"d689a845bbc2b6d8c42071f29e584d6dcf3439ccb8590231577a2db25c809b4e","ce7ba344f8b8ae031fec6e229fa4bd4d48411487f717652ea40b42689ac2ec9b"),
        ("stdout",1,2569,"8b50c19f18a2d267fb51b9f48f424cc050620edda8c15e52fd2dc91de80a6d62","d2c3f43ecd5b31834e5d13b339ca094524a2b04d330ca722884e0b35ac3190b0")
    ] {
        let out=body(&x[name],fd).unwrap();
        assert_eq!((out.len(),sagrada_lab::sha256(&out)),(len,hash.into()));
        assert_eq!(x[name]["request"]["sha256"],req);
        assert_eq!(out.last(),Some(&b'\n'));
        assert!(body(&x[name],3-fd).is_err());
    }
}

#[test] fn archive_truncated_replaced_and_cross_task_rows_cannot_satisfy_results(){
    let x=fixture();let original=&x["stdout"];
    let r=raw(&original["response"]);let mut payload=r.as_slice();
    let (1,stdout::Field::Bytes(batch))=stdout::field(&mut payload).unwrap() else {panic!()};
    assert!(payload.is_empty());
    let mut wrapped=original.clone();
    for duplicate in [r.clone(),Vec::new()] {
        let b=[duplicate.as_slice(),duplicate.as_slice()].concat();
        wrapped["response"]=object(&b);wrapped["response_size"]=json!(b.len());
        assert!(body(&wrapped,1).is_err());
    }
    let mut wrong=original.clone();
    let other=x["stderr"]["request"].clone();wrong["request"]=other;assert!(body(&wrong,1).is_err());
    let mut substitutions=vec![(TASK.as_bytes().to_vec(),vec![b'x';TASK.len()]),(b"cuda".to_vec(),b"xxxx".to_vec())];
    for (needle,change) in substitutions.drain(..) {
        let pos=r.windows(needle.len()).position(|v|v==needle).unwrap();
        let mut b=r.clone();b[pos..pos+change.len()].copy_from_slice(&change);
        wrapped["response"]=object(&b);wrapped["response_size"]=json!(b.len());
        assert!(body(&wrapped,1).is_err());
    }
    // Injecting streaming status into a unary historical response is refused.
    let mut extra=batch.to_vec();extra.extend([0x70,1]);
    let mut b=vec![];super::super::proto_bytes(&mut b,1,&extra);
    wrapped["response"]=object(&b);wrapped["response_size"]=json!(b.len());
    assert!(body(&wrapped,1).is_err());
}

#[test] fn archive_row_optional_container_fields_are_checked_against_its_task() {
    fn alter(original:&Value,mode:usize)->Value {
        let raw=raw(&original["response"]);
        let mut envelope=raw.as_slice();
        let (1,stdout::Field::Bytes(mut batch))=stdout::field(&mut envelope).unwrap() else{panic!()};
        assert!(envelope.is_empty());
        let mut rebuilt=Vec::new();
        while !batch.is_empty() {
            let before=batch;
            let field=stdout::field(&mut batch).unwrap();
            if let (2,stdout::Field::Bytes(mut row))=field{
                let mut item=Vec::new();
                while !row.is_empty(){
                    let initial=row;
                    let (tag,_)=stdout::field(&mut row).unwrap();
                    match tag{
                        13|14 if mode==0=>{},
                        13 if mode==1=>super::super::proto_bytes(&mut item,tag,b"ta-foreign"),
                        14 if mode==2=>super::super::proto_bytes(&mut item,tag,b"unrelated"),
                        _=>item.extend_from_slice(&initial[..initial.len()-row.len()]),
                    }
                }
                super::super::proto_bytes(&mut rebuilt,2,&item);
            }else{rebuilt.extend_from_slice(&before[..before.len()-batch.len()]);}
        }
        let mut res=Vec::new();super::super::proto_bytes(&mut res,1,&rebuilt);
        let mut op=original.clone();op["response"]=object(&res);op["response_size"]=json!(res.len());op
    }
    let x=fixture();
    for (n,fd) in [("stdout",1),("stderr",2)]{
        assert_eq!(body(&alter(&x[n],0),fd).unwrap(),body(&x[n],fd).unwrap());
        assert!(body(&alter(&x[n],1),fd).is_err());
        assert!(body(&alter(&x[n],2),fd).is_err());
    }
}
