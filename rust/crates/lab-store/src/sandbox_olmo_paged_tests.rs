use super::*;
use base64::{engine::general_purpose::STANDARD,Engine};

const ORIGINAL_SANDBOX:&str="sb-bzV9ENKaE8nQsvo3MVW5BV";
fn specimen()->Value {
    let raw=include_bytes!("paged-sdk-specimen.json");
    assert_eq!(sagrada_lab::sha256(raw),"1acd7304a58f66301f924af2407a93b107cd1b8712282a820cf04e5c24620a18");
    serde_json::from_slice(raw).unwrap()
}
fn object(bytes:&[u8])->Value {
    json!({"sha256":sagrada_lab::sha256(bytes),"size_bytes":bytes.len(),"raw_base64":STANDARD.encode(bytes)})
}
fn bytes(v:&Value)->Vec<u8>{STANDARD.decode(v["raw_base64"].as_str().unwrap()).unwrap()}
fn output(s:Value,fd:u8)->Result<Vec<u8>,LabError>{
    let p:paged_wire::Pages=serde_json::from_value(s).unwrap();
    paged_wire::output(&p,ORIGINAL_SANDBOX,TASK,fd,if fd==2{65536}else{1048576})
}
#[test]
fn paged_public_sdk_cursors_and_raw_outputs(){
    let packet=specimen();
    assert_eq!(sagrada_lab::sha256(&output(packet["stdout"].clone(),1).unwrap()),
        "8b50c19f18a2d267fb51b9f48f424cc050620edda8c15e52fd2dc91de80a6d62");
    assert_eq!(sagrada_lab::sha256(&output(packet["stderr"].clone(),2).unwrap()),
        "d689a845bbc2b6d8c42071f29e584d6dcf3439ccb8590231577a2db25c809b4e");
    let src=packet["stdout"].clone();
    let mut wrong=src.clone();
    wrong["pages"][1]["request"]=src["pages"][0]["request"].clone();
    assert!(output(wrong,1).is_err());
    let mut truncated=src.clone();
    truncated["pages"][1]["frames"].as_array_mut().unwrap().pop();
    assert!(output(truncated,1).is_err());
    let mut extra=src.clone();
    extra["pages"][1]["frames"].as_array_mut().unwrap().push(object(&[]));
    assert!(output(extra,1).is_err());
    let mut duplicate_cursor=src.clone();
    let sample=src["pages"][0]["frames"].as_array().unwrap().iter()
        .find(|f|bytes(f).len()>200).unwrap().clone();
    duplicate_cursor["pages"][1]["frames"].as_array_mut().unwrap().insert(0,sample.clone());
    assert!(output(duplicate_cursor,1).is_err());
    let mut wrong=src.clone();
    let mut foreign=Vec::new();
    super::super::proto_bytes(&mut foreign,1,b"ta-other");
    wrong["pages"][0]["frames"].as_array_mut().unwrap().insert(0,object(&foreign));
    assert!(output(wrong,1).is_err());
    let mut over=src.clone();
    over["pages"][0]["frames"].as_array_mut().unwrap().extend((0..256).map(|_|object(&[])));
    assert!(output(over,1).is_err());
    assert!(output(src.clone(),2).is_err());
    for invalid_cursor in ["0-0","01-1","1-001","1-18446744073709551616","-1","1-2-3"] {
        let mut frame=Vec::new();
        super::super::proto_bytes(&mut frame,5,invalid_cursor.as_bytes());
        let mut invalid=src.clone();
        invalid["pages"][0]["frames"].as_array_mut().unwrap().insert(0,object(&frame));
        assert!(output(invalid,1).is_err());
    }
}
#[test]
fn paged_raw_request_and_heartbeat_do_not_stand_in_for_a_result(){
    let packet=specimen();
    let first=&packet["stdout"]["pages"][0]["request"];
    let mut data=vec![];
    super::super::proto_bytes(&mut data,1,TASK.as_bytes());
    let mut item=vec![];
    super::super::proto_bytes(&mut item,1,b"original");item.extend([0x40,1]);
    super::super::proto_bytes(&mut data,2,&item);
    let eof=object(&[0x70,1]);
    let one=json!({"pages":[{"request":first,"frames":[object(&[]),object(&data),eof]}]});
    assert_eq!(output(one,1).unwrap(),b"original");
    let mut two=packet["stdout"].clone();
    two["pages"][0]["frames"].as_array_mut().unwrap().insert(0,object(&data));
    assert!(output(two,1).is_err());
    assert!(output(json!({"pages":[{"request":first,"frames":[object(&[]),eof]}]}),1).is_err());
}
