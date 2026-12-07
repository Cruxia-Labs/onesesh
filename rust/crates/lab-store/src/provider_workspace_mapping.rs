//! Explicit host-to-local workspace identity join. No location is relabeled.
use super::*;
use crate::activation::{FilePin,DirectoryIdentity};
use crate::activation_targets::{self,Layout};

#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
 pub schema_version:u32,pub profile:String,pub layout_sha256:String,
 pub layout_json:String,pub local_mountinfo:String,pub local_path:PathBuf,
 pub alias_device:u64,pub alias_inode:u64,
 pub local_root:Location,pub local_slot:Location,pub host_root:Location,pub host_slot:Location,
}
pub(super) struct Guard {pin:FilePin,record:Record}
impl Record {
 pub(crate) fn verify(&self,profile:&Profile)->Result<(),LabError>{
  need(self.schema_version==2&&self.profile=="provider_workspace_namespace_join_v2","workspace namespace version differs")?;
  need(hash(self.layout_json.as_bytes())==self.layout_sha256,"workspace layout digest differs")?;
  let layout:Layout=serde_json::from_value(lab_core::decode_record_json(self.layout_json.as_bytes())?).map_err(|_|invalid("workspace layout shape"))?;
  layout.validate()?;
  need(encoded(&layout)?==self.layout_json.as_bytes(),"workspace layout encoding differs")?;
  need((layout.alias.device,layout.alias.inode)==(self.alias_device,self.alias_inode),"workspace alias changed")?;
  let state=layout.alias.path.join("state");
  need(self.local_path.starts_with(&state)&&self.local_path!=state,"workspace must be a state descendant")?;
  let rows=activation_targets::mounts(self.local_mountinfo.as_bytes())?;
  let candidates:Vec<_>=rows.iter().filter(|r|self.local_path.starts_with(&r.path)).collect();
  let length=candidates.iter().map(|r|r.path.as_os_str().len()).max().ok_or_else(||invalid("workspace mount absent"))?;
  let visible:Vec<_>=candidates.into_iter().filter(|r|r.path.as_os_str().len()==length).collect();
  need(visible.len()==1,"workspace mount ambiguous")?;let row=visible[0];
  let id=row.id.parse::<u64>().map_err(|_|invalid("workspace mount id"))?;
  need(row.major==layout.mount_major&&row.minor==layout.mount_minor&&row.filesystem=="ext4"
   &&row.root.join(self.local_path.strip_prefix(&row.path).map_err(|_|invalid("workspace mount suffix"))?)
     ==layout.filesystem_root.join(self.local_path.strip_prefix(&layout.alias.path).map_err(|_|invalid("workspace alias suffix"))?)
   &&["rw","noexec","nodev","nosuid"].iter().all(|v|row.options.contains(*v))&&!row.options.contains("ro")
   &&!rows.iter().any(|r|r.path.starts_with(&self.local_path)&&r.path!=row.path),"workspace mount backing differs")?;
  let host_path=layout.compare_path(&self.local_path)?;
  need(host_path.starts_with(&layout.host_mount)&&self.host_root==profile.provider_workspaces.root
   &&self.host_slot==profile.provider_workspaces.slot_journal
   &&self.host_root.mount_id==profile.primary.root.mount_id&&self.host_slot.mount_id==profile.primary.root.mount_id,
   "workspace host geometry differs")?;
  for(local,host)in [(self.local_root,self.host_root),(self.local_slot,self.host_slot)] {
   need(local.mount_id==id&&local.device==layout.alias.device&&local.device==host.device&&local.inode==host.inode,
    "workspace backing object differs")?;
  }
  Ok(())
 }
}
impl Guard {
 pub(super) fn acquire(root:&Path,held:&File,slot:&File,pin:FilePin,profile:&Profile)->Result<Self,LabError>{
  let raw=crate::activation::pinned(&pin,65536)?;
  let layout:Layout=serde_json::from_value(lab_core::decode_record_json(&raw)?).map_err(|_|invalid("workspace layout"))?;
  let alias=fs::symlink_metadata(&layout.alias.path).map_err(storage)?;
  need(alias.is_dir()&&!alias.file_type().is_symlink(),"workspace alias is not directory")?;
  let mut mounts=Vec::new();File::open("/proc/thread-self/mountinfo").map_err(storage)?.take(1024*1024+1).read_to_end(&mut mounts).map_err(storage)?;
  let record=Record{schema_version:2,profile:"provider_workspace_namespace_join_v2".into(),layout_sha256:pin.sha256.clone(),
   layout_json:String::from_utf8(raw).map_err(|_|invalid("layout text"))?,local_mountinfo:String::from_utf8(mounts).map_err(|_|invalid("mount text"))?,
   local_path:root.into(),alias_device:alias.dev(),alias_inode:alias.ino(),local_root:location(held)?,local_slot:location(slot)?,
   host_root:profile.provider_workspaces.root,host_slot:profile.provider_workspaces.slot_journal};
  record.verify(profile)?;Ok(Self{pin,record})
 }
 pub(super) fn current(&self,root:&Path,held:&File,slot:&File,profile:&Profile)->Result<(),LabError>{
  let now=Self::acquire(root,held,slot,self.pin.clone(),profile)?;
  need(now.record==self.record,"workspace namespace changed")
 }
 pub(super) fn record(&self)->&Record{&self.record}
}
