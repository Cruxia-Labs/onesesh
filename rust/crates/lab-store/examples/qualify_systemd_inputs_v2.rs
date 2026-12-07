//! Fresh-process Linux/uid0 descriptor fixture, NOT systemd-origin evidence.
//! The child deliberately installs its own LISTEN_PID before threads exist.
//! No SDK, credentials, database, provider, model or live service is involved.
#[cfg(not(target_os="linux"))]
fn main(){eprintln!("fixture requires Linux and real uid0");std::process::exit(2);}

#[cfg(target_os="linux")]
fn main(){
    if let Err(code)=linux::entry(){eprintln!("systemd-input-fixture: {code}");std::process::exit(1);}
}

#[cfg(target_os="linux")]
mod linux {
    use lab_core::LabError;
    use lab_store::systemd_inputs::{EnrollmentSelection,InputRole,NamedSystemdInputs};
    use std::{
        fs::{File,OpenOptions},io::Write,net::{Ipv4Addr,SocketAddr,TcpListener},
        os::{fd::{AsRawFd,FromRawFd,OwnedFd},unix::{fs::{MetadataExt,OpenOptionsExt,PermissionsExt},process::CommandExt}},
        path::{Path,PathBuf},process::{Command,Stdio},time::{Duration,Instant,SystemTime,UNIX_EPOCH},
    };
    type Result<T>=std::result::Result<T,String>;
    const ROLES:[InputRole;9]=[
        InputRole::WorkerTls,InputRole::SandboxRuntime,InputRole::SandboxSidecarConfig,
        InputRole::SandboxEnrollment,InputRole::SandboxAllocation,InputRole::SandboxDefinition,
        InputRole::WorkerTlsConfig,InputRole::WorkerTlsKey,InputRole::SandboxEnrollmentCommand,
    ];
    #[derive(Clone,Copy,PartialEq,Eq)]
    enum Case {Good8,Good9,WrongNames,DuplicateNames,MissingFd,OPath,Writable,WrongPid,NoncanonicalPid,NoncanonicalCount,WrongCount,ZeroCount,TooMany}
    const CASES:[Case;13]=[Case::Good8,Case::Good9,Case::WrongNames,Case::DuplicateNames,
        Case::MissingFd,Case::OPath,Case::Writable,Case::WrongPid,Case::NoncanonicalPid,
        Case::NoncanonicalCount,Case::WrongCount,Case::ZeroCount,Case::TooMany];
    impl Case {
        fn name(self)->&'static str{match self{
            Self::Good8=>"good8",Self::Good9=>"good9",Self::WrongNames=>"wrong-names",
            Self::DuplicateNames=>"duplicate-names",Self::MissingFd=>"missing-fd",Self::OPath=>"o-path",
            Self::Writable=>"writable",Self::WrongPid=>"wrong-pid",Self::NoncanonicalPid=>"noncanonical-pid",
            Self::NoncanonicalCount=>"noncanonical-count",Self::WrongCount=>"wrong-count",
            Self::ZeroCount=>"zero-count",Self::TooMany=>"too-many",
        }}
        fn parse(s:&str)->Result<Self>{CASES.into_iter().find(|c|c.name()==s).ok_or_else(||"unknown closed case".into())}
        fn roles(self)->&'static [InputRole]{if self==Self::Good9{&ROLES}else{&ROLES[..8]}}
        fn selection(self)->Result<EnrollmentSelection>{
            if self==Self::Good9{
                EnrollmentSelection::explicit(&sagrada_lab::sha256(InputRole::SandboxEnrollmentCommand.name().as_bytes())).map_err(|_|"selection hash".into())
            }else{Ok(EnrollmentSelection::absent())}
        }
        fn succeeds(self)->bool{matches!(self,Self::Good8|Self::Good9)}
        fn header_count(self)->Option<usize>{match self{
            Self::WrongPid|Self::NoncanonicalPid|Self::NoncanonicalCount|Self::ZeroCount|Self::TooMany=>None,
            Self::Good9=>Some(9),Self::WrongCount=>Some(7),_=>Some(8),
        }}
    }
    fn need(ok:bool,code:&str)->Result<()>{if ok{Ok(())}else{Err(code.into())}}
    fn real_root()->Result<()>{need(unsafe{libc::getuid()==0&&libc::geteuid()==0},"requires actual uid0; no owner spoofing")}

    pub fn entry()->Result<()>{
        real_root()?;
        let args:Vec<_>=std::env::args().skip(1).collect();
        match args.as_slice(){
            []=>controller(),
            [mode,name] if mode=="--child"=>child(Case::parse(name)?),
            _=>Err("expected no arguments or one closed --child CASE".into()),
        }
    }
    fn controller()->Result<()>{
        let stamp=SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|"fixture clock")?.as_nanos();
        let root=PathBuf::from(format!("/tmp/research-lab-systemd-inputs-v2-{}-{stamp}",std::process::id()));
        std::fs::create_dir(&root).map_err(|_|"fresh fixture directory")?;
        std::fs::set_permissions(&root,std::fs::Permissions::from_mode(0o700)).map_err(|_|"fixture directory mode")?;
        let outcome:Result<()>=(||{
            let executable=std::env::current_exe().map_err(|_|"fixture executable")?;
            for case in CASES{run_case(&root,&executable,case)?;}
            Ok(())
        })();
        let cleanup=std::fs::remove_dir_all(&root).map_err(|_|"fixture cleanup".to_owned());
        outcome?;cleanup?;
        println!("{{\"profile\":\"systemd_inputs_fresh_process_fixture_v2\",\"cases_passed\":13,\"actual_uid\":0,\"threads_created_in_child\":false,\"systemd_origin_qualified\":false,\"sdk_called\":false,\"cleanup_complete\":true}}");
        Ok(())
    }
    fn source_file(root:&Path,role:InputRole,case:Case)->Result<OwnedFd>{
        let path=root.join(role.name());
        let mut writer=OpenOptions::new().create_new(true).write(true).mode(0o600).open(&path).map_err(|_|"generated input creation")?;
        writer.write_all(role.name().as_bytes()).map_err(|_|"generated input write")?;
        writer.sync_all().map_err(|_|"generated input flush")?;drop(writer);
        // Open the writable negative while the actual owner has mode0600,
        // then remove pathname write permission. This needs no DAC override;
        // the inherited open description truthfully remains O_RDWR.
        let writable=if role==InputRole::SandboxRuntime&&case==Case::Writable{
            Some(OpenOptions::new().read(true).write(true).open(&path).map_err(|_|"generated writable descriptor")?)
        }else{None};
        std::fs::set_permissions(&path,std::fs::Permissions::from_mode(0o400)).map_err(|_|"generated input mode")?;
        let file=if let Some(file)=writable{file}else if role==InputRole::SandboxRuntime&&case==Case::OPath{
            OpenOptions::new().read(true).custom_flags(libc::O_PATH|libc::O_CLOEXEC).open(&path)
                .map_err(|_|"generated O_PATH descriptor")?
        }else{File::open(&path).map_err(|_|"generated input descriptor")?};
        let m=file.metadata().map_err(|_|"generated input stat")?;
        need(m.uid()==0&&m.mode()&0o7777==0o400,"generated real root0400 custody")?;
        Ok(file.into())
    }
    fn high_duplicate(fd:i32,minimum:i32)->Result<OwnedFd>{
        let duplicated=unsafe{libc::fcntl(fd,libc::F_DUPFD_CLOEXEC,minimum)};
        if duplicated<0{return Err("high descriptor duplication".into());}
        Ok(unsafe{OwnedFd::from_raw_fd(duplicated)})
    }
    fn reserve_low_range(source:i32,count:usize)->Result<Vec<OwnedFd>>{
        let mut reserved=Vec::new();
        for target in 3..3+count as i32{
            if unsafe{libc::fcntl(target,libc::F_GETFD)}<0{
                let fd=high_duplicate(source,target)?;
                need(fd.as_raw_fd()==target,"low fixture range reservation")?;
                reserved.push(fd);
            }
        }
        Ok(reserved)
    }
    fn run_case(root:&Path,executable:&Path,case:Case)->Result<()>{
        let directory=root.join(case.name());std::fs::create_dir(&directory).map_err(|_|"case directory")?;
        std::fs::set_permissions(&directory,std::fs::Permissions::from_mode(0o700)).map_err(|_|"case directory mode")?;
        let listener=TcpListener::bind((Ipv4Addr::LOCALHOST,0)).map_err(|_|"generated TCP listener")?;
        let port=listener.local_addr().map_err(|_|"generated listener address")?.port();
        let mut sources:Vec<OwnedFd>=vec![listener.into()];
        for role in case.roles().iter().copied().filter(|r|*r!=InputRole::WorkerTls){sources.push(source_file(&directory,role,case)?);}
        let mut high=Vec::new();for fd in &sources{high.push(high_duplicate(fd.as_raw_fd(),64)?);}
        // Keep the target range occupied in the parent, so Command's internal
        // exec-error pipe/stdio sources cannot be allocated into our targets.
        let reserved=reserve_low_range(high[0].as_raw_fd(),sources.len())?;
        let mapping:Vec<i32>=high.iter().map(AsRawFd::as_raw_fd).collect();
        let missing=case==Case::MissingFd;
        let mut command=Command::new(executable);
        command.arg("--child").arg(case.name()).env_clear()
            .env("PATH","/usr/bin:/bin").env("LANG","C")
            .env("QUALIFY_EXPECTED_PORT",port.to_string())
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        unsafe{
            command.pre_exec(move||{
                // Only async-signal-safe descriptor syscalls occur here. All
                // vectors, paths, selection and environment were prepared in
                // the parent; high sources cannot collide with FD3..FD11.
                for (index,source) in mapping.iter().enumerate(){
                    let target=3+index as i32;
                    if missing&&index==3{libc::close(target);continue;}
                    if libc::dup2(*source,target)<0{return Err(std::io::Error::last_os_error());}
                }
                for source in &mapping{libc::close(*source);}
                Ok(())
            });
        }
        let spawned=command.spawn();drop(high);drop(reserved);
        let mut child=spawned.map_err(|_|"fresh child spawn/descriptor setup")?;
        let deadline=Instant::now()+Duration::from_secs(10);
        loop{
            match child.try_wait(){
                Ok(Some(_))=>break,
                Ok(None) if Instant::now()<deadline=>std::thread::sleep(Duration::from_millis(5)),
                _=>{let _=child.kill();let _=child.wait();return Err(format!("{}: child deadline/wait failure",case.name()));}
            }
        }
        let output=child.wait_with_output().map_err(|_|"child retained output")?;
        need(output.stdout.len()<=4096&&output.stderr.len()<=16*1024,"child output bound")?;
        if !output.status.success(){
            eprintln!("fixture child {} refused its assertions: {}",case.name(),String::from_utf8_lossy(&output.stderr));
            return Err(format!("{}: child assertion failure",case.name()));
        }
        let line=String::from_utf8(output.stdout).map_err(|_|"child report encoding")?;
        let expected=format!("fixture-case:{}:ok\n",case.name());
        need(line==expected,"child exact bounded report")?;
        println!("{}",line.trim_end());
        drop(sources);
        Ok(())
    }
    fn descriptor_is_closed(raw:i32)->bool{
        let status=unsafe{libc::fcntl(raw,libc::F_GETFD)};
        status<0&&std::io::Error::last_os_error().raw_os_error()==Some(libc::EBADF)
    }
    fn child(case:Case)->Result<()>{
        // No threads/runtime or generic execution happen in this entry before
        // capture. Close the bounded task-inventory directory before touching
        // activation state (including the deliberately missing-FD case).
        let tasks=std::fs::read_dir("/proc/self/task").map_err(|_|"fresh child task inventory")?
            .collect::<std::io::Result<Vec<_>>>().map_err(|_|"fresh child task inventory")?;
        need(tasks.len()==1,"fresh child is not single-threaded")?;
        drop(tasks);
        // This self-PID setup is a test fixture, not evidence that a systemd
        // manager selected these descriptors.
        let self_pid=std::process::id();
        let pid=match case{Case::WrongPid=>(self_pid+1).to_string(),Case::NoncanonicalPid=>format!("0{self_pid}"),_=>self_pid.to_string()};
        let count=match case{Case::Good9=>"9",Case::NoncanonicalCount=>"08",Case::WrongCount=>"7",Case::ZeroCount=>"0",Case::TooMany=>"10",_=>"8"};
        let mut names:Vec<_>=case.roles().iter().map(|r|r.name()).collect();
        if case==Case::WrongNames{names[1]="sandbox-sdk-credentials";}
        if case==Case::DuplicateNames{names[1]="sandbox-enrollment";}
        std::env::set_var("LISTEN_PID",pid);std::env::set_var("LISTEN_FDS",count);std::env::set_var("LISTEN_FDNAMES",names.join(":"));
        let captured=unsafe{NamedSystemdInputs::capture_once(case.selection()?)};
        for key in ["LISTEN_PID","LISTEN_FDS","LISTEN_FDNAMES"]{need(std::env::var_os(key).is_none(),"activation environment survived capture")?;}
        if case.succeeds(){
            let mut inputs=captured.map_err(|_|"good descriptor set refused")?;
            for role in case.roles().iter().copied().filter(|r|*r!=InputRole::WorkerTls){
                let expected=sagrada_lab::sha256(role.name().as_bytes());
                let original=inputs.take_private(role,&expected).map_err(|_|"good private input refused")?;
                need(original.bytes()==role.name().as_bytes(),"private pread bytes differ")?;
                original.check_held().map_err(|_|"held input lost identity")?;
                drop(original);
            }
            let port=std::env::var("QUALIFY_EXPECTED_PORT").map_err(|_|"expected fixture port")?.parse::<u16>().map_err(|_|"expected fixture port")?;
            need(port!=0,"expected fixture port is zero")?;
            let address=SocketAddr::from((Ipv4Addr::LOCALHOST,port));
            let listener=inputs.take_worker_listener(address).map_err(|_|"actual worker listener refused")?;
            need(listener.local_addr().map_err(|_|"worker address")?==address,"actual worker address differs")?;
            need(inputs.remaining_roles().is_empty(),"unconsumed fixture input")?;
            drop(listener);drop(inputs);
        }else{need(captured.is_err(),"negative descriptor case accepted")?;}
        // This exact message proves the process-local once guard, rather than
        // merely repeating a missing-environment failure.
        need(matches!(unsafe{NamedSystemdInputs::capture_once(case.selection()?)},
            Err(LabError::Invalid(s)) if s=="named activation already consumed in this process"),"second capture did not hit once guard")?;
        for key in ["LISTEN_PID","LISTEN_FDS","LISTEN_FDNAMES"]{need(std::env::var_os(key).is_none(),"second capture changed environment")?;}
        if let Some(count)=case.header_count(){
            for raw in 3..3+count as i32{need(descriptor_is_closed(raw),"selected canonical-range descriptor survived refusal/drop")?;}
        }
        // Bad/mismatching headers never authorize adoption of arbitrary FDs.
        // Any unadopted fixture descriptors are closed by this child's exit.
        println!("fixture-case:{}:ok",case.name());
        Ok(())
    }
}
