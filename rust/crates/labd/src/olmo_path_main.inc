#[cfg(target_os="linux")]
async fn run_closed_path(mut start:labd::olmo_campaign_startup::PathPrivate)->Result<(),LabError>{
    let socket=std::net::TcpListener::bind(start.address).map_err(|_|LabError::Storage("Private preparation listener unavailable".into()))?;
    socket.set_nonblocking(true).map_err(|_|LabError::Storage("Private preparation listener unavailable".into()))?;
    let first=tokio::net::TcpListener::from_std(socket.try_clone().map_err(|_|LabError::Storage("Private listener custody unavailable".into()))?)
        .map_err(|_|LabError::Storage("Private preparation listener unavailable".into()))?;
    let (end,until)=tokio::sync::oneshot::channel::<()>();
    let owner=start.take_owner();
    let mut app=tokio::spawn(async move {axum::serve(first,owner).with_graceful_shutdown(async{let _=until.await;}).await});
    let mut ticker=tokio::time::interval(std::time::Duration::from_millis(350));
    let signal=shutdown_signal();
    tokio::pin!(signal);
    let attach=loop{tokio::select!{
        _=&mut signal=>break false,
        _=&mut app=>return Err(LabError::Storage("Private preparation API exited".into())),
        _=ticker.tick()=>{if start.gpu_announced()?{break true;}}
    }};
    let _=end.send(());
    app.await.map_err(|_|LabError::Storage("Private API did not drain".into()))?
        .map_err(|_|LabError::Storage("Private API did not drain".into()))?;
    if !attach{return Ok(());}
    let next=tokio::task::spawn_blocking(move||start.attach()).await
        .map_err(|_|LabError::Storage("GPU descriptor handoff stopped".into()))??;
    let listener=tokio::net::TcpListener::from_std(socket).map_err(|_|LabError::Storage("Private listener custody unavailable".into()))?;
    let (stop,stopped)=tokio::sync::watch::channel(false);
    let signals=stop.clone();tokio::spawn(async move{shutdown_signal().await;let _=signals.send(true);});
    serve_pair(listener,next.pair,Some(next.tls),stop,stopped).await
}
