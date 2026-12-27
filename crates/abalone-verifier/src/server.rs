use super::*;
use http_body_util::Full;
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use std::{
    collections::HashMap,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    sync::Arc,
};
use tokio::{
    net::{UnixListener, UnixStream},
    signal::unix::{SignalKind, signal},
    sync::{Mutex, Semaphore},
    task::JoinSet,
};

#[derive(Deserialize, serde::Serialize, Clone)]
struct Profile {
    ver: u64,
    aud: String,
    sub: String,
    sid: String,
    session_expires_at: u64,
    claims: serde_json::Map<String, Value>,
    picture: bool,
}
struct Entry {
    profile: Profile,
    until: u64,
}
type Slot = Arc<Mutex<Option<Entry>>>;
struct State {
    config: Config,
    keys: Mutex<cache::Keys>,
    lookup: Option<net::Endpoint>,
    sessions: Mutex<HashMap<String, Slot>>,
}
impl State {
    async fn enrich(&self, id: &Identity, token: &str) -> Result<Profile> {
        let ep = self.lookup.as_ref().ok_or(Unavailable)?;
        let slot = {
            let mut map = self.sessions.lock().await;
            if map.len() >= 256 && !map.contains_key(&id.sid) {
                let key = map
                    .iter()
                    .find(|(_, s)| Arc::strong_count(s) == 1)
                    .map(|(k, _)| k.clone())
                    .ok_or(Unavailable)?;
                map.remove(&key);
            }
            map.entry(id.sid.clone()).or_default().clone()
        };
        let mut locked = slot.lock().await;
        let t = now()?;
        if let Some(e) = locked.as_mut()
            && t < e.until
            && e.profile.sub == id.sub
            && e.profile.aud == self.config.audience
        {
            e.until = e.until.max(id.exp).min(e.profile.session_expires_at);
            return Ok(e.profile.clone());
        }
        *locked = None;
        let (_, body) = ep.get(Some(token), 65536).await?;
        let p: Profile = serde_json::from_slice(&body).map_err(|_| Unavailable)?;
        if p.ver != 1
            || p.aud != self.config.audience
            || p.sub != id.sub
            || p.sid != id.sid
            || p.session_expires_at <= now()?
        {
            return Err(Unavailable);
        }
        *locked = Some(Entry {
            until: id.exp.min(p.session_expires_at),
            profile: p.clone(),
        });
        Ok(p)
    }
    async fn route(&self, req: Request<Incoming>) -> Result<(u16, Value)> {
        let identity = match (req.method().as_str(), req.uri().path()) {
            ("GET", "/healthz") => return Ok((200, json!({"ok":true}))),
            ("GET", "/readyz") => {
                self.keys.lock().await.check(&self.config, None).await?;
                return Ok((200, json!({"ok":true})));
            }
            ("POST", "/v1/verify") => false,
            ("POST", "/v1/identity") if self.lookup.is_some() => true,
            _ => return Ok((404, json!({"error":"not_found"}))),
        };
        if req.headers().contains_key("abalone-assertion")
            || req.headers().contains_key("authorization")
        {
            return Err(Invalid);
        }
        let body = net::read(req.into_body(), MAX_TOKEN_BYTES)
            .await
            .map_err(|_| Invalid)?;
        let id = self
            .keys
            .lock()
            .await
            .check(&self.config, Some(&body))
            .await?
            .ok_or(Invalid)?;
        let mut out = self.config.output(&id);
        if identity {
            let profile = self
                .enrich(&id, std::str::from_utf8(&body).map_err(|_| Invalid)?)
                .await?;
            if now()? >= id.exp {
                return Err(Invalid);
            }
            out.as_object_mut()
                .ok_or(Unavailable)?
                .insert("identity".into(), json!(profile));
        }
        Ok((200, out))
    }
}
async fn connection(stream: UnixStream, state: Arc<State>) {
    let service = service_fn(move |req| {
        let state = state.clone();
        async move {
            let (status, body) = match state.route(req).await {
                Ok(r) => r,
                Err(e) => (
                    match e {
                        Invalid => 401,
                        Unavailable => 503,
                    },
                    e.body(),
                ),
            };
            Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .header("cache-control", "no-store")
                .body(Full::new(Bytes::from(body.to_string())))
        }
    });
    let _ = timeout(
        Duration::from_secs(6),
        http1::Builder::new()
            .keep_alive(false)
            .max_buf_size(32768)
            .serve_connection(TokioIo::new(stream), service),
    )
    .await;
}
pub async fn serve(c: Config, path: PathBuf) -> Result<()> {
    let keys = cache::Keys::new(&c, false)?;
    let lookup = if let Some(url) = &c.lookup_url {
        let mtls = match (&c.client_cert_file, &c.client_key_file) {
            (Some(a), Some(b)) => Some((a, b)),
            (None, None) => None,
            _ => return Err(Unavailable),
        };
        if !url.ends_with("/v1/identity") {
            return Err(Unavailable);
        }
        Some(net::Endpoint::new(
            url,
            Some(c.lookup_ca_file.as_ref().ok_or(Unavailable)?),
            mtls,
        )?)
    } else {
        None
    };
    let state = Arc::new(State {
        config: c,
        keys: Mutex::new(keys),
        lookup,
        sessions: Mutex::new(HashMap::new()),
    });
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let guard = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path.with_extension("sock.lock"))?;
    guard.try_lock().map_err(|_| Unavailable)?;
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if !meta.file_type().is_socket() || meta.uid() != fs::metadata("/proc/self")?.uid() {
            return Err(Unavailable);
        }
        match UnixStream::connect(&path).await {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => fs::remove_file(&path)?,
            _ => return Err(Unavailable),
        }
    }
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o660))?;
    let capacity = Arc::new(Semaphore::new(64));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
        _=term.recv()=>break,
        _=interrupt.recv()=>break,
        Some(_)=tasks.join_next()=>{},
        result=listener.accept()=>{
        // A failed accept (an aborted connection, or EMFILE/ENFILE while descriptors are
        // exhausted) must not stop the server: pause briefly so a persistent error does
        // not spin, then keep serving.
        let Ok((stream,_))=result else {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        continue;
        };
        if let Ok(permit)=capacity.clone().try_acquire_owned(){
        let state=state.clone();
        tasks.spawn(async move{let _permit=permit;connection(stream,state).await;});
        }
        }
        }
    }
    drop(listener);
    fs::remove_file(path)?;
    while tasks.join_next().await.is_some() {}
    Ok(())
}
