use super::*;
use ec_accounts::{CancelToken, HttpClient, HttpError, HttpRequest, HttpResponse, HttpStream};
use futures_util::StreamExt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

struct MockHttp {
    status: u16,
    body: Vec<u8>,
    requests: AtomicUsize,
    user_agents: Mutex<Vec<String>>,
}

impl MockHttp {
    fn ok(body: &[u8]) -> Self {
        Self {
            status: 200,
            body: body.to_vec(),
            requests: AtomicUsize::new(0),
            user_agents: Mutex::new(Vec::new()),
        }
    }

    fn record(&self, request: &HttpRequest) {
        self.requests.fetch_add(1, Ordering::SeqCst);
        let agent = request.headers.get("User-Agent").unwrap_or("").to_string();
        self.user_agents.lock().unwrap().push(agent);
    }
}

#[async_trait::async_trait]
impl HttpClient for MockHttp {
    async fn send(
        &self,
        request: HttpRequest,
        cancel: &CancelToken,
    ) -> Result<HttpResponse, HttpError> {
        if cancel.is_cancelled() {
            return Err(HttpError::Cancelled);
        }
        self.record(&request);
        Ok(HttpResponse {
            status: self.status,
            status_text: "mock".into(),
            url: request.url,
            headers: Default::default(),
            body: self.body.clone(),
        })
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::new();
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn small_spec(body: &[u8]) -> DownloadSpec {
    DownloadSpec {
        url: "https://example.test/chessq.safetensors",
        bytes: body.len() as u64,
        sha256: Box::leak(sha256_hex(body).into_boxed_str()),
    }
}

#[tokio::test]
async fn download_success_writes_verified_model_and_licenses() {
    let profile = tempfile::tempdir().unwrap();
    let body = b"small-model-fixture-bytes";
    let spec = small_spec(body);
    let mock = Arc::new(MockHttp::ok(body));
    let client: Arc<dyn HttpClient> = mock.clone();
    let last = Arc::new(AtomicU64::new(0));
    let progress_last = Arc::clone(&last);
    let progress: Arc<dyn Fn(u64, u64) + Send + Sync> = Arc::new(move |done, _| {
        progress_last.store(done, Ordering::SeqCst);
    });
    let path = download_spec(
        client,
        profile.path().to_path_buf(),
        CancelToken::new(),
        progress,
        spec,
    )
    .await
    .unwrap();
    assert_eq!(path, installed_path(profile.path()));
    assert_eq!(fs::read(&path).unwrap(), body);
    assert_eq!(last.load(Ordering::SeqCst), body.len() as u64);
    assert_eq!(mock.requests.load(Ordering::SeqCst), 1);
    let agent = mock.user_agents.lock().unwrap()[0].clone();
    assert_eq!(
        agent,
        ec_accounts::api_user_agent(Some(env!("CARGO_PKG_VERSION")))
    );
    for (name, text) in LICENSE_FILES {
        let installed = path.parent().unwrap().join(name);
        assert_eq!(fs::read_to_string(installed).unwrap(), text);
    }
    assert!(matches!(
        status(Some(profile.path())),
        ModelStatus::Installed { bytes, .. } if bytes == body.len() as u64
    ));

    let second = download_spec(
        Arc::new(MockHttp::ok(body)),
        profile.path().to_path_buf(),
        CancelToken::new(),
        Arc::new(|_, _| {}),
        spec,
    )
    .await;
    assert!(matches!(second, Err(ModelError::AlreadyInstalled(_))));
    assert_eq!(mock.requests.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn checksum_mismatch_deletes_temp_and_leaves_no_model() {
    let profile = tempfile::tempdir().unwrap();
    let body = b"corrupt-download";
    let spec = DownloadSpec {
        url: "https://example.test/bad.safetensors",
        bytes: body.len() as u64,
        sha256: "0000000000000000000000000000000000000000000000000000000000000000",
    };
    let result = download_spec(
        Arc::new(MockHttp::ok(body)),
        profile.path().to_path_buf(),
        CancelToken::new(),
        Arc::new(|_, _| {}),
        spec,
    )
    .await;
    assert!(matches!(result, Err(ModelError::ChecksumMismatch { .. })));
    let target = installed_path(profile.path());
    assert!(!target.exists());
    let dir = target.parent().unwrap();
    let entries = fs::read_dir(dir).map(|it| it.count()).unwrap_or(0);
    assert_eq!(entries, 0, "no temp or license files should remain");
}

struct SlowStreamHttp {
    started: tokio::sync::Notify,
    requests: AtomicUsize,
}

#[async_trait::async_trait]
impl HttpClient for SlowStreamHttp {
    async fn send(
        &self,
        _request: HttpRequest,
        _cancel: &CancelToken,
    ) -> Result<HttpResponse, HttpError> {
        Err(HttpError::Transport("unused".into()))
    }

    async fn stream(
        &self,
        request: HttpRequest,
        cancel: &CancelToken,
    ) -> Result<HttpStream, HttpError> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        if cancel.is_cancelled() {
            return Err(HttpError::Cancelled);
        }
        self.started.notify_one();
        let body = futures_util::stream::once(async { Ok(vec![1, 2, 3, 4]) })
            .chain(futures_util::stream::pending());
        Ok(HttpStream {
            status: 200,
            status_text: "OK".into(),
            url: request.url,
            headers: Default::default(),
            content_length: Some(4),
            body: Box::pin(body),
        })
    }
}

#[tokio::test]
async fn cancel_during_stream_leaves_no_file() {
    let profile = tempfile::tempdir().unwrap();
    let mock = Arc::new(SlowStreamHttp {
        started: tokio::sync::Notify::new(),
        requests: AtomicUsize::new(0),
    });
    let cancel = CancelToken::new();
    let spec = DownloadSpec {
        url: "https://example.test/slow.safetensors",
        bytes: 4,
        sha256: MODEL_SHA256,
    };
    let task = tokio::spawn({
        let client: Arc<dyn HttpClient> = mock.clone();
        let dir = profile.path().to_path_buf();
        let cancel = cancel.clone();
        async move { download_spec(client, dir, cancel, Arc::new(|_, _| {}), spec).await }
    });
    mock.started.notified().await;
    cancel.cancel();
    let result = task.await.unwrap();
    assert!(matches!(result, Err(ModelError::Cancelled)));
    assert!(!installed_path(profile.path()).exists());
    let dir = installed_path(profile.path());
    let entries = fs::read_dir(dir.parent().unwrap())
        .map(|it| it.count())
        .unwrap_or(0);
    assert_eq!(entries, 0);
    assert_eq!(mock.requests.load(Ordering::SeqCst), 1);
}

#[test]
fn resolution_order_is_env_then_profile_then_debug_only_dev_copy() {
    let root = tempfile::tempdir().unwrap();
    let env_model = root.path().join("env.safetensors");
    let profile = root.path().join("profile");
    let profile_model = installed_path(&profile);
    let dev_model = root.path().join("dev.safetensors");
    for path in [&env_model, &profile_model, &dev_model] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"model").unwrap();
    }
    assert_eq!(
        resolve_order(
            Some(env_model.as_os_str()),
            Some(&profile_model),
            Some(&dev_model),
        ),
        Some(env_model.clone())
    );
    assert_eq!(
        resolve_order(Some(OsStr::new("")), Some(&profile_model), Some(&dev_model)),
        Some(profile_model.clone())
    );
    fs::remove_file(&env_model).unwrap();
    assert_eq!(
        resolve_order(
            Some(env_model.as_os_str()),
            Some(&profile_model),
            Some(&dev_model),
        ),
        Some(profile_model.clone())
    );
    fs::remove_file(&profile_model).unwrap();
    assert_eq!(
        resolve_order(None, Some(&profile_model), Some(&dev_model)),
        Some(dev_model.clone())
    );
    fs::remove_file(&dev_model).unwrap();
    assert_eq!(
        resolve_order(None, Some(&profile_model), Some(&dev_model)),
        None
    );
}

#[test]
fn status_and_remove_cover_model_and_license_files() {
    let profile = tempfile::tempdir().unwrap();
    assert_eq!(status(None), ModelStatus::Missing);
    assert_eq!(status(Some(profile.path())), ModelStatus::Missing);
    let model = installed_path(profile.path());
    fs::create_dir_all(model.parent().unwrap()).unwrap();
    fs::write(&model, b"installed").unwrap();
    assert_eq!(
        status(Some(profile.path())),
        ModelStatus::Installed {
            path: model.clone(),
            bytes: 9,
        }
    );
    write_license_files(model.parent().unwrap()).unwrap();
    assert!(remove_installed_model(profile.path()).unwrap());
    assert!(!model.exists());
    assert_eq!(status(Some(profile.path())), ModelStatus::Missing);
    assert!(!remove_installed_model(profile.path()).unwrap());
}
