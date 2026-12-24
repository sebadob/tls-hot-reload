# tls-hot-reload

This is a tiny crate that brings wait- and lock-free TLS hot-reloading to `rustls`. It has minimal overhead and no
internal locking when it comes to resolving TLS certificates.

The main thing it provides is `CertifiedKeyWatched`. It implements `rustls::server::ResolvesServerCert` and can be used
directly inside a `rustls::ServerConfig` as a certificate resolver. When you create a new `CertifiedKeyWatched`, it
automatically spawns file watchers in the background that listen to modifications on these files and if they notice any,
they will try to reload TLS certificates without any interruption in service.

The implementation is completely framework / server agnostic and works anywhere where you can provide a
`rustls::ServerConfig`. The `tokio` dependency only exists for spawning background tasks and async file access.

In the most simple form, the only thing you need to do is:

```rust,notest
let tls_config = tls_hot_reload::load_server_config("tls/key.pem", "tls/cert.pem").await?;
```

If you want to build your own custom `ServerConfig`, you can create the `CertifiedKeyWatched` directly:

```rust,notest
let ck = tls_hot_reload::CertifiedKeyWatched::new(key_path, cert_path).await?;
rustls::ServerConfig::builder_with_provider(tls_hot_reload::crypto_provider())
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_cert_resolver(ck)
```

You can also use `CertifiedKeysWatched::new()` to provide a `Vec<BundleCert>` of certificates / paths which then will be
resolved via SNI from the `ClientHello`.

With the optional `metadata` feature enabled, `CertifiedKeyWatched::metadata()` returns a lean
`CertifiedKeyMetadata` handle. Its `cert_metadata()` gives you the common name and validity
(`not_before` / `not_after`, UTC seconds since the Unix epoch) of every certificate in the served
chain, leaf first, and its `next_expiry()` the soonest of them, always reflecting the latest
hot-reload. `CertifiedKeysWatched::cert_metadata()` returns every certificate grouped by SNI, and
its `next_expiry()` spans all SNIs.

> If you have your certs on e.g. an NFS backend, the default watcher will not work, since the kernel cannot provide
> proper `inotify` events. In that case, you should use the `PollWatcher` backend via either
> `load_server_config_polling()` or `CertifiedKeyWatched::new_polling()`.
