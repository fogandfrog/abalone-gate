mod cache;
mod net;
mod server;

use abalone_verify::{
    Algorithm, Identity, KeySource, MAX_TOKEN_BYTES, PublicJwk, Verifier, VerifierConfig,
};
use clap::{Parser, ValueEnum};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    env, fs,
    io::{Read, Write},
    path::PathBuf,
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::timeout;

type Result<T> = std::result::Result<T, Error>;
#[derive(Clone, Copy, Debug)]
enum Error {
    Invalid,
    Unavailable,
}
use Error::*;
impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Unavailable
    }
}
impl Error {
    fn body(self) -> Value {
        json!({"error":match self{Invalid=>"invalid_assertion",Unavailable=>"unavailable"}})
    }
}
fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Unavailable)?
        .as_secs())
}

#[derive(Parser)]
#[command(version)]
struct Args {
    #[arg(value_enum)]
    mode: Mode,
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    socket: Option<PathBuf>,
}
#[derive(ValueEnum, Clone)]
enum Mode {
    Verify,
    Serve,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    issuer: String,
    audience: String,
    algorithm: Value,
    format: Option<String>,
    jwks_file: Option<PathBuf>,
    jwks_url: Option<String>,
    ca_file: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    cache_max_age: Option<String>,
    lookup_url: Option<String>,
    lookup_ca_file: Option<PathBuf>,
    client_cert_file: Option<PathBuf>,
    client_key_file: Option<PathBuf>,
}
impl Config {
    fn read(path: Option<PathBuf>) -> Result<Self> {
        let mut table = match path {
            Some(p) => {
                toml::from_str::<toml::Table>(&fs::read_to_string(p)?).map_err(|_| Unavailable)?
            }
            None => toml::Table::new(),
        };
        for key in [
            "issuer",
            "audience",
            "algorithm",
            "format",
            "jwks_file",
            "jwks_url",
            "ca_file",
            "cache_dir",
            "cache_max_age",
            "lookup_url",
            "lookup_ca_file",
            "client_cert_file",
            "client_key_file",
        ] {
            if let Some(v) = env::var_os(format!("ABALONE_{}", key.to_ascii_uppercase())) {
                let raw = v.into_string().map_err(|_| Unavailable)?;
                let value = if key == "algorithm" && raw.trim_start().starts_with('[') {
                    let names: Vec<String> = serde_json::from_str(&raw).map_err(|_| Unavailable)?;
                    toml::Value::Array(names.into_iter().map(toml::Value::String).collect())
                } else {
                    toml::Value::String(raw)
                };
                table.insert(key.into(), value);
            }
        }
        let c: Self = table.try_into().map_err(|_| Unavailable)?;
        if c.issuer.is_empty()
            || c.audience.is_empty()
            || c.jwks_file.is_some() == c.jwks_url.is_some()
        {
            return Err(Unavailable);
        }
        c.algorithm()?;
        c.limit()?;
        Ok(c)
    }
    fn profile(&self) -> Result<(Algorithm, abalone_verify::AssertionFormat)> {
        Algorithm::configured(&self.algorithm, self.format.as_deref()).map_err(|_| Unavailable)
    }
    fn algorithm(&self) -> Result<Algorithm> {
        Ok(self.profile()?.0)
    }
    fn limit(&self) -> Result<u64> {
        let t = self.cache_max_age.as_deref().unwrap_or("10m");
        let (n, m) = if let Some(v) = t.strip_suffix('m') {
            (v, 60)
        } else {
            (t.strip_suffix('s').ok_or(Unavailable)?, 1)
        };
        n.parse::<u64>()
            .ok()
            .and_then(|x| x.checked_mul(m))
            .filter(|v| (30..=600).contains(v))
            .ok_or(Unavailable)
    }
    fn verifier(&self, keys: &[String]) -> Result<Verifier> {
        let mut cfg = VerifierConfig::new(
            &self.issuer,
            &self.audience,
            self.algorithm()?,
            KeySource::Pinned(keys.iter().cloned().map(PublicJwk).collect()),
        );
        cfg.format = self.profile()?.1;
        cfg.verification_cache_entries = 0;
        cfg.leeway = Duration::ZERO;
        Verifier::new(cfg).map_err(|_| Unavailable)
    }
    fn output(&self, id: &Identity) -> Value {
        json!({"ver":1,"iss":self.issuer,"aud":self.audience,"sub":id.sub,"sid":id.sid,"kind":id.kind,"iat":id.iat,"exp":id.exp,"auth_time":id.auth_time,"jti":id.jti,"idp":{"iss":id.idp_iss,"sub":id.idp_sub},"claims":id.claims})
    }
}

async fn run(args: Args) -> Result<Option<Value>> {
    let c = Config::read(args.config)?;
    match args.mode {
        Mode::Verify => {
            if args.socket.is_some() {
                return Err(Unavailable);
            }
            let mut input = Vec::new();
            std::io::stdin().take(16386).read_to_end(&mut input)?;
            if input.last() == Some(&b'\n') {
                input.pop();
            }
            if input.is_empty() || input.len() > MAX_TOKEN_BYTES {
                return Err(Invalid);
            }
            let mut keys = cache::Keys::new(&c, true)?;
            let id = keys.check(&c, Some(&input)).await?.ok_or(Invalid)?;
            Ok(Some(c.output(&id)))
        }
        Mode::Serve => {
            server::serve(c, args.socket.ok_or(Unavailable)?).await?;
            Ok(None)
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args = Args::parse();
    let (code, body) = match run(args).await {
        Ok(None) => return ExitCode::SUCCESS,
        Ok(Some(v)) => (0, v),
        Err(e) => (
            match e {
                Invalid => 1,
                Unavailable => 2,
            },
            e.body(),
        ),
    };
    if writeln!(std::io::stdout().lock(), "{body}").is_err() {
        return ExitCode::from(2);
    }
    ExitCode::from(code)
}

#[cfg(test)]
mod profile_tests {
    use super::*;
    use abalone_verify::AssertionFormat::{Jws, Jwt};

    #[test]
    fn parse_formats_before_loading_keys() {
        let profile = |settings: &str| {
            let text = format!("issuer='i'\naudience='a'\njwks_file='keys'\n{settings}");
            toml::from_str::<Config>(&text).unwrap().profile().ok()
        };
        assert_eq!(profile("algorithm='ES384'"), Some((Algorithm::Es384, Jwt)));
        assert_eq!(
            profile("algorithm='ES384+ML-DSA-65'"),
            Some((Algorithm::Dual, Jws))
        );
        assert_eq!(
            profile("format='jws'\nalgorithm=['ES384']"),
            Some((Algorithm::Es384, Jws))
        );
        assert_eq!(
            profile("format='jws'\nalgorithm=['ML-DSA-65','ES384','EdDSA']"),
            Some((Algorithm::All, Jws))
        );
        for bad in [
            "format='jwt'\nalgorithm=['ES384']",
            "format='jwt'\nalgorithm=['EdDSA','ES384']",
            "format='jwt'\nalgorithm='ES384+ML-DSA-65'",
            "algorithm=['ES384']",
            "format='jws'\nalgorithm=[]",
            "format='jws'\nalgorithm=['EdDSA','EdDSA']",
            "format='jws'\nalgorithm=['none']",
        ] {
            assert_eq!(profile(bad), None, "{bad}");
        }
    }
}
