use prometheus_client::encoding::text::encode;
use prometheus_client::registry::Registry;
use std::sync::{Arc, RwLock};

lazy_static::lazy_static! {
    pub static ref REGISTRY: Arc<RwLock<Registry>> = Arc::new(RwLock::new(Registry::default()));
}

pub fn init_registry() {
    let _ = &*REGISTRY;
}

pub fn get_metrics() -> String {
    let mut buf = String::new();
    let registry = REGISTRY.read().unwrap();
    encode(&mut buf, &registry).unwrap();
    buf
}
