use axum::{
    body::Body,
    extract::{Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware::Next,
    response::Response,
};
use std::sync::Arc;

fn build_sanitized_response(status: StatusCode, headers: &axum::http::HeaderMap) -> Response {
    let safe_detail =
        match StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR) {
            StatusCode::INTERNAL_SERVER_ERROR => "Internal server error",
            StatusCode::BAD_GATEWAY => "Bad gateway",
            StatusCode::SERVICE_UNAVAILABLE => "Service unavailable",
            _ => "Internal server error",
        };

    let json_body = serde_json::json!({ "detail": safe_detail }).to_string();
    let mut new_response = match Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json_body))
    {
        Ok(resp) => resp,
        Err(_) => {
            let mut fallback = Response::new(Body::from(r#"{"detail":"Internal server error"}"#));
            *fallback.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            fallback.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            fallback
        }
    };

    for (key, value) in headers.iter() {
        // Never overwrite Content-Type or carry stale framing headers onto the
        // replacement JSON error body.
        if key == header::CONTENT_TYPE
            || key == header::CONTENT_LENGTH
            || key == header::CONTENT_ENCODING
            || key == header::TRANSFER_ENCODING
        {
            continue;
        }
        new_response.headers_mut().insert(key, value.clone());
    }

    new_response
}

pub async fn error_sanitizer(
    State(state): State<Arc<crate::AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let response = next.run(req).await;

    if response.status().is_server_error() {
        let debug = state.settings().debug;

        if !debug {
            let (parts, _body) = response.into_parts();
            build_sanitized_response(parts.status, &parts.headers)
        } else {
            response
        }
    } else {
        response
    }
}

/// Panic handler for `tower_http::catch_panic::CatchPanicLayer`.
///
/// Unlike `DefaultResponseForPanic`, this handler:
/// - Never lets a failing or panicking tracing subscriber trigger a second
///   panic outside `catch_unwind` (which previously caused hyper to drop the
///   TCP connection with zero bytes).
/// - Never logs the raw panic payload (which may contain internal paths, DB
///   URLs, or user data).
/// - Returns the same sanitized JSON 500 response as [`error_sanitizer`] so
///   panics caught outside `error_sanitizer` cannot leak details.
#[derive(Clone, Copy, Debug, Default)]
pub struct SafePanicHandler;

impl tower_http::catch_panic::ResponseForPanic for SafePanicHandler {
    type ResponseBody = Body;

    fn response_for_panic(
        &mut self,
        err: Box<dyn std::any::Any + Send + 'static>,
    ) -> Response<Self::ResponseBody> {
        let panic_kind = if err.is::<String>() {
            "string"
        } else if err.is::<&str>() {
            "str"
        } else {
            "unknown"
        };

        // Best-effort structured log only: a broken or panicking subscriber
        // must never abort panic recovery.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            tracing::error!(
                target: "http_panic",
                panic_kind,
                "HTTP service panicked; returning sanitized 500 response"
            );
        }));

        build_sanitized_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &axum::http::HeaderMap::new(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{build_sanitized_response, SafePanicHandler};
    use axum::{
        body::to_bytes,
        http::{header, HeaderMap, HeaderValue, StatusCode},
        middleware::from_fn,
        routing::get,
        Router,
    };
    use tower_http::catch_panic::CatchPanicLayer;
    use tracing::span;

    /// A subscriber whose event hook always panics, simulating an unavailable
    /// or misbehaving logger during panic recovery.
    struct AlwaysPanicSubscriber;

    impl tracing::Subscriber for AlwaysPanicSubscriber {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }

        fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}

        fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}

        fn event(&self, _event: &tracing::Event<'_>) {
            panic!("logger unavailable");
        }

        fn enter(&self, _span: &span::Id) {}

        fn exit(&self, _span: &span::Id) {}
    }

    #[test]
    fn sanitized_response_preserves_json_content_type_and_drops_stale_framing_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("9999"));
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        headers.insert(
            header::HeaderName::from_static("x-request-id"),
            HeaderValue::from_static("req-123"),
        );

        let resp = build_sanitized_response(StatusCode::INTERNAL_SERVER_ERROR, &headers);
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        assert!(resp.headers().get(header::CONTENT_LENGTH).is_none());
        assert!(resp.headers().get(header::CONTENT_ENCODING).is_none());
        assert!(resp.headers().get(header::TRANSFER_ENCODING).is_none());
        assert_eq!(resp.headers().get("x-request-id").unwrap(), "req-123");
    }

    #[tokio::test]
    async fn panic_in_handler_returns_sanitized_json_500_and_subsequent_requests_succeed() {
        let app = Router::new()
            .route(
                "/boom",
                get(|| async {
                    panic!("super_secret_token=leak_me");
                    #[allow(unreachable_code)]
                    "never"
                }),
            )
            .route("/ok", get(|| async { "ok" }))
            .layer(from_fn(crate::middleware::http_logger::http_audit_logger))
            .layer(CatchPanicLayer::custom(SafePanicHandler))
            .layer(from_fn(
                crate::middleware::security_headers::security_headers_middleware,
            ))
            .layer(from_fn(
                crate::middleware::request_id::request_id_middleware,
            ));

        let server = axum_test::TestServer::new(app).unwrap();

        let boom = server.get("/boom").await;
        boom.assert_status(StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            boom.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        assert!(boom.headers().get("x-request-id").is_some());
        assert_eq!(
            boom.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        let body = boom.text();
        assert_eq!(body, r#"{"detail":"Internal server error"}"#);
        assert!(!body.contains("super_secret_token"));
        assert!(!body.contains("leak_me"));

        let ok = server.get("/ok").await;
        ok.assert_status(StatusCode::OK);
        assert_eq!(ok.text(), "ok");
    }

    #[test]
    fn safe_panic_handler_recovers_when_logger_itself_panics() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        tracing::subscriber::with_default(AlwaysPanicSubscriber, || {
            let resp = tower_http::catch_panic::ResponseForPanic::response_for_panic(
                &mut SafePanicHandler,
                Box::new("secret=do_not_expose".to_string()),
            );
            assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(
                resp.headers().get(header::CONTENT_TYPE).unwrap(),
                "application/json"
            );
            let bytes = rt
                .block_on(to_bytes(resp.into_body(), 1024))
                .expect("read sanitized body");
            assert_eq!(
                std::str::from_utf8(&bytes).unwrap(),
                r#"{"detail":"Internal server error"}"#
            );
        });
    }

    #[test]
    fn router_recovers_from_logger_panic_and_serves_next_request() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        tracing::subscriber::with_default(AlwaysPanicSubscriber, || {
            let app = Router::new()
                .route(
                    "/boom",
                    get(|| async {
                        panic!("internal db url leak");
                        #[allow(unreachable_code)]
                        "never"
                    }),
                )
                .route("/ok", get(|| async { "still-alive" }))
                .layer(from_fn(crate::middleware::http_logger::http_audit_logger))
                .layer(CatchPanicLayer::custom(SafePanicHandler));

            let server = axum_test::TestServer::new(app).unwrap();

            rt.block_on(async {
                let res1 = server.get("/boom").await;
                res1.assert_status(StatusCode::INTERNAL_SERVER_ERROR);
                assert_eq!(
                    res1.headers().get(header::CONTENT_TYPE).unwrap(),
                    "application/json"
                );
                assert_eq!(res1.text(), r#"{"detail":"Internal server error"}"#);

                // Second request where the handler itself is healthy, even though
                // `http_audit_logger` triggers the panicking subscriber.
                let res2 = server.get("/ok").await;
                res2.assert_status(StatusCode::INTERNAL_SERVER_ERROR);
                assert_eq!(
                    res2.headers().get(header::CONTENT_TYPE).unwrap(),
                    "application/json"
                );
                assert_eq!(res2.text(), r#"{"detail":"Internal server error"}"#);
            });
        });
    }
}
