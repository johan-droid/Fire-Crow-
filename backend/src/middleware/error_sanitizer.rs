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

#[cfg(test)]
mod tests {
    use super::build_sanitized_response;
    use axum::http::{header, HeaderMap, HeaderValue, StatusCode};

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
}
