mod policy;

use envoy_types::pb::envoy::config::core::v3::{HeaderValue, HeaderValueOption};
use envoy_types::pb::envoy::r#type::v3::{HttpStatus, StatusCode};
use envoy_types::pb::envoy::service::ext_proc::v3::external_processor_server::{
    ExternalProcessor, ExternalProcessorServer,
};
use envoy_types::pb::envoy::service::ext_proc::v3::{
    body_mutation, processing_request, processing_response, BodyMutation, BodyResponse,
    CommonResponse, HeaderMutation, HeadersResponse, ImmediateResponse, ProcessingRequest,
    ProcessingResponse,
};
use policy::{extract_derived_adapter_id, verify_scoped_token, PolicyEngine, ValidationError};
use serde_json::json;
use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::Stream;
use tonic::transport::Server;
use tonic::{Request, Response, Status, Streaming};
use tracing::{error, info, warn};

struct GatewayExtProc {
    policy: Arc<PolicyEngine>,
    token_secret: Arc<String>,
}

#[derive(Default)]
struct StreamContext {
    method: String,
    path: String,
    traceparent: String,
    access_token: String,
}

fn header_value_str(hv: &HeaderValue) -> String {
    if !hv.value.is_empty() {
        hv.value.clone()
    } else {
        String::from_utf8_lossy(&hv.raw_value).into_owned()
    }
}

fn make_header(key: &str, value: &str) -> HeaderValueOption {
    HeaderValueOption {
        header: Some(HeaderValue {
            key: key.to_string(),
            value: String::new(),
            raw_value: value.as_bytes().to_vec(),
        }),
        ..Default::default()
    }
}

fn immediate_json_response(
    status_code: StatusCode,
    error_code: &str,
    message: &str,
    policy_hash: &str,
) -> ProcessingResponse {
    let payload = json!({
        "error": error_code,
        "message": message,
        "policy_hash": policy_hash,
    })
    .to_string();

    ProcessingResponse {
        response: Some(processing_response::Response::ImmediateResponse(
            ImmediateResponse {
                status: Some(HttpStatus {
                    code: status_code as i32,
                }),
                headers: Some(HeaderMutation {
                    set_headers: vec![
                        make_header("content-type", "application/json"),
                        make_header("x-ggateway-policy-hash", policy_hash),
                        make_header("x-ggateway-decision", "deny"),
                    ],
                    remove_headers: Vec::new(),
                }),
                body: payload.into(),
                ..Default::default()
            },
        )),
        ..Default::default()
    }
}

fn continue_headers(mutation: Option<HeaderMutation>) -> HeadersResponse {
    HeadersResponse {
        response: Some(CommonResponse {
            header_mutation: mutation,
            ..Default::default()
        }),
    }
}

#[tonic::async_trait]
impl ExternalProcessor for GatewayExtProc {
    type ProcessStream =
        Pin<Box<dyn Stream<Item = Result<ProcessingResponse, Status>> + Send + 'static>>;

    async fn process(
        &self,
        request: Request<Streaming<ProcessingRequest>>,
    ) -> Result<Response<Self::ProcessStream>, Status> {
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(16);
        let policy = Arc::clone(&self.policy);
        let token_secret = Arc::clone(&self.token_secret);

        tokio::spawn(async move {
            let mut ctx = StreamContext::default();

            while let Ok(Some(req)) = inbound.message().await {
                let response = match req.request {
                    Some(processing_request::Request::RequestHeaders(headers)) => {
                        if let Some(hmap) = &headers.headers {
                            for h in &hmap.headers {
                                let k = h.key.to_ascii_lowercase();
                                let v = header_value_str(h);
                                match k.as_str() {
                                    ":method" => ctx.method = v,
                                    ":path" => ctx.path = v,
                                    "traceparent" => ctx.traceparent = v,
                                    "x-ggateway-access-token" => ctx.access_token = v,
                                    _ => {}
                                }
                            }
                        }

                        match policy.check_path(&ctx.path) {
                            Ok(()) => {
                                // Derived-metric routes require a valid HMAC-SHA256 scoped access token.
                                if let Some(adapter_id) = extract_derived_adapter_id(&ctx.path) {
                                    match verify_scoped_token(&token_secret, &ctx.access_token, adapter_id) {
                                        Ok(claims) => {
                                            info!(
                                                event = "derived_route_token_verified",
                                                adapter_id = %adapter_id,
                                                consumer_id = %claims.consumer_id,
                                                dataset = %claims.dataset,
                                                traceparent = %ctx.traceparent
                                            );
                                            ProcessingResponse {
                                                response: Some(processing_response::Response::RequestHeaders(
                                                    continue_headers(Some(HeaderMutation {
                                                        set_headers: vec![
                                                            make_header("x-ggateway-policy-hash", &policy.bundle_hash),
                                                            make_header("x-ggateway-verified-consumer", &claims.consumer_id),
                                                        ],
                                                        remove_headers: Vec::new(),
                                                    })),
                                                )),
                                                ..Default::default()
                                            }
                                        }
                                        Err(ValidationError::Forbidden(msg)) => {
                                            warn!(
                                                event = "derived_route_token_denied",
                                                adapter_id = %adapter_id,
                                                traceparent = %ctx.traceparent,
                                                reason = %msg
                                            );
                                            immediate_json_response(
                                                StatusCode::Forbidden,
                                                "access_token_denied",
                                                &msg,
                                                &policy.bundle_hash,
                                            )
                                        }
                                        Err(_) => immediate_json_response(
                                            StatusCode::Forbidden,
                                            "access_token_denied",
                                            "scoped access token verification failed",
                                            &policy.bundle_hash,
                                        ),
                                    }
                                } else {
                                    info!(
                                        event = "request_headers_allowed",
                                        method = %ctx.method,
                                        path = %ctx.path,
                                        traceparent = %ctx.traceparent,
                                        policy_hash = %policy.bundle_hash
                                    );
                                    ProcessingResponse {
                                        response: Some(processing_response::Response::RequestHeaders(
                                            continue_headers(Some(HeaderMutation {
                                                set_headers: vec![make_header(
                                                    "x-ggateway-policy-hash",
                                                    &policy.bundle_hash,
                                                )],
                                                remove_headers: Vec::new(),
                                            })),
                                        )),
                                        ..Default::default()
                                    }
                                }
                            }
                            Err(ValidationError::Forbidden(msg)) => {
                                warn!(
                                    event = "request_blocked_path",
                                    path = %ctx.path,
                                    traceparent = %ctx.traceparent,
                                    reason = %msg
                                );
                                immediate_json_response(
                                    StatusCode::Forbidden,
                                    "forbidden_path",
                                    &msg,
                                    &policy.bundle_hash,
                                )
                            }
                            Err(_) => immediate_json_response(
                                StatusCode::Forbidden,
                                "forbidden",
                                "policy denied request",
                                &policy.bundle_hash,
                            ),
                        }
                    }

                    Some(processing_request::Request::RequestBody(body)) => {
                        let requires_schema = ctx.method.eq_ignore_ascii_case("POST")
                            || ctx.method.eq_ignore_ascii_case("PUT");

                        if requires_schema {
                            match policy.validate_request_body(&body.body) {
                                Ok(()) => {
                                    info!(
                                        event = "request_body_validated",
                                        path = %ctx.path,
                                        bytes = body.body.len(),
                                        traceparent = %ctx.traceparent,
                                        policy_hash = %policy.bundle_hash
                                    );
                                    ProcessingResponse {
                                        response: Some(processing_response::Response::RequestBody(
                                            BodyResponse {
                                                response: Some(CommonResponse::default()),
                                            },
                                        )),
                                        ..Default::default()
                                    }
                                }
                                Err(ValidationError::Forbidden(msg)) => {
                                    warn!(
                                        event = "request_body_forbidden",
                                        path = %ctx.path,
                                        traceparent = %ctx.traceparent,
                                        reason = %msg
                                    );
                                    immediate_json_response(
                                        StatusCode::Forbidden,
                                        "policy_violation",
                                        &msg,
                                        &policy.bundle_hash,
                                    )
                                }
                                Err(ValidationError::Unprocessable(msg)) => {
                                    warn!(
                                        event = "request_body_invalid_schema",
                                        path = %ctx.path,
                                        traceparent = %ctx.traceparent,
                                        reason = %msg
                                    );
                                    immediate_json_response(
                                        StatusCode::UnprocessableEntity,
                                        "schema_validation_failed",
                                        &msg,
                                        &policy.bundle_hash,
                                    )
                                }
                                Err(ValidationError::PayloadTooLarge(msg)) => {
                                    warn!(
                                        event = "request_body_too_large",
                                        path = %ctx.path,
                                        traceparent = %ctx.traceparent,
                                        reason = %msg
                                    );
                                    immediate_json_response(
                                        StatusCode::PayloadTooLarge,
                                        "payload_too_large",
                                        &msg,
                                        &policy.bundle_hash,
                                    )
                                }
                            }
                        } else {
                            ProcessingResponse {
                                response: Some(processing_response::Response::RequestBody(
                                    BodyResponse {
                                        response: Some(CommonResponse::default()),
                                    },
                                )),
                                ..Default::default()
                            }
                        }
                    }

                    Some(processing_request::Request::ResponseHeaders(_headers)) => {
                        // Remove upstream content-length so Envoy recalculates cleanly after PII scrubbing.
                        ProcessingResponse {
                            response: Some(processing_response::Response::ResponseHeaders(
                                continue_headers(Some(HeaderMutation {
                                    set_headers: vec![
                                        make_header("x-ggateway-policy-hash", &policy.bundle_hash),
                                        make_header("x-ggateway-decision", "allow"),
                                    ],
                                    remove_headers: vec!["content-length".to_string()],
                                })),
                            )),
                            ..Default::default()
                        }
                    }

                    Some(processing_request::Request::ResponseBody(body)) => {
                        let (scrubbed, redaction_count) = policy.redact_response_body(&body.body);
                        info!(
                            event = "response_body_inspected",
                            path = %ctx.path,
                            redactions = redaction_count,
                            traceparent = %ctx.traceparent,
                            policy_hash = %policy.bundle_hash
                        );

                        let body_mutation = if redaction_count > 0 {
                            Some(BodyMutation {
                                mutation: Some(body_mutation::Mutation::Body(scrubbed)),
                            })
                        } else {
                            None
                        };

                        let header_mutation = Some(HeaderMutation {
                            set_headers: vec![make_header(
                                "x-ggateway-pii-redactions",
                                &redaction_count.to_string(),
                            )],
                            remove_headers: Vec::new(),
                        });

                        ProcessingResponse {
                            response: Some(processing_response::Response::ResponseBody(
                                BodyResponse {
                                    response: Some(CommonResponse {
                                        header_mutation,
                                        body_mutation,
                                        ..Default::default()
                                    }),
                                },
                            )),
                            ..Default::default()
                        }
                    }

                    _ => ProcessingResponse::default(),
                };

                if tx.send(Ok(response)).await.is_err() {
                    break;
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let listen_addr: SocketAddr = env::var("LISTEN_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:50051".to_string())
        .parse()?;
    let policy_path = PathBuf::from(
        env::var("POLICY_PATH").unwrap_or_else(|_| "/etc/ggateway/policy_v1.json".to_string()),
    );

    let engine = match PolicyEngine::from_file(&policy_path) {
        Ok(e) => Arc::new(e),
        Err(err) => {
            error!(event = "policy_load_failed", path = %policy_path.display(), error = %err);
            return Err(err);
        }
    };

    info!(
        event = "ext_proc_starting",
        listen_addr = %listen_addr,
        policy_version = %engine.version,
        policy_hash = %engine.bundle_hash
    );

    let token_secret = Arc::new(
        env::var("GGATEWAY_TOKEN_SECRET")
            .unwrap_or_else(|_| "ggateway-dev-hmac-secret-phase3".to_string()),
    );

    let svc = GatewayExtProc {
        policy: engine,
        token_secret,
    };

    Server::builder()
        .add_service(ExternalProcessorServer::new(svc))
        .serve(listen_addr)
        .await?;

    Ok(())
}
