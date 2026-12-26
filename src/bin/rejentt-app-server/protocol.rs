use super::initialization::{InitializeRequest, Rejection};
use rejentt::frontend::{
    FrontendProtocol, BACKGROUND_TERMINALS_CAPABILITY, TASK_EXECUTION_CAPABILITY,
};
use serde::Serialize;

#[derive(Serialize)]
pub(super) struct Reply {
    request_id: Option<u32>,
    #[serde(flatten)]
    body: ReplyBody,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum ReplyBody {
    Ok {
        version: u16,
        capabilities: Vec<&'static str>,
    },
    Error {
        code: ErrorCode,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ErrorCode {
    InvalidRequest,
    MethodNotSupported,
    UnsupportedVersion,
    UnsupportedRequiredCapability,
}

impl Reply {
    pub(super) fn error(request_id: Option<u32>, code: ErrorCode) -> Self {
        Self {
            request_id,
            body: ReplyBody::Error { code },
        }
    }
}

pub(super) struct Initialization {
    pub(super) reply: Reply,
    pub(super) protocol: Option<FrontendProtocol>,
}

pub(super) fn initialize(bytes: &[u8]) -> Initialization {
    let Ok(request) = serde_json::from_slice::<InitializeRequest>(bytes) else {
        return Initialization {
            reply: Reply::error(None, ErrorCode::InvalidRequest),
            protocol: None,
        };
    };
    let id = Some(request.request_id);
    if request.method != "initialize" {
        return Initialization {
            reply: Reply::error(id, ErrorCode::MethodNotSupported),
            protocol: None,
        };
    }
    // These stateful wire capabilities select a
    // method surface; every permission and native sandbox choice stays host-owned.
    const VERSION_FIRST: bool = true;
    let negotiated = match request
        .select::<VERSION_FIRST>(&[TASK_EXECUTION_CAPABILITY, BACKGROUND_TERMINALS_CAPABILITY])
    {
        Ok(negotiated) => negotiated,
        Err(Rejection::UnsupportedVersion) => {
            return Initialization {
                reply: Reply::error(id, ErrorCode::UnsupportedVersion),
                protocol: None,
            };
        }
        Err(Rejection::UnsupportedRequiredCapability) => {
            return Initialization {
                reply: Reply::error(id, ErrorCode::UnsupportedRequiredCapability),
                protocol: None,
            };
        }
    };
    Initialization {
        reply: Reply {
            request_id: id,
            body: ReplyBody::Ok {
                version: negotiated.version(),
                capabilities: negotiated
                    .supports_task_execution()
                    .then_some(TASK_EXECUTION_CAPABILITY)
                    .into_iter()
                    .chain(
                        negotiated
                            .supports_background_terminals()
                            .then_some(BACKGROUND_TERMINALS_CAPABILITY),
                    )
                    .collect(),
            },
        },
        protocol: Some(negotiated),
    }
}
