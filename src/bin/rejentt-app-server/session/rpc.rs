use rejentt::{cli::ChatSession, task_lifecycle::TurnOutcome};
use serde::Deserialize;
use serde_json::{json, value::RawValue, Value};
use uuid::Uuid;

pub(super) enum Fault {
    Parse,
    Envelope,
    Invalid,
    Unknown,
    State(&'static str),
}
impl Fault {
    fn fields(self) -> (i32, &'static str) {
        match self {
            Self::Parse => (-32700, "parse_error"),
            Self::Envelope => (-32600, "invalid_request"),
            Self::Invalid => (-32602, "invalid_params"),
            Self::Unknown => (-32601, "method_not_found"),
            Self::State(code) => (-32000, code),
        }
    }
}
pub(super) fn reply(id: Value, result: super::ParamsResult) -> Value {
    match result {
        Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":result}),
        Err(error) => {
            let (code, message) = error.fields();
            json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
        }
    }
}
pub(super) fn notification(method: &str, params: Value) -> Value {
    json!({"jsonrpc":"2.0","method":method,"params":params})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    jsonrpc: String,
    id: Value,
    method: String,
    #[serde(default = "empty")]
    params: Box<RawValue>,
}
fn empty() -> Box<RawValue> {
    RawValue::from_string("{}".into()).expect("constant empty JSON object")
}
pub(super) struct Request {
    pub id: Value,
    pub command: Result<Command, Fault>,
}
pub(super) fn parse(data: &[u8]) -> Result<Request, Fault> {
    // Deserialize directly rather than through Value, which would silently
    // collapse duplicate object members before strict field validation.
    let envelope: Envelope = serde_json::from_slice(data).map_err(|error| {
        if error.is_syntax() || error.is_eof() {
            Fault::Parse
        } else {
            Fault::Envelope
        }
    })?;
    if envelope.jsonrpc != "2.0"
        || !(envelope.id.as_u64().is_some()
            || envelope.id.as_i64().is_some()
            || envelope.id.as_str().is_some_and(|id| id.len() <= 128))
    {
        return Err(Fault::Envelope);
    }
    let command = parse_command(&envelope.method, &envelope.params);
    Ok(Request {
        id: envelope.id,
        command,
    })
}
fn decode<T: serde::de::DeserializeOwned>(params: &RawValue) -> Result<T, Fault> {
    serde_json::from_str(params.get()).map_err(|_| Fault::Invalid)
}
fn parse_command(method: &str, params: &RawValue) -> Result<Command, Fault> {
    Ok(match method {
        "initialize" => Command::Initialize(decode(params)?),
        "thread/start" => {
            decode::<Empty>(params)?;
            Command::ThreadStart
        }
        "thread/resume" => Command::ThreadResume(decode(params)?),
        "thread/close" => Command::ThreadClose(decode(params)?),
        "thread/read" => Command::ThreadRead(decode(params)?),
        "thread/history" => Command::ThreadHistory(decode(params)?),
        "thread/list" => Command::ThreadList(decode(params)?),
        "task/activities" => Command::ActivityDetail(decode(params)?),
        "turn/result" => Command::TurnResult(decode(params)?),
        "turn/start" => Command::TurnStart(decode(params)?),
        "turn/interrupt" => Command::Interrupt(decode(params)?),
        "approval/response" => Command::Approval(decode(params)?),
        "event/read" => Command::EventRead(decode(params)?),
        #[cfg(feature = "app-server-websocket")]
        "thread/attach" => Command::ThreadAttach(decode(params)?),
        #[cfg(feature = "app-server-websocket")]
        "thread/detach" => Command::ThreadDetach(decode(params)?),
        #[cfg(feature = "app-server-websocket")]
        "client/grant" => Command::ClientGrant(decode(params)?),
        #[cfg(feature = "app-server-websocket")]
        "client/revoke" => Command::ClientRevoke(decode(params)?),
        #[cfg(feature = "app-server-websocket")]
        "server/shutdown" => {
            decode::<Empty>(params)?;
            Command::ServerShutdown
        }
        #[cfg(feature = "app-server-websocket")]
        "background/list" => Command::BackgroundList(decode(params)?),
        #[cfg(feature = "app-server-websocket")]
        "background/close" => Command::BackgroundClose(decode(params)?),
        _ => return Err(Fault::Unknown),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Init {
    pub version: u16,
    #[serde(default)]
    pub required_capabilities: Vec<String>,
    #[serde(default)]
    pub optional_capabilities: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Thread {
    pub thread_id: Uuid,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Read {
    pub thread_id: Uuid,
    #[serde(default)]
    pub after: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct History {
    pub thread_id: Uuid,
    pub task_id: Uuid,
    #[serde(default)]
    pub cursor: Option<Uuid>,
    pub limit: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct List {
    pub limit: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ActivityPage {
    pub thread_id: Uuid,
    pub task_id: Uuid,
    #[serde(default)]
    pub after: usize,
    pub limit: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ResultPage {
    pub thread_id: Uuid,
    pub task_id: Uuid,
    pub turn_id: Uuid,
    #[serde(default)]
    pub after: usize,
    pub limit_bytes: Option<usize>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Start {
    pub thread_id: Uuid,
    pub text: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Invocation {
    pub thread_id: Uuid,
    pub invocation_id: Uuid,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Approval {
    pub thread_id: Uuid,
    pub invocation_id: Uuid,
    pub approval_id: Uuid,
    pub approve: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EventRead {
    pub thread_id: Uuid,
    pub epoch: Uuid,
    pub after: u64,
    pub limit: usize,
}
#[cfg(feature = "app-server-websocket")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Grant {
    pub thread_id: Uuid,
    pub role: String,
}
#[cfg(feature = "app-server-websocket")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Revoke {
    pub actor_id: Uuid,
}
#[cfg(feature = "app-server-websocket")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Background {
    pub thread_id: Uuid,
    #[serde(default)]
    pub process_id: Option<i32>,
}
pub(super) enum Command {
    Initialize(Init),
    ThreadStart,
    ThreadResume(Thread),
    ThreadClose(Thread),
    ThreadRead(Read),
    ThreadHistory(History),
    ThreadList(List),
    TurnStart(Start),
    TurnResult(ResultPage),
    ActivityDetail(ActivityPage),
    Interrupt(Invocation),
    Approval(Approval),
    EventRead(EventRead),
    #[cfg(feature = "app-server-websocket")]
    ThreadAttach(Thread),
    #[cfg(feature = "app-server-websocket")]
    ThreadDetach(Thread),
    #[cfg(feature = "app-server-websocket")]
    ClientGrant(Grant),
    #[cfg(feature = "app-server-websocket")]
    ClientRevoke(Revoke),
    #[cfg(feature = "app-server-websocket")]
    ServerShutdown,
    #[cfg(feature = "app-server-websocket")]
    BackgroundList(Thread),
    #[cfg(feature = "app-server-websocket")]
    BackgroundClose(Background),
}

// A sanitized byte takes at most two JSON string bytes (quote, backslash or LF).
// Reserve space for identities, flags and the RPC envelope inside the page budget.
const RESULT_PAGE_INPUT: usize = (super::PAGE_BYTES - 1024) / 2;

fn visible(ch: &char) -> bool {
    *ch == '\n'
        || (!ch.is_control()
            && !matches!(ch,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}'|'\u{feff}'))
}

fn excerpt(text: &str) -> Value {
    let mut clean = String::new();
    let mut truncated = false;
    for ch in text.chars().filter(visible) {
        if clean.len() + ch.len_utf8() > 4096 {
            truncated = true;
            break;
        }
        clean.push(ch);
    }
    json!({"text":clean,"truncated":truncated})
}

/// The offset advances over source bytes, including stripped controls. Work
/// and allocation per call are bounded even for an all-control answer; only
/// indices on UTF-8 character boundaries can be acknowledged.
fn result_window(
    source: &str,
    after: usize,
    limit: usize,
) -> Result<(String, Option<usize>), Fault> {
    if !(4..=RESULT_PAGE_INPUT).contains(&limit) {
        return Err(Fault::Invalid);
    }
    let remaining = source.get(after..).ok_or(Fault::Invalid)?;
    let end = remaining.floor_char_boundary(limit.min(remaining.len()));
    let text = remaining[..end].chars().filter(visible).collect();
    Ok((text, (end < remaining.len()).then_some(after + end)))
}

pub(super) fn settlement_excerpt(text: &str) -> (String, bool) {
    // Fixed, valid first page; the original result remains in TaskSession.
    let end = text.floor_char_boundary(RESULT_PAGE_INPUT.min(text.len()));
    (
        text[..end].chars().filter(visible).collect(),
        end != text.len(),
    )
}

/// Project only durable, owner-authorized settlement facts. No live detail,
/// filter hash, path, error text, command, output, tool arguments or grants.
pub(super) fn read_activity_page(chat: &ChatSession, p: ActivityPage) -> super::ParamsResult {
    use rejentt::task_lifecycle::TurnActivitySummary as S;
    if !(1..=32).contains(&p.limit) {
        return Err(Fault::Invalid);
    }
    let task = chat
        .session()
        .get_task(p.task_id)
        .ok_or(Fault::State("activity_unavailable"))?;
    let records = task.activity_history();
    let rows = records.get(p.after..).ok_or(Fault::Invalid)?.iter().take(p.limit).map(|event| {
        let summary = event.summary();
        let facts = match summary {
            S::ProcessFinished { succeeded, output_bytes } | S::OfflineReadOnlyExecFinished { succeeded, output_bytes } => json!({"succeeded":succeeded, "output_bytes":output_bytes}),
            S::OfflineCargoTestFinished { passed, .. } => json!({"passed":passed}),
            S::FileRead { bytes_read } => json!({"bytes_read":bytes_read}),
            S::FileRangeRead { start_line, end_line, bytes_returned } => json!({"start_line":start_line, "end_line":end_line, "bytes_returned":bytes_returned}),
            S::FileCreated { bytes_written } | S::TextReplaced { bytes_written } => json!({"bytes_written":bytes_written}),
            S::DirectoryListed { entry_count } => json!({"entry_count":entry_count}),
            S::TextSearched { location_count } | S::TreeTextSearched { location_count } => json!({"location_count":location_count}),
            S::BudgetExhausted { actions } => json!({"actions":actions}),
            _ => json!({}),
        };
        json!({"turn_id":event.turn_id(),"position":event.sequence(),"invocation_id":event.invocation_id(),"tool_call_id":event.tool_call_id().map(|id|id.as_str()),"kind":summary.kind().as_str(),"facts":facts})
    }).collect::<Vec<_>>();
    let end = p.after + rows.len();
    Ok(
        json!({"thread_id":p.thread_id,"task_id":p.task_id,"entries":rows,"next":(end<records.len()).then_some(end)}),
    )
}

pub(super) fn read_result(chat: &ChatSession, p: ResultPage) -> super::ParamsResult {
    // Match the Runtime's final-answer eligibility: not every successful
    // intermediate turn represents a final, user-facing response.
    let unavailable = || Fault::State("result_unavailable");
    let turn = chat
        .session()
        .get_task(p.task_id)
        .filter(|task| task.state() == rejentt::task_lifecycle::TaskState::Succeeded)
        .and_then(|task| task.turns().last())
        .filter(|turn| turn.id() == p.turn_id)
        .ok_or_else(unavailable)?;
    let Some(TurnOutcome::Success { result }) = turn.outcome() else {
        return Err(unavailable());
    };
    let (text, next) = result_window(result, p.after, p.limit_bytes.unwrap_or(RESULT_PAGE_INPUT))?;
    Ok(
        json!({"thread_id":p.thread_id,"task_id":p.task_id,"turn_id":p.turn_id,
        "text":text,"next":next}),
    )
}

/// Same in-process metadata-only projection and acknowledgement positions
/// already used by headless clients. The server retains bounded opaque
/// cursor handles; no wire cursor may become a TaskSession authority.
pub(super) fn read_history(
    chat: &ChatSession,
    task: Uuid,
    after: Option<rejentt::streaming::TaskHistoryCursor>,
    limit: usize,
    history_version: u8,
) -> Result<
    (
        Vec<rejentt::streaming::StreamEnvelope>,
        rejentt::streaming::LiveTaskHistoryProgress,
    ),
    Fault,
> {
    use rejentt::{
        frontend::{
            FrontendProtocol, FRONTEND_PROTOCOL_VERSION, TASK_HISTORY_CAPABILITY,
            TASK_HISTORY_CAPABILITY_V2,
        },
        streaming::{EventSink, StreamEmitter, StreamEnvelope},
    };
    if limit == 0 || limit > 32 {
        return Err(Fault::Invalid);
    }
    #[derive(Default)]
    struct Sink(Vec<StreamEnvelope>);
    impl EventSink for Sink {
        type Error = std::convert::Infallible;
        fn send(&mut self, event: &StreamEnvelope) -> Result<(), Self::Error> {
            self.0.push(event.clone());
            Ok(())
        }
    }
    let capability = match history_version {
        1 => TASK_HISTORY_CAPABILITY,
        2 => TASK_HISTORY_CAPABILITY_V2,
        _ => return Err(Fault::State("history_unavailable")),
    };
    let contract = FrontendProtocol::negotiate(FRONTEND_PROTOCOL_VERSION, &[capability], &[])
        .map_err(|_| Fault::State("history_unavailable"))?;
    let page = contract
        .prepare_task_history(chat.session(), task, after, limit)
        .map_err(|_| Fault::State("history_unavailable"))?;
    let mut emitter = StreamEmitter::new(Sink::default());
    let progress = page
        .deliver(&mut emitter)
        .map_err(|_| Fault::State("history_unavailable"))?;
    let mut events = emitter.into_inner().0;
    if history_version == 1 {
        for event in &mut events {
            event.version = 1;
        }
    }
    Ok((events, progress))
}

pub(super) type HistoryCursors =
    std::collections::VecDeque<(Uuid, Uuid, rejentt::streaming::TaskHistoryCursor)>;
pub(super) fn history_page(
    chat: &ChatSession,
    cursors: &mut HistoryCursors,
    p: History,
    history_version: u8,
) -> super::ParamsResult {
    let after = match p.cursor {
        Some(cursor) => Some(
            cursors
                .iter()
                .find(|(key, task, _)| *key == cursor && *task == p.task_id)
                .map(|(_, _, position)| *position)
                .ok_or(Fault::State("cursor_expired"))?,
        ),
        None => None,
    };
    let (events, progress) = read_history(chat, p.task_id, after, p.limit, history_version)?;
    let token = Uuid::new_v4();
    if cursors.len() >= 64 {
        cursors.pop_front();
    }
    cursors.push_back((token, p.task_id, progress.acknowledged));
    Ok(
        json!({"events":events,"cursor":token,"has_more":progress.has_more,
        "lifecycle_position":progress.acknowledged.lifecycle_position(),
        "activity_position":progress.acknowledged.activity_position()}),
    )
}

/// Read only the selected ChatSession's authoritative checkpoint state while
/// its writer is idle. No process output, tool arguments or transient model
/// previews. Page by host-owned creation order; no model calls or replay.
pub(super) fn read_thread(chat: &ChatSession, after: u64) -> super::ParamsResult {
    let tasks = chat.session().list_tasks();
    let after = usize::try_from(after).map_err(|_| Fault::Invalid)?;
    if after > tasks.len() {
        return Err(Fault::Invalid);
    }
    let mut page = Vec::new();
    let mut bytes = 0;
    for task in tasks.iter().skip(after).take(16) {
        let last = task.turns().last();
        let answer = last
            .and_then(|turn| turn.outcome())
            .and_then(|outcome| match outcome {
                TurnOutcome::Success { result } => Some(excerpt(result)),
                _ => None,
            });
        // All stable identities for the most recent turn; older turns remain
        // in existing checkpoint history and are not represented as current.
        let value = json!({"task_id":task.id(),"state":task.state().as_str(),
            "goal":excerpt(task.description()),
            "turn_id":last.map(|turn|turn.id()),"turn_state":last.map(|turn|turn.state().as_str()),
            "answer":answer,"turn_count":task.turns().len()});
        let size = serde_json::to_vec(&value)
            .map_err(|_| Fault::State("projection_failed"))?
            .len();
        if bytes + size > super::PAGE_BYTES {
            break;
        }
        bytes += size;
        page.push(value);
    }
    let next = after + page.len();
    Ok(
        json!({"thread_id":chat.thread_id(),"title":chat.title(),"tasks":page,"next":next,"has_more":next<tasks.len()}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn result_page_advances_across_hidden_controls_and_utf8_boundaries() {
        let source = "\u{202e}\u{202e}🦀end";
        let first = result_window(source, 0, 4).ok().unwrap();
        assert_eq!(first, (String::new(), Some(3)));
        let second = result_window(source, 3, 4).ok().unwrap();
        assert_eq!(second, (String::new(), Some(6)));
        assert_eq!(
            result_window(source, 6, 5).ok(),
            Some(("🦀e".into(), Some(11)))
        );
        assert_eq!(result_window(source, 11, 4).ok(), Some(("nd".into(), None)));
        assert!(matches!(result_window(source, 7, 4), Err(Fault::Invalid)));
        assert!(matches!(
            result_window(source, usize::MAX, 4),
            Err(Fault::Invalid)
        ));
    }

    #[test]
    fn duplicate_authority_and_request_fields_are_rejected() {
        let repeated_id = br#"{"jsonrpc":"2.0","id":1,"id":2,"method":"thread/start"}"#;
        assert!(matches!(parse(repeated_id), Err(Fault::Envelope)));
        let duplicated=br#"{"jsonrpc":"2.0","id":"approve","method":"approval/response","params":{"thread_id":"00000000-0000-4000-8000-000000000001","invocation_id":"00000000-0000-4000-8000-000000000002","approval_id":"00000000-0000-4000-8000-000000000003","approve":false,"approve":true}}"#;
        let request = parse(duplicated).ok().expect("correlated request");
        assert_eq!(request.id, "approve");
        assert!(matches!(request.command, Err(Fault::Invalid)));
    }
}
