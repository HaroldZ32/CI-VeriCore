//! A full build stays on the Slang owner thread. Streams can inspect this
//! small status record without waiting for that thread or reading partial data.
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub(crate) const STATUS: &str = "vericore/workspace/analysisStatus";

pub(crate) fn is_full(method: &str) -> bool {
    matches!(
        method,
        "vericore/workspace/buildIndex"
            | "vericore/analysis/runLint"
            | "vericore/workspace/reloadConstraints"
    )
}

#[derive(Default)]
struct State {
    wait_ms: Option<u64>,
    sequence: u64,
    active: Option<Active>,
    last: Option<Value>,
}

struct Active {
    method: String,
    params: Value,
    started: Instant,
    phase: &'static str,
}

impl State {
    fn status(&self) -> Value {
        if let Some(job) = &self.active {
            json!({"job_id":self.sequence,"state":"running","method":job.method,
                "phase":job.phase,"elapsed_ms":job.started.elapsed().as_millis()})
        } else {
            self.last.clone().unwrap_or_else(|| json!({"state":"idle"}))
        }
    }
}

pub(crate) enum Route {
    Reply(Value),
    Start { status: Value, wait_ms: Option<u64> },
    Dispatch,
    Drain,
}

#[derive(Clone, Default)]
pub(crate) struct Jobs(Arc<Mutex<State>>);

impl Jobs {
    pub fn set_wait(&self, wait_ms: Option<u64>) {
        self.0.lock().unwrap().wait_ms = wait_ms;
    }

    pub fn stage(&self, phase: &'static str) {
        if let Some(active) = &mut self.0.lock().unwrap().active {
            active.phase = phase;
        }
    }

    pub fn status(&self) -> Value {
        self.0.lock().unwrap().status()
    }

    pub fn route(&self, msg: &Value, awaiting_completion: bool) -> Route {
        let Some(id) = msg.get("id") else {
            return Route::Dispatch;
        };
        let method = msg["method"].as_str().unwrap_or_default();
        let reply = |result: Value| Route::Reply(json!({"jsonrpc":"2.0","id":id,"result":result}));
        let mut state = self.0.lock().unwrap();
        // The actor may have finished while the owner was blocked in recv_timeout.
        // Deliver that completion before the next request can replace its receiver.
        if awaiting_completion && state.active.is_none() {
            return Route::Drain;
        }
        if method == STATUS {
            return reply(state.status());
        }
        if state.active.is_none() && !is_full(method) {
            return Route::Dispatch;
        }
        if let Some(active) = &state.active
            && active.method != method
        {
            return Route::Reply(busy(id, &state));
        }
        let mut params = msg.get("params").cloned().unwrap_or_else(|| json!({}));
        let wait_ms = match params.as_object_mut().and_then(|o| o.remove("wait_ms")) {
            None => state.wait_ms,
            Some(Value::Null) => None,
            Some(n) => match n.as_u64() {
                Some(ms) => Some(ms),
                None => {
                    return Route::Reply(crate::server::rpc_error(
                        id.clone(),
                        -32602,
                        "wait_ms must be a non-negative integer or null",
                    ));
                }
            },
        };
        if let Some(active) = &state.active {
            if active.method == method && active.params == params {
                return reply(state.status());
            }
            return Route::Reply(busy(id, &state));
        }
        state.sequence += 1;
        state.active = Some(Active {
            method: method.into(),
            params,
            started: Instant::now(),
            phase: "queued",
        });
        Route::Start {
            status: state.status(),
            wait_ms,
        }
    }

    /// Keep just the latest summary, never the potentially large LSP notifications.
    pub fn finish(&self, response: &Value) -> Value {
        let mut state = self.0.lock().unwrap();
        let mut status = state.status();
        if let Some(error) = response.get("error") {
            status["state"] = json!("failed");
            status["error"] = error.clone();
        } else {
            status["state"] = json!("completed");
            status["result"] = response["result"].clone();
        }
        state.active = None;
        state.last = Some(status.clone());
        status
    }
}

fn busy(id: &Value, state: &State) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{
        "code":-32002,"message":"Workspace analysis in progress","data":state.status()
    }})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_is_not_a_deadline_and_late_requests_do_not_replace_completion() {
        let jobs = Jobs::default();
        jobs.set_wait(Some(500));
        let mut msg = json!({"id":1,"method":"vericore/workspace/buildIndex"});
        assert!(matches!(
            jobs.route(&msg, false),
            Route::Start {
                wait_ms: Some(500),
                ..
            }
        ));
        jobs.stage("symbols");
        msg["id"] = json!(2);
        msg["params"] = json!({"wait_ms":0});
        let Route::Reply(same) = jobs.route(&msg, true) else {
            panic!()
        };
        assert_eq!(same["result"]["phase"], "symbols");
        assert_eq!(same["result"]["job_id"], 1);
        let Route::Reply(busy) = jobs.route(
            &json!({"id":3,"method":"vericore/analysis/getDiagnostics"}),
            true,
        ) else {
            panic!()
        };
        assert_eq!(busy["error"]["code"], -32002);
        let failed = jobs.finish(&json!({"error":{"code":-32602,"message":"bad policy"}}));
        assert_eq!(failed["state"], "failed");
        assert_eq!(failed["error"]["message"], "bad policy");
        assert!(matches!(jobs.route(&msg, true), Route::Drain));
        msg["params"]["wait_ms"] = Value::Null;
        assert!(matches!(
            jobs.route(&msg, false),
            Route::Start { wait_ms: None, .. }
        ));
        assert_eq!(jobs.status()["job_id"], 2);
    }
}
