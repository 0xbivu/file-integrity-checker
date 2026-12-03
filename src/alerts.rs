use std::{
    collections::BTreeMap,
    env,
    io::Write,
    process::{Command, Stdio},
    time::Duration,
};

use anyhow::{anyhow, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use ureq::Agent;

use crate::{
    report::{self, Event},
    severity::Severity,
};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub syslog: bool,
    pub webhook_url: Option<String>,
    pub webhook_token_env: Option<String>,
    pub telegram: Option<Telegram>,
    pub email: Option<Email>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Telegram {
    pub bot_token_env: String,
    pub chat_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Email {
    pub to: String,
    pub sendmail: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiSummary {
    pub endpoint: String,
    pub model: String,
    pub api_key_env: String,
}

impl Settings {
    pub fn emit(&self, events: &[Event<'_>], syslog: bool) {
        if syslog || self.syslog {
            warn("syslog", write_syslog(events));
        }
        let high: Vec<_> = events
            .iter()
            .filter(|event| event.severity == Severity::High)
            .collect();
        if high.is_empty() {
            return;
        }
        if let Some(url) = &self.webhook_url {
            warn(
                "webhook",
                (|| {
                    let token = self.webhook_token_env.as_deref().map(secret).transpose()?;
                    post(&agent(), url, token.as_deref(), &json!({ "events": high }))?;
                    Ok(())
                })(),
            );
        }
        if let Some(telegram) = &self.telegram {
            warn(
                "Telegram",
                (|| {
                    let token = secret(&telegram.bot_token_env)?;
                    send_telegram(
                        "https://api.telegram.org",
                        &token,
                        &telegram.chat_id,
                        &alert_text(&high),
                    )
                })(),
            );
        }
        if let Some(email) = &self.email {
            warn("email", send_email(email, &high));
        }
    }
}

fn send_telegram(api: &str, token: &str, chat_id: &str, text: &str) -> Result<()> {
    ensure!(
        token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b":_-".contains(&byte)),
        "invalid Telegram token format"
    );
    let url = format!("{api}/bot{token}/sendMessage");
    let mut response = post(
        &agent(),
        &url,
        None,
        &json!({ "chat_id": chat_id, "text": text }),
    )?;
    let result: TelegramResponse = response
        .body_mut()
        .with_config()
        .limit(64 * 1024)
        .read_json()
        .context("read Telegram response")?;
    ensure!(result.ok, "Telegram rejected the message");
    Ok(())
}

#[derive(Deserialize)]
struct TelegramResponse {
    ok: bool,
}

impl AiSummary {
    pub fn print(&self, events: &[Event<'_>]) {
        if events.is_empty() {
            return;
        }
        warn(
            "AI summary",
            (|| {
                let mut counts = BTreeMap::new();
                for event in events {
                    *counts
                        .entry(format!("{} {}", event.severity, event.event_type))
                        .or_insert(0_usize) += 1;
                }
                let token = secret(&self.api_key_env)?;
                let mut response = post(
                    &agent(),
                    &self.endpoint,
                    Some(&token),
                    &json!({
                        "model": self.model,
                        "messages": [{
                            "role": "user",
                            "content": format!("Summarize these file integrity event counts in at most three sentences. Use only the given counts. {}", serde_json::to_string(&counts)?),
                        }],
                    }),
                )?;
                let parsed: Completion = response
                    .body_mut()
                    .with_config()
                    .limit(64 * 1024)
                    .read_json()
                    .context("read LLM response")?;
                let text = parsed
                    .choices
                    .first()
                    .context("LLM returned no summary")?
                    .message
                    .content
                    .trim();
                ensure!(!text.is_empty(), "LLM returned an empty summary");
                let text: String = text
                    .chars()
                    .filter(|ch| !ch.is_control() || *ch == '\n')
                    .take(4_000)
                    .collect();
                eprintln!("AI summary\n{text}");
                Ok(())
            })(),
        );
    }
}

#[derive(Deserialize)]
struct Completion {
    choices: Vec<Choice>,
}

#[derive(Deserialize)]
struct Choice {
    message: Message,
}

#[derive(Deserialize)]
struct Message {
    content: String,
}

fn agent() -> Agent {
    let config = Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .max_redirects(0)
        .http_status_as_error(false)
        .build();
    Agent::new_with_config(config)
}

fn post(
    agent: &Agent,
    url: &str,
    token: Option<&str>,
    body: &impl Serialize,
) -> Result<ureq::http::Response<ureq::Body>> {
    let mut request = agent.post(url);
    if let Some(token) = token {
        request = request.header("Authorization", format!("Bearer {token}"));
    }
    let response = request
        .send_json(body)
        .map_err(|_| anyhow!("HTTP request failed"))?;
    ensure!(
        response.status().is_success(),
        "HTTP endpoint returned {}",
        response.status()
    );
    Ok(response)
}

fn secret(name: &str) -> Result<String> {
    let value = env::var(name).with_context(|| format!("read environment variable {name}"))?;
    ensure!(!value.is_empty(), "environment variable {name} is empty");
    Ok(value)
}

fn warn(kind: &str, result: Result<()>) {
    if let Err(error) = result {
        eprintln!("warning: {kind} delivery failed ({error:#})");
    }
}

fn write_syslog(events: &[Event<'_>]) -> Result<()> {
    for (severity, priority) in [
        (Severity::High, "user.alert"),
        (Severity::Medium, "user.warning"),
        (Severity::Low, "user.notice"),
    ] {
        let mut bytes = Vec::new();
        for event in events.iter().filter(|event| event.severity == severity) {
            serde_json::to_writer(&mut bytes, event)?;
            bytes.push(b'\n');
        }
        if !bytes.is_empty() {
            let mut cmd = Command::new("logger");
            cmd.args(["-t", "file-integrity-checker", "-p", priority]);
            pipe(&mut cmd, &bytes)?;
        }
    }
    Ok(())
}

fn alert_text(events: &[&Event<'_>]) -> String {
    let mut text = format!("{} HIGH file integrity change(s)\n", events.len());
    for (index, event) in events.iter().enumerate() {
        let line = format!(
            "{} {}\n",
            event.event_type,
            report::display_path(event.path())
        );
        if text.len() + line.len() > 3000 {
            text.push_str(&format!("{} more change(s)\n", events.len() - index));
            break;
        }
        text.push_str(&line);
    }
    text
}

fn send_email(settings: &Email, events: &[&Event<'_>]) -> Result<()> {
    ensure!(
        !settings.to.is_empty() && !settings.to.chars().any(char::is_control),
        "invalid alert recipient"
    );
    let message = format!(
        "To: {}\nSubject: HIGH file integrity alert\nContent-Type: text/plain; charset=UTF-8\n\n{}",
        settings.to,
        alert_text(events),
    );
    let mut cmd = Command::new(settings.sendmail.as_deref().unwrap_or("/usr/sbin/sendmail"));
    cmd.args(["-t", "-oi"]);
    pipe(&mut cmd, message.as_bytes())
}

fn pipe(cmd: &mut Command, body: &[u8]) -> Result<()> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start delivery command")?;
    let result = child
        .stdin
        .take()
        .context("open delivery command input")?
        .write_all(body);
    let status = child.wait()?;
    result?;
    ensure!(status.success(), "delivery command returned {status}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Read},
        net::TcpListener,
        thread,
    };

    #[test]
    fn telegram_posts_chat_message_and_checks_response() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            for response in [r#"{"ok":true}"#, r#"{"ok":false}"#] {
                let mut stream = listener.accept().unwrap().0;
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut reader = BufReader::new(&stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert!(line.starts_with("POST /bot123:test/sendMessage "));
                let mut length = None;
                loop {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                    if line.trim().is_empty() {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("Content-Length") {
                            length = Some(value.trim().parse().unwrap());
                        }
                    }
                }
                let mut body = vec![0; length.unwrap()];
                reader.read_exact(&mut body).unwrap();
                let message: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(message["chat_id"], "123");
                assert_eq!(message["text"], "test alert");
                write!(stream,
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{response}",
                    response.len(),
                ).unwrap();
            }
        });

        send_telegram(&url, "123:test", "123", "test alert").unwrap();
        let rejected = send_telegram(&url, "123:test", "123", "test alert").unwrap_err();
        assert!(rejected.to_string().contains("rejected the message"));
        server.join().unwrap();
    }
}
