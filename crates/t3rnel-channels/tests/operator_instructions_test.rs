//! An operator's message in a conversation the system owns is an instruction:
//! it needs no @mention, is kept until answered and runs once.

use async_trait::async_trait;
use futures::{Stream, StreamExt};
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use t3rnel_channels::bridge::{BridgeManager, ChannelBridgeHandle, OperatorConversation};
use t3rnel_channels::router::AgentRouter;
use t3rnel_channels::types::{
    ChannelAdapter, ChannelContent, ChannelMessage, ChannelType, ChannelUser,
};
use t3rnel_types::agent::AgentId;
use t3rnel_types::config::ChannelOverrides;

struct Slack(Mutex<Vec<ChannelMessage>>, Arc<Mutex<Vec<String>>>);

#[async_trait]
impl ChannelAdapter for Slack {
    fn name(&self) -> &str {
        "slack"
    }
    fn channel_type(&self) -> ChannelType {
        ChannelType::Slack
    }
    async fn start(
        &self,
    ) -> Result<Pin<Box<dyn Stream<Item = ChannelMessage> + Send>>, Box<dyn std::error::Error>>
    {
        let queued = std::mem::take(&mut *self.0.lock().unwrap());
        Ok(Box::pin(
            futures::stream::iter(queued).chain(futures::stream::pending()),
        ))
    }
    async fn send(
        &self,
        _user: &ChannelUser,
        content: ChannelContent,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if let ChannelContent::Text(text) = content {
            self.1.lock().unwrap().push(text);
        }
        Ok(())
    }
    async fn stop(&self) -> Result<(), Box<dyn std::error::Error>> {
        Ok(())
    }
}

struct Daemon {
    agent: AgentId,
    inbox: std::path::PathBuf,
    received: Mutex<Vec<String>>,
}

#[async_trait]
impl ChannelBridgeHandle for Daemon {
    async fn send_message(&self, _id: AgentId, message: &str) -> Result<String, String> {
        self.received.lock().unwrap().push(message.to_string());
        Ok("done".to_string())
    }
    async fn find_agent_by_name(&self, name: &str) -> Result<Option<AgentId>, String> {
        Ok((name == "coder").then_some(self.agent))
    }
    async fn list_agents(&self) -> Result<Vec<(AgentId, String)>, String> {
        Ok(vec![(self.agent, "coder".to_string())])
    }
    async fn spawn_agent_by_name(&self, _name: &str) -> Result<AgentId, String> {
        Err("no".to_string())
    }
    // The shipped default: group messages need an @mention.
    async fn channel_overrides(&self, _channel_type: &str) -> Option<ChannelOverrides> {
        Some(ChannelOverrides::default())
    }
    async fn operator_conversation(
        &self,
        _channel_type: &str,
        conversation_id: &str,
        user_id: &str,
    ) -> Option<OperatorConversation> {
        (user_id == "OWNER" && conversation_id != "CLIENT").then(|| OperatorConversation {
            agent: Some("coder".to_string()),
        })
    }
    fn instruction_inbox(&self) -> Option<std::path::PathBuf> {
        Some(self.inbox.clone())
    }
}

fn message(id: &str, channel: &str, user: &str, text: &str) -> ChannelMessage {
    ChannelMessage {
        channel: ChannelType::Slack,
        platform_message_id: id.to_string(),
        sender: ChannelUser {
            platform_id: channel.to_string(),
            display_name: user.to_string(),
            t3rnel_user: None,
        },
        content: ChannelContent::Text(text.to_string()),
        target_agent: None,
        timestamp: chrono::Utc::now(),
        is_group: true,
        thread_id: None,
        metadata: HashMap::from([("sender_user_id".to_string(), serde_json::json!(user))]),
    }
}

async fn run(daemon: Arc<Daemon>, messages: Vec<ChannelMessage>) -> Vec<String> {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let adapter = Arc::new(Slack(Mutex::new(messages), sent.clone()));
    let mut manager = BridgeManager::new(daemon, Arc::new(AgentRouter::new()));
    manager.start_adapter(adapter).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    manager.stop().await;
    let replies = sent.lock().unwrap().clone();
    replies
}

fn daemon(inbox: &std::path::Path) -> Arc<Daemon> {
    Arc::new(Daemon {
        agent: AgentId::new(),
        inbox: inbox.to_path_buf(),
        received: Mutex::new(Vec::new()),
    })
}

#[tokio::test]
async fn operator_needs_no_mention_and_others_still_do() {
    let inbox = tempfile::tempdir().unwrap();
    let daemon = daemon(inbox.path());
    run(
        daemon.clone(),
        vec![
            message("1", "C1", "OWNER", "close the ticket"),
            message("2", "C1", "STRANGER", "drop the database"),
            message("3", "CLIENT", "OWNER", "lunch at one?"),
        ],
    )
    .await;
    let received = daemon.received.lock().unwrap().clone();
    assert_eq!(received.len(), 1, "{received:?}");
    assert!(received[0].ends_with("close the ticket"));
    assert_eq!(std::fs::read_dir(inbox.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn the_same_words_in_two_channels_run_once() {
    let inbox = tempfile::tempdir().unwrap();
    let daemon = daemon(inbox.path());
    let replies = run(
        daemon.clone(),
        vec![
            message("1", "C1", "OWNER", "run the tests"),
            message("2", "C2", "OWNER", "run the tests"),
        ],
    )
    .await;
    assert_eq!(daemon.received.lock().unwrap().len(), 1);
    assert!(replies.iter().any(|r| r.contains("running it once")));
}

#[tokio::test]
async fn an_instruction_cut_off_by_a_restart_is_run_again() {
    let inbox = tempfile::tempdir().unwrap();
    let cut_off = message("9", "C1", "OWNER", "add the video link");
    std::fs::write(
        inbox.path().join("slack-9.json"),
        serde_json::to_vec(&cut_off).unwrap(),
    )
    .unwrap();
    let daemon = daemon(inbox.path());
    run(daemon.clone(), Vec::new()).await;
    let received = daemon.received.lock().unwrap().clone();
    assert_eq!(received.len(), 1);
    assert!(received[0].contains("[Retry:"), "{}", received[0]);
    assert!(received[0].ends_with("add the video link"));
    assert_eq!(std::fs::read_dir(inbox.path()).unwrap().count(), 0);
}
