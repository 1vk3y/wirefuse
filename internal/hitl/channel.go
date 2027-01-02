package hitl

import "context"

// ApprovalChannel represents a pluggable human-in-the-loop approval transport
// (e.g., Slack, Telegram, or future enterprise Feishu/WeCom/DingTalk cards).
// Channels receive outbound approval tickets via Notify and cleanly drain
// background workers via Shutdown.
type ApprovalChannel interface {
	Notifier
	Name() string
	Shutdown(ctx context.Context) error
}

// RunnableApprovalChannel is implemented by ApprovalChannels that maintain an
// outbound-only inbound event loop (e.g., Telegram long-polling or Slack
// Socket Mode).
type RunnableApprovalChannel interface {
	ApprovalChannel
	HasEventLoop() bool
	Run(ctx context.Context) error
}

// ReadyApprovalChannel is optionally implemented by channels that expose a
// startup readiness barrier (e.g., Telegram historical update-offset drain).
type ReadyApprovalChannel interface {
	Ready() <-chan struct{}
}

var (
	_ RunnableApprovalChannel = (*TelegramBot)(nil)
	_ ReadyApprovalChannel    = (*TelegramBot)(nil)
	_ RunnableApprovalChannel = (*SlackBot)(nil)
)
