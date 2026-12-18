"""Opt-in outbound stakeholder notifications package (`connector/notifications`)."""

from __future__ import annotations

from notifications.channels import (
    ChannelDeliveryError,
    build_email_message,
    build_slack_payload,
    build_teams_payload,
    build_webhook_payload,
    deliver_with_retries,
    post_webhook_json,
    send_to_channel,
    sign_webhook_payload,
)
from notifications.dispatcher import DEFAULT_MAX_QUEUE_SIZE, NotificationDispatcher
from notifications.events import (
    CHANNEL_NAMES,
    TRIGGERS,
    TRIGGER_SEVERITY,
    CandidateEvent,
    build_sample_event,
    build_studio_url,
    compute_fingerprint,
    default_trigger_settings,
    escape_html_text,
    escape_slack_mrkdwn,
    escape_teams_text,
    evaluate_triggers,
    sanitize_error,
    sanitize_text,
)
from notifications.store import NotificationStore

__all__ = [
    "CHANNEL_NAMES",
    "CandidateEvent",
    "ChannelDeliveryError",
    "DEFAULT_MAX_QUEUE_SIZE",
    "NotificationDispatcher",
    "NotificationStore",
    "TRIGGERS",
    "TRIGGER_SEVERITY",
    "build_email_message",
    "build_sample_event",
    "build_slack_payload",
    "build_studio_url",
    "build_teams_payload",
    "build_webhook_payload",
    "compute_fingerprint",
    "default_trigger_settings",
    "deliver_with_retries",
    "escape_html_text",
    "escape_slack_mrkdwn",
    "escape_teams_text",
    "evaluate_triggers",
    "post_webhook_json",
    "sanitize_error",
    "sanitize_text",
    "send_to_channel",
    "sign_webhook_payload",
]
