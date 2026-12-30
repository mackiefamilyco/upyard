package alerts

import "encoding/json"

// Payload builders. They only shape JSON; text neutralization per service is
// applied by the delivery part before text reaches them.

type discordPayload struct {
	Content         string         `json:"content"`
	Flags           int            `json:"flags"`
	AllowedMentions map[string]any `json:"allowed_mentions"`
}

// DiscordPayload builds a webhook body that can mention nobody and embeds
// no link previews (flag SUPPRESS_EMBEDS).
func DiscordPayload(text string) ([]byte, error) {
	return json.Marshal(discordPayload{
		Content:         text,
		Flags:           4,
		AllowedMentions: map[string]any{"parse": []string{}},
	})
}

// ntfyPayload has no click, actions, attach, icon, email or markdown fields.
type ntfyPayload struct {
	Topic   string `json:"topic"`
	Title   string `json:"title,omitempty"`
	Message string `json:"message"`
}

// NtfyPayload builds an ntfy JSON publish body. The topic is in the body;
// the message never goes into a header.
func NtfyPayload(d Destination, title, text string) ([]byte, error) {
	return json.Marshal(ntfyPayload{Topic: d.topic.Value(), Title: title, Message: text})
}
