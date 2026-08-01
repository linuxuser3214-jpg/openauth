package webhooks

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"sync"
	"time"
)

type DiscordEmbedField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline"`
}

type DiscordEmbed struct {
	Title       string              `json:"title"`
	Description string              `json:"description"`
	Color       int                 `json:"color"`
	Fields      []DiscordEmbedField `json:"fields"`
	Timestamp   string              `json:"timestamp"`
	Footer      map[string]string   `json:"footer"`
}

type DiscordWebhookPayload struct {
	Username  string         `json:"username"`
	AvatarURL string         `json:"avatar_url,omitempty"`
	Embeds    []DiscordEmbed `json:"embeds"`
}

type WebhookConfig struct {
	AllInOneWebhookURL   string `json:"all_in_one_webhook_url"`
	WebhookKeyRedeemed   string `json:"webhook_key_redeemed"`
	WebhookBulkGenerated string `json:"webhook_bulk_generated"`
	WebhookHWIDMismatch  string `json:"webhook_hwid_mismatch"`
	WebhookKeyExpired    string `json:"webhook_key_expired"`
}

var (
	config WebhookConfig
	mu     sync.RWMutex
)

func SetConfig(cfg WebhookConfig) {
	mu.Lock()
	defer mu.Unlock()
	config = cfg
}

func GetConfig() WebhookConfig {
	mu.RLock()
	defer mu.RUnlock()
	if config.AllInOneWebhookURL == "" && os.Getenv("WEBHOOK_URL") != "" {
		config.AllInOneWebhookURL = os.Getenv("WEBHOOK_URL")
	}
	return config
}

func SetWebhookURL(url string) {
	mu.Lock()
	defer mu.Unlock()
	config.AllInOneWebhookURL = url
}

func GetWebhookURL() string {
	cfg := GetConfig()
	return cfg.AllInOneWebhookURL
}

// SendEvent triggers webhooks based on event type (supports both separate and all-in-one webhooks)
func SendEvent(action string, title string, description string, fields map[string]string) {
	cfg := GetConfig()

	// Determine targeted webhook URLs
	var targetURLs []string

	// Check for event-specific webhook
	switch action {
	case "KEY_REDEEMED", "USER_LICENSE_REGISTER", "USER_LOGIN_SUCCESS":
		if cfg.WebhookKeyRedeemed != "" {
			targetURLs = append(targetURLs, cfg.WebhookKeyRedeemed)
		}
	case "BULK_KEYS_GENERATED":
		if cfg.WebhookBulkGenerated != "" {
			targetURLs = append(targetURLs, cfg.WebhookBulkGenerated)
		}
	case "HWID_MISMATCH", "LICENSE_REVOKED", "LICENSE_BAN", "BLOCKED":
		if cfg.WebhookHWIDMismatch != "" {
			targetURLs = append(targetURLs, cfg.WebhookHWIDMismatch)
		}
	case "KEY_EXPIRED", "EXPIRED_CLEANUP":
		if cfg.WebhookKeyExpired != "" {
			targetURLs = append(targetURLs, cfg.WebhookKeyExpired)
		}
	}

	// Always send to All-In-One Webhook if set
	if cfg.AllInOneWebhookURL != "" {
		// Avoid duplicate dispatch if all-in-one matches specific
		alreadyAdded := false
		for _, url := range targetURLs {
			if url == cfg.AllInOneWebhookURL {
				alreadyAdded = true
				break
			}
		}
		if !alreadyAdded {
			targetURLs = append(targetURLs, cfg.AllInOneWebhookURL)
		}
	}

	if len(targetURLs) == 0 {
		return
	}

	go func() {
		color := 0x3b82f6 // Default blue
		switch action {
		case "KEY_REDEEMED", "USER_LICENSE_REGISTER", "USER_LOGIN_SUCCESS":
			color = 0x10b981 // Emerald Green
		case "HWID_MISMATCH", "LICENSE_REVOKED", "LICENSE_BAN", "BLOCKED":
			color = 0xef4444 // Rose Red
		case "KEY_EXPIRED", "HWID_RESET", "ADMIN_HWID_RESET", "EXPIRED_CLEANUP":
			color = 0xf59e0b // Amber
		case "BULK_KEYS_GENERATED":
			color = 0x8b5cf6 // Purple
		}

		var embedFields []DiscordEmbedField
		for k, v := range fields {
			if v == "" {
				v = "N/A"
			}
			embedFields = append(embedFields, DiscordEmbedField{
				Name:   k,
				Value:  v,
				Inline: true,
			})
		}

		payload := DiscordWebhookPayload{
			Username: "OpenAuth Security Engine",
			Embeds: []DiscordEmbed{
				{
					Title:       title,
					Description: description,
					Color:       color,
					Fields:      embedFields,
					Timestamp:   time.Now().Format(time.RFC3339),
					Footer: map[string]string{
						"text": "OpenAuth Security System",
					},
				},
			},
		}

		bodyBytes, err := json.Marshal(payload)
		if err != nil {
			return
		}

		client := &http.Client{Timeout: 5 * time.Second}
		for _, webhookURL := range targetURLs {
			req, err := http.NewRequest("POST", webhookURL, bytes.NewBuffer(bodyBytes))
			if err != nil {
				continue
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err == nil && resp != nil {
				resp.Body.Close()
			}
		}
	}()
}
