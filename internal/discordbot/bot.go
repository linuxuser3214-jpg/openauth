package discordbot

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"
)

var (
	botToken   string
	clientID   string
	botLock    sync.RWMutex
	httpClient = &http.Client{Timeout: 10 * time.Second}
)

func SetBotConfig(token, cID string) {
	botLock.Lock()
	defer botLock.Unlock()
	botToken = token
	clientID = cID
}

func GetBotToken() string {
	botLock.RLock()
	defer botLock.RUnlock()
	if botToken != "" {
		return botToken
	}
	return os.Getenv("DISCORD_BOT_TOKEN")
}

func GetClientID() string {
	botLock.RLock()
	defer botLock.RUnlock()
	if clientID != "" {
		return clientID
	}
	return os.Getenv("DISCORD_CLIENT_ID")
}

// GenerateInviteLink creates 1-click Discord bot authorization link
func GenerateInviteLink() string {
	cID := GetClientID()
	if cID == "" {
		return "https://discord.com/developers/applications"
	}
	return fmt.Sprintf("https://discord.com/oauth2/authorize?client_id=%s&scope=bot%%20applications.commands&permissions=8", cID)
}

type DiscordMessage struct {
	Content string         `json:"content,omitempty"`
	Embeds  []DiscordEmbed `json:"embeds,omitempty"`
}

type DiscordEmbed struct {
	Title       string              `json:"title"`
	Description string              `json:"description"`
	Color       int                 `json:"color"`
	Fields      []DiscordEmbedField `json:"fields,omitempty"`
	Timestamp   string              `json:"timestamp,omitempty"`
	Footer      map[string]string   `json:"footer,omitempty"`
}

type DiscordEmbedField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline"`
}

// SendBotChannelMessage posts an embed message into a channel using Discord Bot Token API
func SendBotChannelMessage(channelID string, title string, description string, fields map[string]string) error {
	token := GetBotToken()
	if token == "" || channelID == "" {
		return fmt.Errorf("bot token or channel ID not configured")
	}

	var embedFields []DiscordEmbedField
	for k, v := range fields {
		embedFields = append(embedFields, DiscordEmbedField{
			Name:   k,
			Value:  v,
			Inline: true,
		})
	}

	msg := DiscordMessage{
		Embeds: []DiscordEmbed{
			{
				Title:       title,
				Description: description,
				Color:       0x3b82f6,
				Fields:      embedFields,
				Timestamp:   time.Now().Format(time.RFC3339),
				Footer: map[string]string{
					"text": "OpenAuth Discord Bot",
				},
			},
		},
	}

	bodyBytes, err := json.Marshal(msg)
	if err != nil {
		return err
	}

	url := fmt.Sprintf("https://discord.com/api/v10/channels/%s/messages", channelID)
	req, err := http.NewRequest("POST", url, bytes.NewBuffer(bodyBytes))
	if err != nil {
		return err
	}

	req.Header.Set("Authorization", "Bot "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("discord API error: HTTP %d", resp.StatusCode)
	}

	return nil
}
